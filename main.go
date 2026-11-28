// tsauth: Traefik forwardAuth backend for Tailscale-based per-app access tiers.
// It maps the client's tailnet IP to its Tailscale identity with tailscaled's LocalAPI whois
// and allows the request iff the grant capability example.com/cap/apps lists the app for the tier.
//
//	GET /auth?app=<app>[&tier=<tier>[,<tier>...]]  200 + X-Tailscale-User/-Node/-Tags/-Tier, or 403 (503 if tailscaled fails)
//	GET /healthz                       200 while the process runs
//	GET /readyz                        200 when tailscaled's LocalAPI answers
//
// Without app/tier query parameters they come from X-Forwarded-Host: app = first DNS label, tier = the
// tier configured for the remaining suffix (TSAUTH_TIER_SUFFIXES).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

const maxCacheTTL = 30 * time.Second

// Config is read from the environment (see README.md).
type Config struct {
	Listen         string
	Socket         string
	Capability     string
	TrustedProxies []netip.Prefix
	TierSuffixes   map[string]string // DNS suffix (no leading dot) -> tier
	CacheTTL       time.Duration
}

func getenv(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func LoadConfig(getenv func(string, string) string) (*Config, error) {
	c := &Config{
		Listen:     getenv("TSAUTH_LISTEN", ":8080"),
		Socket:     getenv("TSAUTH_SOCKET", "/var/run/tailscale/tailscaled.sock"),
		Capability: getenv("TSAUTH_CAPABILITY", ""),
	}
	if c.Capability == "" {
		return nil, errors.New("TSAUTH_CAPABILITY is required (the Tailscale app capability to check, e.g. example.com/cap/apps)")
	}
	tp := getenv("TSAUTH_TRUSTED_PROXIES", "")
	if tp == "" {
		return nil, errors.New("TSAUTH_TRUSTED_PROXIES is required (CIDRs of the reverse proxy's network, e.g. 172.20.0.0/16)")
	}
	for _, s := range strings.Split(tp, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("TSAUTH_TRUSTED_PROXIES: %w", err)
		}
		c.TrustedProxies = append(c.TrustedProxies, p.Masked())
	}
	c.TierSuffixes = map[string]string{}
	ts := getenv("TSAUTH_TIER_SUFFIXES", "")
	if ts == "" {
		return nil, errors.New("TSAUTH_TIER_SUFFIXES is required (suffix=tier pairs, e.g. tailnet.example.com=tailnet)")
	}
	for _, kv := range strings.Split(ts, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		suffix, tier, ok := strings.Cut(kv, "=")
		suffix = strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
		tier = strings.TrimSpace(tier)
		if !ok || suffix == "" || !validTier.MatchString(tier) || tier == "*" {
			return nil, fmt.Errorf("TSAUTH_TIER_SUFFIXES: bad entry %q (want suffix=tier)", kv)
		}
		c.TierSuffixes[suffix] = tier
	}
	if len(c.TierSuffixes) == 0 {
		return nil, errors.New("TSAUTH_TIER_SUFFIXES: no entries (want suffix=tier)")
	}
	ttl, err := time.ParseDuration(getenv("TSAUTH_CACHE_TTL", "15s"))
	if err != nil || ttl < 0 || ttl > maxCacheTTL {
		return nil, fmt.Errorf("TSAUTH_CACHE_TTL must be a duration between 0s and %s", maxCacheTTL)
	}
	c.CacheTTL = ttl
	return c, nil
}

var (
	validApp  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	validTier = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// maxTiers bounds the ?tier= list.
const maxTiers = 8

// parseTiers splits a comma-separated ?tier= value. Elements are trimmed and must each be a valid tier
// name; "*" is rejected because a request names concrete tiers ("*" only means "all tiers" in a
// capability value).
func parseTiers(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("empty tier list")
	}
	parts := strings.Split(s, ",")
	if len(parts) > maxTiers {
		return nil, fmt.Errorf("too many tiers (%d, max %d)", len(parts), maxTiers)
	}
	tiers := make([]string, 0, len(parts))
	for _, t := range parts {
		t = strings.TrimSpace(t)
		switch {
		case t == "":
			return nil, errors.New("empty element in tier list")
		case t == "*":
			return nil, errors.New(`tier "*" is not allowed in a request`)
		case !validTier.MatchString(t):
			return nil, fmt.Errorf("invalid tier %q", t)
		}
		tiers = append(tiers, t)
	}
	return tiers, nil
}

// Server handles the forwardAuth requests.
type Server struct {
	cfg   *Config
	whois WhoIser
	ready func(context.Context) error
	log   *log.Logger
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", s.auth)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := s.ready(ctx); err != nil {
			http.Error(w, "tailscaled not reachable: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	return mux
}

func (s *Server) trusted(ip netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP returns the address Traefik put in X-Forwarded-For. Traefik's forwardAuth (default
// trustForwardHeader: false) sends exactly the TCP peer address it saw; the rightmost entry is used in
// case a chain is ever configured, because only the hop Traefik appended is trustworthy.
func clientIP(r *http.Request) (netip.Addr, error) {
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return netip.Addr{}, errors.New("no X-Forwarded-For")
	}
	parts := strings.Split(xff[len(xff)-1], ",")
	ip, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1]))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("bad X-Forwarded-For: %w", err)
	}
	return ip.Unmap().WithZone(""), nil
}

// target returns (app, tiers) from the query, falling back to X-Forwarded-Host. ?tier= may be a
// comma-separated list; the tier derived from the host suffix is always a single tier.
func (s *Server) target(r *http.Request) (app string, tiers []string, err error) {
	q := r.URL.Query()
	app, tier := strings.ToLower(q.Get("app")), strings.ToLower(q.Get("tier"))
	host := strings.ToLower(r.Header.Get("X-Forwarded-Host"))
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	label, rest, _ := strings.Cut(host, ".")
	if app == "" {
		app = label
	}
	if !validApp.MatchString(app) {
		return "", nil, fmt.Errorf("no valid app (query app=, or X-Forwarded-Host %q)", host)
	}
	if tier != "" {
		if tiers, err = parseTiers(tier); err != nil {
			return "", nil, fmt.Errorf("query tier=%q: %w", tier, err)
		}
		return app, tiers, nil
	}
	tier = s.cfg.TierSuffixes[rest]
	if !validTier.MatchString(tier) {
		return "", nil, fmt.Errorf("no valid tier (query tier=, or a TSAUTH_TIER_SUFFIXES entry for %q)", rest)
	}
	return app, []string{tier}, nil
}

func (s *Server) auth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// Traefik's forwardAuth always uses GET.
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	deny := func(code int, ip, app, tier, reason string) {
		s.log.Printf("deny code=%d ip=%s app=%s tier=%s reason=%q", code, ip, app, tier, reason)
		http.Error(w, http.StatusText(code), code)
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !s.trusted(peer.Addr().Unmap()) {
		deny(http.StatusForbidden, "-", "-", "-", "request not from a trusted proxy: "+r.RemoteAddr)
		return
	}
	ip, err := clientIP(r)
	if err != nil {
		deny(http.StatusForbidden, "-", "-", "-", err.Error())
		return
	}
	app, tiers, err := s.target(r)
	tier := strings.Join(tiers, ",") // as requested, for the logs
	if err != nil {
		deny(http.StatusForbidden, ip.String(), app, tier, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	who, err := s.whois.WhoIs(ctx, ip)
	switch {
	case errors.Is(err, ErrNotPeer):
		deny(http.StatusForbidden, ip.String(), app, tier, "not a tailnet peer")
		return
	case err != nil:
		deny(http.StatusServiceUnavailable, ip.String(), app, tier, err.Error())
		return
	}
	d := Decide(who, s.cfg.Capability, tiers, app)
	user, node, tags := identityHeaders(who)
	if !d.Allow {
		deny(http.StatusForbidden, ip.String(), app, tier, fmt.Sprintf("node=%s user=%s tags=%s: %s", node, user, tags, d.Reason))
		return
	}
	w.Header().Set("X-Tailscale-User", user)
	w.Header().Set("X-Tailscale-Node", node)
	w.Header().Set("X-Tailscale-Tags", tags)
	w.Header().Set("X-Tailscale-Tier", d.Tier)
	w.Header().Set("Cache-Control", "no-store")
	s.log.Printf("allow ip=%s app=%s tier=%s matched=%s node=%s user=%s tags=%s reason=%q", ip, app, tier, d.Tier, node, user, tags, d.Reason)
	w.WriteHeader(http.StatusOK)
}

func healthcheck(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		port = "8080"
	}
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/readyz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "readyz:", resp.Status)
		return 1
	}
	return 0
}

func main() {
	hc := flag.Bool("healthcheck", false, "probe /readyz on the local listener and exit 0/1 (Docker healthcheck)")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	cfg, err := LoadConfig(getenv)
	if err != nil {
		if *hc {
			os.Exit(healthcheck(getenv("TSAUTH_LISTEN", ":8080")))
		}
		logger.Fatalf("config: %v", err)
	}
	if *hc {
		os.Exit(healthcheck(cfg.Listen))
	}
	api := NewLocalAPI(cfg.Socket, 3*time.Second)
	s := &Server{cfg: cfg, whois: NewCache(api, cfg.CacheTTL), ready: api.Ping, log: logger}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	suffixes := make([]string, 0, len(cfg.TierSuffixes))
	for k, v := range cfg.TierSuffixes {
		suffixes = append(suffixes, k+"="+v)
	}
	sort.Strings(suffixes)
	logger.Printf("tsauth %s listening on %s socket=%s capability=%s trusted=%v tiers=%v cache_ttl=%s",
		version, cfg.Listen, cfg.Socket, cfg.Capability, cfg.TrustedProxies, suffixes, cfg.CacheTTL)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("listen: %v", err)
	}
}
