package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadFixture(t *testing.T, name string) *WhoIs {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var w WhoIs
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return &w
}

func TestDecide(t *testing.T) {
	const capName = "example.com/cap/apps"
	cases := []struct {
		fixture, tier, app string
		allow              bool
	}{
		{"whois-admin.json", "tailnet", "grafana", true},
		{"whois-admin.json", "client-acme", "anything", true},
		{"whois-phone.json", "tailnet", "grafana", true},
		{"whois-phone.json", "tailnet", "wiki", true},
		{"whois-phone.json", "tailnet", "admin", false},
		{"whois-phone.json", "client-acme", "grafana", false},
		{"whois-client-net.json", "client-acme", "reports", true},
		{"whois-client-net.json", "tailnet", "reports", false},
		{"whois-client-net.json", "client-acme", "grafana", false}, // tier-less entry never matches
		{"whois-client-net.json", "client-other", "reports", false},
		{"whois-nocap.json", "tailnet", "grafana", false},
	}
	for _, c := range cases {
		d := Decide(loadFixture(t, c.fixture), capName, c.tier, c.app)
		if d.Allow != c.allow {
			t.Errorf("%s tier=%s app=%s: allow=%v want %v (%s)", c.fixture, c.tier, c.app, d.Allow, c.allow, d.Reason)
		}
	}
	if d := Decide(loadFixture(t, "whois-admin.json"), "other.example/cap", "tailnet", "grafana"); d.Allow {
		t.Error("a different capability name must not grant access")
	}
	if d := Decide(nil, capName, "tailnet", "grafana"); d.Allow {
		t.Error("nil whois must deny")
	}
}

type fakeWhoIs struct {
	byIP  map[string]*WhoIs
	err   error
	calls int
}

func (f *fakeWhoIs) WhoIs(_ context.Context, ip netip.Addr) (*WhoIs, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if w, ok := f.byIP[ip.String()]; ok {
		return w, nil
	}
	return nil, ErrNotPeer
}

func testServer(t *testing.T, fw WhoIser) *Server {
	t.Helper()
	cfg, err := LoadConfig(func(k, def string) string {
		switch k {
		case "TSAUTH_TRUSTED_PROXIES":
			return "10.0.1.0/24"
		case "TSAUTH_CAPABILITY":
			return "example.com/cap/apps"
		case "TSAUTH_TIER_SUFFIXES":
			return "tailnet.example.com=tailnet, acme.example.com=client-acme"
		}
		return def
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Server{cfg: cfg, whois: fw, ready: func(context.Context) error { return nil }, log: log.New(io.Discard, "", 0)}
}

func doAuth(s *Server, remote, target, xff, xfh string, extra map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	if xfh != "" {
		r.Header.Set("X-Forwarded-Host", xfh)
	}
	for k, v := range extra {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestAuthHandler(t *testing.T) {
	fw := &fakeWhoIs{byIP: map[string]*WhoIs{
		"100.64.0.10":        loadFixture(t, "whois-admin.json"),
		"fd7a:115c:a1e0::10": loadFixture(t, "whois-admin.json"),
		"100.64.0.20":        loadFixture(t, "whois-phone.json"),
		"100.64.0.30":        loadFixture(t, "whois-client-net.json"),
		"100.64.0.40":        loadFixture(t, "whois-nocap.json"),
	}}
	s := testServer(t, fw)
	const traefik = "10.0.1.7:41234"
	cases := []struct {
		name, remote, target, xff, xfh string
		code                           int
	}{
		{"admin explicit app", traefik, "/auth?app=grafana", "100.64.0.10", "grafana.tailnet.example.com", 200},
		{"admin IPv6", traefik, "/auth?app=grafana", "fd7a:115c:a1e0::10", "grafana.tailnet.example.com", 200},
		{"admin host-derived", traefik, "/auth", "100.64.0.10", "grafana.tailnet.example.com:443", 200},
		{"phone allowed app", traefik, "/auth", "100.64.0.20", "grafana.tailnet.example.com", 200},
		{"phone other app", traefik, "/auth", "100.64.0.20", "admin.tailnet.example.com", 403},
		{"query app overrides host", traefik, "/auth?app=admin", "100.64.0.20", "grafana.tailnet.example.com", 403},
		{"client on client host", traefik, "/auth?app=reports", "100.64.0.30", "reports.acme.example.com", 200},
		{"client on tailnet host", traefik, "/auth?app=reports", "100.64.0.30", "reports.tailnet.example.com", 403},
		{"explicit tier", traefik, "/auth?app=reports&tier=client-acme", "100.64.0.30", "", 200},
		{"no capability", traefik, "/auth?app=grafana", "100.64.0.40", "grafana.tailnet.example.com", 403},
		{"not a peer (LAN IP)", traefik, "/auth?app=grafana", "203.0.113.50", "grafana.tailnet.example.com", 403},
		{"untrusted proxy", "172.18.0.1:5555", "/auth?app=grafana", "100.64.0.10", "grafana.tailnet.example.com", 403},
		{"no XFF", traefik, "/auth?app=grafana", "", "grafana.tailnet.example.com", 403},
		{"garbage XFF", traefik, "/auth?app=grafana", "not-an-ip", "grafana.tailnet.example.com", 403},
		{"rightmost XFF wins", traefik, "/auth?app=grafana", "100.64.0.10, 100.64.0.40", "grafana.tailnet.example.com", 403},
		{"unknown suffix, no tier", traefik, "/auth", "100.64.0.10", "grafana.other.example.net", 403},
		{"bad app name", traefik, "/auth?app=Who%20Ami", "100.64.0.10", "grafana.tailnet.example.com", 403},
		{"star is not an app", traefik, "/auth?app=*", "100.64.0.10", "grafana.tailnet.example.com", 403},
	}
	for _, c := range cases {
		w := doAuth(s, c.remote, c.target, c.xff, c.xfh, nil)
		if w.Code != c.code {
			t.Errorf("%s: code %d want %d (%s)", c.name, w.Code, c.code, strings.TrimSpace(w.Body.String()))
		}
	}
}

func TestAuthHeaders(t *testing.T) {
	fw := &fakeWhoIs{byIP: map[string]*WhoIs{
		"100.64.0.10": loadFixture(t, "whois-admin.json"),
		"100.64.0.30": loadFixture(t, "whois-client-net.json"),
	}}
	s := testServer(t, fw)
	w := doAuth(s, "10.0.1.7:1", "/auth?app=grafana", "100.64.0.10", "grafana.tailnet.example.com", nil)
	if got := w.Header().Get("X-Tailscale-User"); got != "alice@example.com" {
		t.Errorf("user %q", got)
	}
	if got := w.Header().Get("X-Tailscale-Node"); got != "laptop.tailnet-example.ts.net" {
		t.Errorf("node %q", got)
	}
	if _, ok := w.Header()["X-Tailscale-Tags"]; !ok {
		t.Error("X-Tailscale-Tags must always be present (possibly empty)")
	}
	w = doAuth(s, "10.0.1.7:1", "/auth?app=reports&tier=client-acme", "100.64.0.30", "", nil)
	if w.Code != 200 || w.Header().Get("X-Tailscale-User") != "" || w.Header().Get("X-Tailscale-Tags") != "tag:client-acme-net" {
		t.Errorf("tagged node: code=%d user=%q tags=%q", w.Code, w.Header().Get("X-Tailscale-User"), w.Header().Get("X-Tailscale-Tags"))
	}
}

func TestAuthLocalAPIError(t *testing.T) {
	s := testServer(t, &fakeWhoIs{err: errors.New("dial unix: no such file")})
	if w := doAuth(s, "10.0.1.7:1", "/auth?app=grafana", "100.64.0.10", "grafana.tailnet.example.com", nil); w.Code != 503 {
		t.Errorf("LocalAPI failure must fail closed with 503, got %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/auth?app=grafana", nil)
	r.RemoteAddr = "10.0.1.7:1"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestCache(t *testing.T) {
	fw := &fakeWhoIs{byIP: map[string]*WhoIs{"100.64.0.20": loadFixture(t, "whois-phone.json")}}
	c := NewCache(fw, 15*time.Second)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	ip := netip.MustParseAddr("100.64.0.20")
	for i := 0; i < 3; i++ {
		if _, err := c.WhoIs(context.Background(), ip); err != nil {
			t.Fatal(err)
		}
	}
	if fw.calls != 1 {
		t.Fatalf("calls=%d want 1 (cached)", fw.calls)
	}
	now = now.Add(16 * time.Second)
	_, _ = c.WhoIs(context.Background(), ip)
	if fw.calls != 2 {
		t.Fatalf("calls=%d want 2 after TTL", fw.calls)
	}
	// Negative results are cached shortly (5 s), other errors never.
	unknown := netip.MustParseAddr("100.64.0.99")
	_, err := c.WhoIs(context.Background(), unknown)
	_, _ = c.WhoIs(context.Background(), unknown)
	if !errors.Is(err, ErrNotPeer) || fw.calls != 3 {
		t.Fatalf("negative cache: err=%v calls=%d", err, fw.calls)
	}
	now = now.Add(6 * time.Second)
	_, _ = c.WhoIs(context.Background(), unknown)
	if fw.calls != 4 {
		t.Fatalf("negative entry must expire after 5s: calls=%d", fw.calls)
	}
	fw.err = errors.New("boom")
	other := netip.MustParseAddr("100.64.0.98")
	_, _ = c.WhoIs(context.Background(), other)
	_, _ = c.WhoIs(context.Background(), other)
	if fw.calls != 6 {
		t.Fatalf("errors must not be cached: calls=%d", fw.calls)
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string, string) string {
		return func(k, def string) string {
			if v, ok := m[k]; ok {
				return v
			}
			return def
		}
	}
	const cp, ts = "example.com/cap/apps", "tailnet.example.com=tailnet"
	full := func(extra map[string]string) map[string]string {
		m := map[string]string{"TSAUTH_TRUSTED_PROXIES": "10.0.1.0/24", "TSAUTH_CAPABILITY": cp, "TSAUTH_TIER_SUFFIXES": ts}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	if _, err := LoadConfig(env(nil)); err == nil {
		t.Error("missing TSAUTH_TRUSTED_PROXIES must fail")
	}
	for _, k := range []string{"TSAUTH_TRUSTED_PROXIES", "TSAUTH_CAPABILITY", "TSAUTH_TIER_SUFFIXES"} {
		m := full(nil)
		delete(m, k)
		if _, err := LoadConfig(env(m)); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("missing %s must fail naming the variable, got %v", k, err)
		}
	}
	if _, err := LoadConfig(env(full(map[string]string{"TSAUTH_TIER_SUFFIXES": " , "}))); err == nil {
		t.Error("empty TSAUTH_TIER_SUFFIXES entries must fail")
	}
	if _, err := LoadConfig(env(full(map[string]string{"TSAUTH_CACHE_TTL": "5m"}))); err == nil {
		t.Error("cache TTL above 30s must fail")
	}
	if _, err := LoadConfig(env(full(map[string]string{"TSAUTH_TIER_SUFFIXES": "x.example.net=*"}))); err == nil {
		t.Error("tier * must not be configurable for a suffix")
	}
	c, err := LoadConfig(env(full(map[string]string{"TSAUTH_TRUSTED_PROXIES": "10.0.1.7/24"})))
	if err != nil || c.TrustedProxies[0].String() != "10.0.1.0/24" || c.TierSuffixes["tailnet.example.com"] != "tailnet" || c.CacheTTL != 15*time.Second || c.Capability != cp {
		t.Errorf("defaults: %+v %v", c, err)
	}
}

// TestLocalAPI runs the real client against a fake tailscaled on a unix socket.
func TestLocalAPI(t *testing.T) {
	dir, err := os.MkdirTemp("", "tsa")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := os.ReadFile(filepath.Join("testdata", "whois-admin.json"))
	var gotHost, gotAddr string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/localapi/v0/whois":
			gotHost, gotAddr = r.Host, r.URL.Query().Get("addr")
			if strings.HasPrefix(gotAddr, "100.64.0.10:") || strings.HasPrefix(gotAddr, "[fd7a:115c:a1e0::10]:") {
				_, _ = w.Write(admin)
				return
			}
			if strings.HasPrefix(gotAddr, "100.64.0.66:") {
				http.Error(w, "boom", 500)
				return
			}
			http.Error(w, "no match for IP:port", http.StatusNotFound)
		case "/localapi/v0/status":
			_, _ = w.Write([]byte(`{"BackendState":"Running"}`))
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	api := NewLocalAPI(sock, 2*time.Second)
	ctx := context.Background()
	w, err := api.WhoIs(ctx, netip.MustParseAddr("100.64.0.10"))
	if err != nil || w.UserProfile.LoginName != "alice@example.com" {
		t.Fatalf("whois: %v %+v", err, w)
	}
	if gotHost != localAPIHost || gotAddr != "100.64.0.10:1" {
		t.Errorf("host=%q addr=%q", gotHost, gotAddr)
	}
	if _, err := api.WhoIs(ctx, netip.MustParseAddr("fd7a:115c:a1e0::10")); err != nil || gotAddr != "[fd7a:115c:a1e0::10]:1" {
		t.Errorf("ipv6: %v addr=%q", err, gotAddr)
	}
	if _, err := api.WhoIs(ctx, netip.MustParseAddr("100.64.0.1")); !errors.Is(err, ErrNotPeer) {
		t.Errorf("404 must map to ErrNotPeer, got %v", err)
	}
	if _, err := api.WhoIs(ctx, netip.MustParseAddr("100.64.0.66")); err == nil || errors.Is(err, ErrNotPeer) {
		t.Errorf("500 must be a hard error, got %v", err)
	}
	if err := api.Ping(ctx); err != nil {
		t.Errorf("ping: %v", err)
	}
	if err := NewLocalAPI(filepath.Join(dir, "missing.sock"), time.Second).Ping(ctx); err == nil {
		t.Error("ping on a missing socket must fail")
	}
}
