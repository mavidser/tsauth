package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrNotPeer means tailscaled does not know the address (not a tailnet peer, or not visible to this node).
var ErrNotPeer = errors.New("not a tailnet peer")

// WhoIser resolves a tailnet address to its node, user and capabilities.
type WhoIser interface {
	WhoIs(ctx context.Context, ip netip.Addr) (*WhoIs, error)
}

// LocalAPI talks to tailscaled over its unix socket (mounted read-only into the container).
type LocalAPI struct {
	client *http.Client
}

// localAPIHost is the Host tailscaled's LocalAPI expects on its unix socket.
const localAPIHost = "local-tailscaled.sock"

func NewLocalAPI(socket string, timeout time.Duration) *LocalAPI {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}
	return &LocalAPI{client: &http.Client{Transport: tr, Timeout: timeout}}
}

func (l *LocalAPI) get(ctx context.Context, pathQuery string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+localAPIHost+pathQuery, nil)
	if err != nil {
		return nil, err
	}
	return l.client.Do(req)
}

// WhoIs calls /localapi/v0/whois?addr=<ip>:1 (any port works; tailscaled matches on the IP).
func (l *LocalAPI) WhoIs(ctx context.Context, ip netip.Addr) (*WhoIs, error) {
	addr := netip.AddrPortFrom(ip, 1).String() // [v6]:1 for IPv6
	resp, err := l.get(ctx, "/localapi/v0/whois?addr="+url.QueryEscape(addr))
	if err != nil {
		return nil, fmt.Errorf("localapi whois: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("localapi whois: read: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotPeer
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("localapi whois: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var w WhoIs
	if err := json.Unmarshal(body, &w); err != nil {
		return nil, fmt.Errorf("localapi whois: decode: %w", err)
	}
	return &w, nil
}

// Ping checks that tailscaled answers on the socket (readiness).
func (l *LocalAPI) Ping(ctx context.Context) error {
	resp, err := l.get(ctx, "/localapi/v0/status?peers=false")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("localapi status: HTTP %d", resp.StatusCode)
	}
	return nil
}

// Cache memoises whois results per IP for a short TTL (policy changes take effect within TTL).
// Errors other than ErrNotPeer are never cached; ErrNotPeer is cached for at most negTTL.
type Cache struct {
	next   WhoIser
	ttl    time.Duration
	negTTL time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[netip.Addr]cacheEntry
}

type cacheEntry struct {
	w   *WhoIs
	err error
	exp time.Time
}

func NewCache(next WhoIser, ttl time.Duration) *Cache {
	neg := 5 * time.Second
	if ttl < neg {
		neg = ttl
	}
	return &Cache{next: next, ttl: ttl, negTTL: neg, max: 4096, now: time.Now, entries: map[netip.Addr]cacheEntry{}}
}

func (c *Cache) WhoIs(ctx context.Context, ip netip.Addr) (*WhoIs, error) {
	if c.ttl <= 0 {
		return c.next.WhoIs(ctx, ip)
	}
	now := c.now()
	c.mu.Lock()
	e, ok := c.entries[ip]
	c.mu.Unlock()
	if ok && now.Before(e.exp) {
		return e.w, e.err
	}
	w, err := c.next.WhoIs(ctx, ip)
	var exp time.Time
	switch {
	case err == nil:
		exp = now.Add(c.ttl)
	case errors.Is(err, ErrNotPeer):
		exp = now.Add(c.negTTL)
	default:
		return nil, err
	}
	c.mu.Lock()
	if len(c.entries) >= c.max {
		for k, v := range c.entries {
			if !now.Before(v.exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			c.entries = map[netip.Addr]cacheEntry{}
		}
	}
	c.entries[ip] = cacheEntry{w: w, err: err, exp: exp}
	c.mu.Unlock()
	return w, err
}
