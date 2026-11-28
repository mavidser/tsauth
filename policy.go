package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// WhoIs is the subset of tailscaled's LocalAPI /localapi/v0/whois response that tsauth uses
// (tailscale.com/client/tailscale/apitype.WhoIsResponse).
type WhoIs struct {
	Node struct {
		Name         string   `json:"Name"`
		ComputedName string   `json:"ComputedName"`
		Tags         []string `json:"Tags"`
	} `json:"Node"`
	UserProfile struct {
		LoginName   string `json:"LoginName"`
		DisplayName string `json:"DisplayName"`
	} `json:"UserProfile"`
	// Peer capabilities the source node has towards THIS node (from policy grants whose dst
	// includes this host). Each grant contributes one JSON value.
	CapMap map[string][]json.RawMessage `json:"CapMap"`
}

// CapEntry is one value of the example.com/cap/apps capability:
//
//	{"tier": "tailnet" | "client-<id>" | "*", "apps": ["<app>", ...] | ["*"], "scope": "network"|"devices"}
//
// scope is informational and not evaluated.
type CapEntry struct {
	Tier  string   `json:"tier"`
	Apps  []string `json:"apps"`
	Scope string   `json:"scope,omitempty"`
}

// Decision is the outcome of a capability check. Tier is the requested tier that matched (on allow).
type Decision struct {
	Allow  bool
	Reason string
	Tier   string
}

// Decide allows the request iff some value of capability capName has a tier in tiers (or "*") and
// lists app (or "*"). tiers are tried in order, so Tier is the first requested tier that is granted.
// Values that do not parse, or lack a tier, never match (fail closed).
func Decide(w *WhoIs, capName string, tiers []string, app string) Decision {
	if w == nil {
		return Decision{Reason: "no whois"}
	}
	vals := w.CapMap[capName]
	if len(vals) == 0 {
		return Decision{Reason: "capability " + capName + " absent"}
	}
	entries := make([]CapEntry, 0, len(vals))
	bad := 0
	for _, raw := range vals {
		var e CapEntry
		if err := json.Unmarshal(raw, &e); err != nil || e.Tier == "" {
			bad++
			continue
		}
		entries = append(entries, e)
	}
	for _, tier := range tiers {
		for _, e := range entries {
			if e.Tier != "*" && e.Tier != tier {
				continue
			}
			for _, a := range e.Apps {
				if a == "*" || a == app {
					return Decision{true, fmt.Sprintf("granted tier=%s apps=%s", e.Tier, strings.Join(e.Apps, ",")), tier}
				}
			}
		}
	}
	reason := fmt.Sprintf("no grant for tier=%s app=%s", strings.Join(tiers, ","), app)
	if bad > 0 {
		reason += fmt.Sprintf(" (%d malformed capability values ignored)", bad)
	}
	return Decision{Reason: reason}
}

// Identity headers passed to the app on allow. Always all three (possibly empty) so a client cannot
// inject its own: Traefik deletes authResponseHeaders from the request before copying ours.
func identityHeaders(w *WhoIs) (user, node, tags string) {
	node = strings.TrimSuffix(w.Node.Name, ".")
	if len(w.Node.Tags) > 0 {
		// Tagged nodes have no user identity (UserProfile is the "tagged-devices" placeholder).
		return "", node, strings.Join(w.Node.Tags, ",")
	}
	return w.UserProfile.LoginName, node, ""
}
