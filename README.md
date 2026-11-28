# tsauth

A small [Traefik forwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/) backend that decides **per app** whether a Tailscale peer may reach a service, using [Tailscale grant app capabilities](https://tailscale.com/kb/1324/grants) as the policy source.

## What and why

You run several web apps behind Traefik and want them reachable only from your tailnet, with access to each app controlled centrally in the Tailscale policy file rather than in every app (or in per-app Traefik IP allowlists that go stale).

tsauth sits behind Traefik. For each request it:

1. takes the client address Traefik saw (`X-Forwarded-For`),
2. asks the local `tailscaled` which node and user own that address (LocalAPI `whois`),
3. reads the node's peer capabilities towards the host running tsauth (`CapMap`), and
4. allows the request only if a capability value grants the requested **app** in (one of) the requested **tier(s)**.

Your policy file is then the single place that says who can open what:

```jsonc
// Tailscale policy file (HuJSON)
"grants": [
  {
    "src": ["group:family"],
    "dst": ["tag:docker-host"],
    "app": {
      "example.com/cap/apps": [{"tier": "tailnet", "apps": ["wiki", "grafana"]}]
    }
  },
  {
    "src": ["group:admins"],
    "dst": ["tag:docker-host"],
    "app": {
      "example.com/cap/apps": [{"tier": "*", "apps": ["*"]}]
    }
  }
]
```

The capability name (`example.com/cap/apps`) is yours to choose; use a domain you control. It must be the same in the policy and in `TSAUTH_CAPABILITY`.

## The /auth contract

`GET /auth[?app=<app>][&tier=<tier>[,<tier>...]]`

* `200` and headers `X-Tailscale-User` (login name, empty for tagged nodes), `X-Tailscale-Node` (FQDN) and `X-Tailscale-Tags` (comma separated). All three are always set so Traefik's `authResponseHeaders` replaces any client-sent copies. `X-Tailscale-Tier` carries the requested tier that matched; list it in `authResponseHeaders` too if your app reads it (otherwise a client-sent copy passes through).
* `403` denied (unknown peer, no matching grant, request not from a trusted proxy, bad input).
* `503` tailscaled's LocalAPI failed. tsauth fails closed.
* `405` for methods other than GET/HEAD.

How app and tier are chosen:

* `?app=` / `?tier=` if given, otherwise
* app = first DNS label of `X-Forwarded-Host`, tier = the entry of `TSAUTH_TIER_SUFFIXES` matching the rest of the host.
  With `TSAUTH_TIER_SUFFIXES=tailnet.example.com=tailnet`, `wiki.tailnet.example.com` is app `wiki`, tier `tailnet`.

`?tier=` may list several tiers, comma separated, e.g. `?app=reports&tier=tailnet,client-acme`, for an app that more than one tier may open. Spaces around elements are trimmed. An empty element, more than 8 tiers, or `*` in the list is rejected with `403` (`*` would ask for every tier; it is only meaningful in a capability value). A host-derived tier is always a single tier.

Matching rule: a capability value allows the request iff its `tier` equals one of the requested tiers or is `"*"`, **and** its `apps` contains the requested app or `"*"`. Requested tiers are tried in order; the first one granted is logged as `matched` and returned in `X-Tailscale-Tier`. Values without a `tier`, or that do not parse, never match. App and tier names must match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`. `*` cannot be configured as a suffix tier.

Capability value schema:

```json
{"tier": "tailnet", "apps": ["wiki", "grafana"]}
```

`scope` is accepted but ignored. Every decision is logged to stdout:

```
allow ip=100.64.0.10 app=wiki tier=tailnet matched=tailnet node=laptop.tailnet-example.ts.net user=alice@example.com tags= reason="granted tier=* apps=*"
allow ip=100.64.0.30 app=reports tier=tailnet,client-acme matched=client-acme node=router.tailnet-example.ts.net user= tags=tag:client-acme-net reason="granted tier=client-acme apps=reports"
deny code=403 ip=100.64.0.20 app=admin tier=tailnet reason="node=phone... user=alice@example.com tags=: no grant for tier=tailnet app=admin"
```

Other endpoints: `/healthz` (process is up) and `/readyz` (tailscaled's LocalAPI answers). The binary also has `-healthcheck` (probes `/readyz` on the local listener; for Docker healthchecks on a shell-less image) and `-version`.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `TSAUTH_CAPABILITY` | yes | none | Capability name to check, e.g. `example.com/cap/apps` |
| `TSAUTH_TIER_SUFFIXES` | yes | none | `suffix=tier,...` mapping the host suffix to a tier when `?tier=` is not given, e.g. `tailnet.example.com=tailnet,acme.example.com=client-acme` |
| `TSAUTH_TRUSTED_PROXIES` | yes | none | Comma separated CIDRs allowed to call `/auth` (the reverse proxy's network) |
| `TSAUTH_CACHE_TTL` | no | `15s` | whois cache. Max `30s`, `0s` disables. Unknown IPs are cached at most 5s, errors never. Policy changes take effect within this time |
| `TSAUTH_LISTEN` | no | `:8080` | Listen address |
| `TSAUTH_SOCKET` | no | `/var/run/tailscale/tailscaled.sock` | tailscaled LocalAPI socket |

tsauth refuses to start, with an error naming the variable, if a required one is unset or invalid. There are deliberately no built-in policy defaults.

## Threat model and deployment notes

* **Only the reverse proxy may reach tsauth.** Do not publish its port. Keep it on a private Docker network shared with Traefik. As defence in depth tsauth answers `403` to any peer outside `TSAUTH_TRUSTED_PROXIES`.
* **X-Forwarded-For trust.** The client identity is whatever address Traefik reports. tsauth only believes `X-Forwarded-For` from a trusted proxy, and uses only the **rightmost** entry (the hop your proxy appended). Keep Traefik's forwardAuth `trustForwardHeader` at its default `false`, so Traefik sends the TCP peer it saw rather than a client-supplied header. If another proxy or load balancer sits in front of Traefik, the client address Traefik sees is that proxy's, and this model does not work unless the connection preserves the source address.
* **The source address must be the tailnet address.** If tailscaled SNATs forwarded traffic (for example subnet routing with SNAT enabled, or Docker bridge NAT in front of Traefik), Traefik sees a local address and every request is denied as "not a tailnet peer". Make sure the real tailscale source IP reaches Traefik (for instance `tailscale set --snat-subnet-routes=false`, or run Traefik with host networking).
* **Mount the tailscaled socket read-only**, and mount its **directory**, not the socket file, because tailscaled recreates the socket on restart and a file bind mount goes stale. The LocalAPI is a powerful interface; tsauth only issues `whois` and `status` reads, but the container runs as an unprivileged user with a read-only root filesystem, no capabilities and no network egress needs.
* **Fails closed.** Missing identity, malformed capability values, unknown peers and LocalAPI errors are all denials.
* **Grants are per destination.** `CapMap` holds the capabilities the source node has towards the host running tsauth, so `dst` in your grants must include that host (use a tag). Run one tsauth per Docker host.
* tsauth does not terminate TLS, authenticate users itself, or protect against someone who already holds a trusted tailnet identity with a matching grant.

## Traefik

Middleware via the file provider:

```yaml
# dynamic/tsauth.yml
http:
  middlewares:
    tsauth:
      forwardAuth:
        address: http://tsauth:8080/auth
        trustForwardHeader: false          # keep false
        authResponseHeaders:
          - X-Tailscale-User
          - X-Tailscale-Node
          - X-Tailscale-Tags
    # Per-app override when the subdomain differs from the capability's app name,
    # or the host is not covered by TSAUTH_TIER_SUFFIXES. Several tiers may open one app:
    tsauth-reports:
      forwardAuth:
        address: http://tsauth:8080/auth?app=reports&tier=tailnet,client-acme
        authResponseHeaders: [X-Tailscale-User, X-Tailscale-Node, X-Tailscale-Tags, X-Tailscale-Tier]
```

Or with Docker labels on an app:

```yaml
services:
  wiki:
    image: example/wiki
    networks: [proxy]
    labels:
      - traefik.enable=true
      - traefik.http.routers.wiki.rule=Host(`wiki.tailnet.example.com`)
      - traefik.http.routers.wiki.middlewares=tsauth@file
      # or define the middleware in labels instead of the file provider:
      # - traefik.http.middlewares.tsauth.forwardauth.address=http://tsauth:8080/auth
      # - traefik.http.middlewares.tsauth.forwardauth.authResponseHeaders=X-Tailscale-User,X-Tailscale-Node,X-Tailscale-Tags
```

Point `*.tailnet.example.com` DNS at the host's tailscale address so only tailnet peers can even resolve a route to it.

## Docker Compose

```yaml
services:
  tsauth:
    image: ghcr.io/mavidser/tsauth:1.0.0   # pin the digest too: ...:1.0.0@sha256:<digest>
    restart: unless-stopped
    environment:
      TSAUTH_CAPABILITY: example.com/cap/apps
      TSAUTH_TIER_SUFFIXES: tailnet.example.com=tailnet
      TSAUTH_TRUSTED_PROXIES: 172.20.0.0/16     # the Docker network Traefik is on
    volumes:
      - /var/run/tailscale:/var/run/tailscale:ro
    user: "65532:65532"
    read_only: true
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    mem_limit: 32m
    pids_limit: 64
    networks: [proxy]
    healthcheck:
      test: ["CMD", "/tsauth", "-healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 5s

networks:
  proxy:
    external: true     # same network as Traefik; subnet must be inside TSAUTH_TRUSTED_PROXIES
```

Note the socket is owned by root with mode 0666 on typical Linux installs. If yours is stricter, adjust permissions or the container's group rather than running tsauth as root.

## Build and test

```sh
go vet ./... && go test ./...
docker build -t tsauth --build-arg VERSION=dev .
```

Pushing a `v*` tag runs the release workflow: tests, a multi-arch (amd64, arm64) image on distroless `static` nonroot pushed to `ghcr.io/<owner>/tsauth`, SBOM and provenance attestations, and a keyless cosign signature. Verify with:

```sh
cosign verify ghcr.io/mavidser/tsauth@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/mavidser/tsauth/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License

MIT, see [LICENSE](LICENSE).
