# 0004 — Dual-Listener Asgard Server, Traefik v3 ForwardAuth, and Isolated Internal Network

Asgard binds two distinct HTTP listeners—a **public listener** (`:8080`) routed by Traefik for login, portal, and admin UI/API, and an **internal-only listener** (`:8081`) strictly hosting `/api/auth/verify`, `/healthz`, and `/readyz` on an isolated Docker network—while protected apps sit on an `internal: true` Docker network behind a Traefik v3 middleware chain and a read-only `docker-socket-proxy`. Separating the `ForwardAuth` endpoint onto a non-routed internal listener and stripping client-supplied `X-Asgard-*` headers in Traefik prevents external callers from probing the verification endpoint directly or spoofing trusted identity headers.

## Considered Options

- **Single HTTP Port with IP/Path Filtering**: Exposes `:8080` to Traefik with `/api/auth/verify` blocked by Traefik router rules, which increases blast radius if a router rule is misconfigured.
- **Direct `/var/run/docker.sock` Mount on Traefik**: Simpler `docker-compose.yml`, but grants Traefik container root-equivalent control over the Docker host daemon.

## Consequences

- Traefik's `forwardAuth.address` points exclusively to `http://asgard:8081/api/auth/verify` over the internal network, and no Traefik router ever exposes port `8081`.
- Traefik's own dashboard runs behind the `asgard-forwardauth` middleware (*dogfooding*) rather than `--api.insecure=true`.
