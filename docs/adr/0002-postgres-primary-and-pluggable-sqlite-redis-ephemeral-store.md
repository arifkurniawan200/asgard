# 0002 — External PostgreSQL Source of Truth with Pluggable SQLite/Redis Ephemeral Store

Asgard separates durable persistence from hot-path verification: an **external managed PostgreSQL** database (`pgx/v5`) acts as the authoritative source of truth for users, groups, apps, policies, sessions, and audit logs, while a local pure-Go **SQLite** database (`modernc.org/sqlite` in WAL mode) acts as the default Fase 1 fast-path cache and rate-limiter behind a pluggable `port.EphemeralStore` interface, switchable to **Redis** (`CACHE_DRIVER=redis`) without changing domain logic. Because Traefik invokes `/api/auth/verify` on every incoming HTTP request, hitting a remote TLS-secured PostgreSQL instance across WAN on every verification would violate our P95 < 10 ms `ForwardAuth` latency target.

## Considered Options

- **Direct PostgreSQL Queries per `ForwardAuth` Request**: Simpler code with zero cache invalidation complexity, but adds 10–60+ ms WAN/TLS round-trip latency to every asset and API call behind Traefik.
- **Mandatory Redis Container in MVP**: Ready for multi-replica HA immediately, but adds operational footprint and an extra daemon when running single-node Docker Compose in Fase 1.

## Consequences

- All writes to sessions, users, groups, apps, and policies must commit to PostgreSQL first and immediately purge or update corresponding keys in `port.EphemeralStore` so session revocation and policy edits take effect immediately.
- In `CACHE_DRIVER=sqlite` mode, each Asgard instance holds a local cache file, making single-replica deployment the intended topology for Fase 1; scaling horizontally to multiple replicas requires switching `CACHE_DRIVER=redis`.
- If the local cache misses or becomes unavailable and PostgreSQL is also unreachable, `/api/auth/verify` fails closed (`503` / `401`) and never allows unverified traffic.
