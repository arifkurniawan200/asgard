# 0001 — Go Backend with Embedded React SPA in a Single Binary

Asgard uses a **Go 1.24** backend (`chi/v5`) serving an embedded **React + TypeScript + Vite + Tailwind CSS** Single Page Application via `embed.FS` compiled into a single static binary (`CGO_ENABLED=0`). This delivers sub-millisecond `ForwardAuth` overhead, low memory footprint (< 50 MB idle), and a single artifact aligned with Traefik's own Go ecosystem.

## Considered Options

- **TypeScript (Hono + Drizzle) + React/Vite**: Faster end-to-end type sharing across server and client, at the cost of higher baseline memory, Node/Bun runtime packaging, and slightly higher `ForwardAuth` tail latency under load.
- **Go Backend + Separate Static Frontend Container**: Decouples UI builds, but adds an extra container, extra Traefik routing rules, and cross-origin coordination for a small administrative UI.

## Consequences

- Shared request/response DTO contracts between Go handlers and TypeScript frontend must be kept synchronized in documentation and integration tests.
- Building the final binary or Docker image runs a two-stage pipeline (`npm run build` followed by `go build`), while local UI iteration uses Vite dev proxy against the Go server.
