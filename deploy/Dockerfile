# Stage 1: Build embedded React SPA
FROM node:22-alpine AS web-builder

WORKDIR /web
COPY web/package.json web/package-lock.json* ./
RUN npm ci

COPY web/ ./
RUN npm run build

# Stage 2: Build static Go binary with embedded SPA
FROM golang:1.26-alpine AS go-builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /web/dist ./web/dist

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/asgard ./cmd/asgard

# Stage 3: Minimal non-root runtime image
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S asgard \
    && adduser -S -G asgard asgard \
    && mkdir -p /data \
    && chown -R asgard:asgard /data

COPY --from=go-builder /out/asgard /usr/local/bin/asgard

USER asgard
WORKDIR /home/asgard

EXPOSE 8080 8081

ENTRYPOINT ["/usr/local/bin/asgard"]
