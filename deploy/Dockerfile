# Stage 1: Build static Go binary
FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/asgard ./cmd/asgard

# Stage 2: Minimal non-root runtime image
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S asgard \
    && adduser -S -G asgard asgard \
    && mkdir -p /data \
    && chown -R asgard:asgard /data

COPY --from=builder /out/asgard /usr/local/bin/asgard

USER asgard
WORKDIR /home/asgard

EXPOSE 8080 8081

ENTRYPOINT ["/usr/local/bin/asgard"]
