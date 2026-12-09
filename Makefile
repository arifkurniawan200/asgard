.PHONY: web-install web-typecheck web-build test vet build compose-config up down verify-e2e deploy-prod deploy-tunnel

web-install:
	cd web && npm install

web-typecheck:
	cd web && npm run typecheck

web-build:
	cd web && npm run build

test:
	go test -race -v ./...

vet:
	go vet ./...

build: web-build
	CGO_ENABLED=0 go build -trimpath -o bin/asgard ./cmd/asgard

compose-config:
	docker compose -f deploy/docker-compose.yml config --quiet
	docker compose -f deploy/docker-compose.yml --profile redis config --quiet
	docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.prod.yml config --quiet
	CLOUDFLARE_TUNNEL_TOKEN=dummy docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tunnel.yml config --quiet

up:
	docker compose -f deploy/docker-compose.yml up -d --build

deploy-prod:
	./scripts/deploy.sh --mode prod

deploy-tunnel:
	./scripts/deploy.sh --mode tunnel

down:
	docker compose -f deploy/docker-compose.yml down

verify-e2e:
	./scripts/verify-e2e.sh
