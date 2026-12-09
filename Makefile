.PHONY: web-install web-typecheck web-build test vet build compose-config up down verify-e2e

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

up:
	docker compose -f deploy/docker-compose.yml up -d --build

down:
	docker compose -f deploy/docker-compose.yml down

verify-e2e:
	./scripts/verify-e2e.sh
