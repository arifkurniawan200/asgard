.PHONY: test vet build compose-config up down

test:
	go test -race -v ./...

vet:
	go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -o bin/asgard ./cmd/asgard

compose-config:
	docker compose -f deploy/docker-compose.yml config --quiet

up:
	docker compose -f deploy/docker-compose.yml up -d --build

down:
	docker compose -f deploy/docker-compose.yml down
