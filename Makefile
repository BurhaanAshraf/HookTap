.PHONY: up down logs migrate test-crypto build-cli

DATABASE_URL ?= postgres://postgres:postgres@localhost:5432/hooktap?sslmode=disable

up:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f

migrate:
	psql "$(DATABASE_URL)" -f migrations/0001_init.sql

test-crypto:
	go test -v ./services/server/internal/crypto/...

build-cli:
	cd cli/hooktap && go build -o bin/hooktap .
