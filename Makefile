# Основные команды разработки DockCIS
.PHONY: build test lint security up down demo demo-fix

build:
	cd agent && go build -o ../bin/dockcis-agent ./cmd/dockcis-agent

test:
	cd agent && go test -race -cover ./...
	cd analyzer && python -m pytest --cov=dockcis --cov-report=term

lint:
	cd agent && gofmt -l . && go vet ./...
	cd analyzer && ruff check . && ruff format --check .

security:
	cd agent && gosec ./... && govulncheck ./...
	cd analyzer && bandit -r dockcis -c pyproject.toml && pip-audit -r requirements.txt

up:
	docker compose up -d --build

down:
	docker compose down

demo:
	docker compose -f demo/docker-compose.yml up -d --build

demo-fix:
	docker compose -f demo/docker-compose.yml -f demo/docker-compose.remediated.yml up -d legacy-web
