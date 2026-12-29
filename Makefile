.PHONY: help install install-server install-dispatcher install-web install-viewer \
	check check-server check-dispatcher check-web check-viewer \
	test build-web build-viewer up down

help:
	@echo "CyberA monorepo targets:"
	@echo "  make install           Install Python and Node dependencies for all modules"
	@echo "  make check             Run all offline lint, typecheck, and unit test gates"
	@echo "  make check-server      Run server ruff, pytest, and web check gate"
	@echo "  make check-dispatcher  Run dispatcher ruff, pytest, and browser service tests"
	@echo "  make check-web         Run workbench typecheck and Vitest suite"
	@echo "  make check-viewer      Run standalone report-viewer tests and build"
	@echo "  make build-web         Build the React workbench production bundle"
	@echo "  make up                Start the local Docker Compose stack"
	@echo "  make down              Stop the local Docker Compose stack"

install: install-server install-dispatcher install-web install-viewer

install-server:
	cd server && uv sync --group dev

install-dispatcher:
	cd dispatcher && uv sync --package agent-dispatcher --group dev

install-web:
	bash server/scripts/local/frontend.sh ci

install-viewer:
	cd web/report-viewer && npm ci

check: check-server check-dispatcher check-viewer

test: check

check-server:
	bash server/scripts/check/gate.sh

check-dispatcher:
	bash dispatcher/scripts/check/gate.sh

check-web:
	bash server/scripts/local/frontend.sh check

check-viewer:
	cd web/report-viewer && npm test && npm run build

build-web:
	bash server/scripts/local/frontend.sh build

build-viewer:
	cd web/report-viewer && npm run build

up:
	docker compose -f deploy/local/compose.yaml up -d

down:
	docker compose -f deploy/local/compose.yaml down
