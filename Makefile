# PatchProof developer shortcuts. `make serve` is the one-command local run.

PY := .venv/bin/python
PORT ?= 8000

.PHONY: setup test lint types web serve serve-synthetic docker docker-run

setup: ## create the virtualenv and install Python and web dependencies
	python3 -m venv .venv
	.venv/bin/pip install -e ".[dev]"
	npm --prefix web ci

test: ## run the Python test suite
	$(PY) -m pytest -q

lint:
	.venv/bin/ruff check . && .venv/bin/ruff format --check .
	npm --prefix web run lint

types: ## strict type check (needs the graph and observability extras)
	.venv/bin/pip install -q -e ".[dev,graph,observability]"
	.venv/bin/mypy

web: ## build the web UI into web/dist
	npm --prefix web run build

serve: web ## build the UI and serve the API and UI on http://localhost:$(PORT)
	.venv/bin/uvicorn patchproof.api.app:app --port $(PORT)

serve-synthetic: web ## same, but also offer the offline fake provider (development only; not results)
	PATCHPROOF_ALLOW_SYNTHETIC=1 PATCHPROOF_DB=.data/dev.sqlite \
		.venv/bin/uvicorn patchproof.api.app:app --port $(PORT)

docker:
	docker build -t patchproof .

docker-run:
	docker run --rm -p $(PORT):8000 --env-file .env patchproof
