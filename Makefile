# SentinelForge — reproducible commands. Default profile: simulation (no cloud, no containers required).
SHELL := /bin/bash
PY ?= python3
export PYTHONPATH := $(CURDIR)/backend
SF := $(PY) cli/sf.py --inproc

.PHONY: help doctor bootstrap sim-up seed demo assess serve test test-integration test-e2e lint security-check \
        evidence report local-up local-down teardown package all

help: ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

doctor: ## check prerequisites and report what each profile can run here
	@bash scripts/doctor.sh

bootstrap: ## install pinned Python dependencies (user decides venv vs system)
	@bash scripts/bootstrap.sh

sim-up: ## create schema and seed simulated environment in var/
	@$(PY) -c "from sentinelforge.core import Platform as P; p=P(); p.create_schema(); s=p.Session(); print(p.seed(s)); s.commit()"

seed: sim-up ## alias: reseed simulation (destroys var/ state for the sim)

demo: sim-up ## scripted end-to-end demo via the CLI (assess -> plan -> approve -> execute -> verify -> report)
	@bash scripts/demo.sh

assess: ## run a full assessment through the API (in-process)
	@$(SF) assess

serve: ## run control plane on 127.0.0.1:8080 (UI at /ui/)
	@$(PY) -m uvicorn sentinelforge.api.app:create_app --factory --host 127.0.0.1 --port 8080

test: ## unit + integration + security + e2e tests with coverage and JUnit
	@mkdir -p var/test-results
	@$(PY) -m pytest -q -p no:cacheprovider --cov=sentinelforge --cov-report=term --cov-report=json:var/test-results/coverage.json \
	  --junitxml=var/test-results/junit.xml | tee var/test-results/pytest.txt; exit $${PIPESTATUS[0]}

test-integration: ## integration + security-negative tests only
	@$(PY) -m pytest -q -p no:cacheprovider tests/integration tests/security

test-e2e: ## end-to-end lifecycle and all scenarios
	@$(PY) -m pytest -q -p no:cacheprovider tests/e2e

lint: ## ruff lint (configuration in ruff.toml)
	@$(PY) -m ruff check backend cli scripts tests conftest.py

security-check: ## bandit SAST + secret pattern scan + dependency audit (if pip-audit installed)
	@bash scripts/security_check.sh

evidence: ## run evaluation pipeline -> evidence/runs/<UTC>/
	@$(PY) scripts/run_evidence.py

report: ## regenerate reports/FINAL_ENGINEERING_REPORT.{md,html} from latest run
	@$(PY) scripts/generate_report.py

local-up: ## local-core profile with containers (requires Docker/Podman; NOT verified in build env)
	@command -v docker >/dev/null || { echo "docker not found: local-core unavailable; use simulation profile"; exit 3; }
	@docker compose -p sentinelforge --profile core up -d

local-down: ## stop local-core containers for this project only
	@command -v docker >/dev/null || { echo "docker not found"; exit 3; }
	@docker compose -p sentinelforge --profile core down

teardown: ## remove only SentinelForge runtime state (var/); never touches other files or containers
	@rm -rf var/sentinelforge.db var/evidence-store var/lab-fs var/pki var/backups var/restore-tests var/vault-sim var/spool var/secrets var/evidence-run-* var/test-results
	@echo "removed SentinelForge runtime state under var/"

package: ## build ../SentinelForge_Complete.zip with manifest and checksum
	@bash scripts/package.sh

all: test evidence report package
