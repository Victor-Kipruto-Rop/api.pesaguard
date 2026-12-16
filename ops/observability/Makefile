.DEFAULT_GOAL := help
SHELL := /bin/bash

.PHONY: help validate test up down provision

help:
	@echo "PesaGuard independent VPS monitoring"
	@echo "  make validate   Validate Compose, rules, alert routing and service configs"
	@echo "  make test       Run focused heartbeat and provisioning tests"
	@echo "  make up         Deploy/update the independent monitoring stack"
	@echo "  make down       Stop the stack while preserving named volumes"
	@echo "  make provision  Provision Better Stack monitors and heartbeats"

validate:
	bash scripts/monitoring/validate.sh

test:
	PYTHONPATH=scripts/monitoring python3 -m pytest -q scripts/monitoring/test_*.py

up:
	bash scripts/monitoring/up.sh

down:
	bash scripts/monitoring/down.sh

provision:
	python3 scripts/monitoring/provision_betterstack.py
