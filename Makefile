SHELL := /bin/sh
GO := ./scripts/go.sh
BIN := ./.tools/bin
TOOL := sh scripts/tool-env.sh
export PATH := $(CURDIR)/.tools/bin:$(PATH)

.PHONY: bootstrap-go tools tools-check tools-smoke proto-generate contracts-check docs-check dev-env db-up db-down pki migrate run fmt fmt-check vet test test-integration test-db-tls test-e2e race build mod-verify staticcheck lint gosec vuln secrets trivy sbom check

bootstrap-go:
	./scripts/bootstrap-go.sh

tools: bootstrap-go
	./scripts/bootstrap-tools.sh

tools-check:
	./scripts/verify-tools.sh

tools-smoke:
	python3 scripts/tool-smoke.py

proto-generate:
	PATH="$(CURDIR)/.tools/bin:$$PATH" $(BIN)/buf generate api/proto --template buf.gen.yaml

contracts-check:
	sh scripts/check-contracts.sh

docs-check:
	python3 scripts/check-doc-links.py

dev-env:
	./scripts/dev-env.sh

.PHONY: postgres-image test-postgres-hardening
postgres-image: dev-env
	sh scripts/postgres-image.sh build

test-postgres-hardening:
	sh scripts/test-postgres-hardening.sh

db-up: postgres-image
	docker compose --env-file .env.local -f deploy/compose.yaml up -d postgres

db-down: dev-env
	docker compose --env-file .env.local -f deploy/compose.yaml down

pki:
	$(GO) run ./cmd/dev-pki

migrate:
	$(GO) run ./cmd/migrate-auth

run:
	./scripts/dev-up.sh

test-integration:
	./scripts/test-postgres.sh

test-db-tls:
	sh scripts/test-postgres-tls.sh

test-e2e:
	./scripts/e2e-smoke.sh

.PHONY: load-smoke load-steady fuzz test-sdk-live test-resilience test-backup-restore test-authorization-mutations
test-authorization-mutations: db-up
	sh scripts/test-authorization-mutations.sh

test-backup-restore:
	sh scripts/test-backup-restore.sh

test-resilience:
	sh scripts/test-resilience.sh

test-sdk-live:
	sh scripts/test-sdk-live.sh

load-smoke:
	python3 scripts/load-local.py --rate 10 --seconds 60 --output evidence/load-smoke.json

load-steady:
	python3 scripts/load-local.py --rate 100 --seconds 300 --output evidence/load-steady.json

fuzz:
	$(GO) test ./internal/platform/httpx -run '^$$' -fuzz '^FuzzDecodeStrictJSON$$' -fuzztime 10s -parallel 4
	$(GO) test ./internal/platform/secureid -run '^$$' -fuzz '^FuzzOpaqueToken$$' -fuzztime 10s -parallel 4
	$(GO) test ./internal/orders/pep -run '^$$' -fuzz '^FuzzSessionCookie$$' -fuzztime 10s -parallel 4
	$(GO) test ./internal/edge -run '^$$' -fuzz '^FuzzOrderRoute$$' -fuzztime 10s -parallel 4
	$(GO) test ./sdk/pep -run '^$$' -fuzz '^FuzzDecisionBinding$$' -fuzztime 10s -parallel 4
	$(GO) test ./internal/auth/transport/grpcapi -run '^$$' -fuzz '^FuzzCheckRequest$$' -fuzztime 10s -parallel 4

fmt:
	$(GO) fmt ./...

fmt-check:
	@set -eu; files="$$("$(CURDIR)/scripts/gofmt.sh" -l .)"; if [ -n "$$files" ]; then printf '%s\n' "$$files"; exit 1; fi

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

build:
	$(GO) build ./...
	mkdir -p dist
	$(GO) build -trimpath -o dist/auth-service ./cmd/auth-service
	$(GO) build -trimpath -o dist/demo-orders-service ./cmd/demo-orders-service
	$(GO) build -trimpath -o dist/demo-edge ./cmd/demo-edge
	$(GO) build -trimpath -o dist/migrate-auth ./cmd/migrate-auth

mod-verify:
	$(GO) mod verify

staticcheck:
	$(TOOL) $(BIN)/staticcheck ./...

lint:
	$(TOOL) $(BIN)/golangci-lint run --config .golangci.yml

gosec:
	$(TOOL) $(BIN)/gosec -severity medium -confidence medium ./...

vuln:
	$(TOOL) $(BIN)/govulncheck ./...

secrets:
	$(BIN)/gitleaks dir --redact --config .gitleaks.toml .

trivy:
	$(BIN)/trivy fs --scanners vuln,misconfig,secret --skip-dirs .tools --skip-dirs evidence --skip-dirs .local --skip-dirs deploy/pki/generated --skip-dirs dist --skip-files .env.local --exit-code 1 .

sbom:
	mkdir -p evidence
	$(TOOL) $(BIN)/cyclonedx-gomod mod -licenses -test -json -output evidence/go.mod.cdx.json

check: tools-check contracts-check docs-check fmt-check vet test race build mod-verify staticcheck lint gosec vuln secrets trivy sbom tools-smoke test-audit-check
	@echo 'PASS: source security pipeline completed; runtime/release gates are separate.'

.PHONY: audit-check test-audit-check evidence postgres-image-check verify-local test-acceptance
.PHONY: verify
verify: verify-local

verify-local:
	$(MAKE) -j1 check test-integration test-db-tls test-acceptance test-sdk-live
	@echo 'PASS: local assignment acceptance; extended and production gates are separate.'

test-acceptance:
	@set -eu; umask 077; mkdir -p .local; tmp=$$(mktemp -d .local/acceptance.XXXXXXXX); \
	trap 'rm -f "$$tmp/audit.json"; rmdir "$$tmp"' EXIT; \
	python3 scripts/audit-check.py --snapshot "$$tmp/audit.json"; \
	$(MAKE) test-e2e; \
	python3 scripts/audit-check.py --baseline "$$tmp/audit.json" --output evidence/assignment-audit.json

audit-check:
	python3 scripts/audit-check.py

test-audit-check:
	python3 scripts/test-audit-check.py

postgres-image-check: postgres-image
	mkdir -p evidence
	$(BIN)/trivy image --image-src docker --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --format json --output evidence/postgres-image-hardened-trivy.json "$$(sh scripts/postgres-image.sh name)"

evidence: build sbom
	sh scripts/collect-evidence.sh
