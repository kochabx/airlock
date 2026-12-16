GO ?= go
export GOWORK := off
export CGO_ENABLED := 0

.PHONY: build build-go test test-go test-pg vet lint fix fix-check policy-test bench bench-e2e ui-install ui-build ui-check
build: ui-build build-go

build-go:
	$(GO) build -buildvcs=false ./...

# The race detector needs cgo; everything else builds without it.
# AIRLOCK_UI_REQUIRED makes the console tests fail instead of skipping
# when the bundle is missing.
test: ui-build test-go

test-go:
	CGO_ENABLED=1 AIRLOCK_UI_REQUIRED=1 $(GO) test -race ./...

# Management console (web/, React + Vite, Node >= 26.15.0). The bundle is
# embedded from internal/ingress/ui/dist and is not committed.
NPM ?= npm
web/node_modules/.package-lock.json: web/package.json web/package-lock.json
	cd web && $(NPM) ci --no-audit --no-fund
ui-install: web/node_modules/.package-lock.json

ui-build: ui-install
	cd web && $(NPM) run build

# Type check, lint, and unit tests of the console.
ui-check: ui-install
	cd web && $(NPM) run check && $(NPM) run check:types && $(NPM) run lint && $(NPM) test

# Store tests against a throwaway PostgreSQL in Docker.
PG_IMAGE ?= postgres:18.6-alpine
test-pg:
	@set -eu; \
	cleanup() { docker rm -f airlock-test-pg >/dev/null 2>&1 || true; }; \
	trap cleanup EXIT INT TERM; \
	cleanup; \
	docker run -d --rm --name airlock-test-pg -e POSTGRES_USER=airlock -e POSTGRES_PASSWORD=airlock -e POSTGRES_DB=airlock -p 127.0.0.1:55432:5432 $(PG_IMAGE) >/dev/null; \
	ready=0; \
	for i in $$(seq 1 30); do \
		if docker exec airlock-test-pg pg_isready -h 127.0.0.1 -U airlock -q; then ready=1; break; fi; \
		sleep 1; \
	done; \
	if [ "$$ready" -ne 1 ]; then echo "PostgreSQL did not become ready in time" >&2; exit 1; fi; \
	CGO_ENABLED=1 AIRLOCK_TEST_POSTGRES_DSN='postgres://airlock:airlock@127.0.0.1:55432/airlock?sslmode=disable' $(GO) test -race -count=1 ./internal/approval/ ./internal/storage/...

vet:
	$(GO) vet ./...

# Static gate (.golangci.yml); needs golangci-lint v2 on PATH.
GOLANGCI_LINT ?= golangci-lint
lint:
	$(GOLANGCI_LINT) run ./...

fix:
	$(GO) fix ./...

# CI gate: fails when go fix would still change something.
fix-check:
	@out="$$($(GO) fix -diff ./...)"; status=$$?; echo "$$out"; test $$status -eq 0 && test -z "$$out"

# OPA policy gate: every *_test.rego suite, including bypass cases.
policy-test:
	$(GO) run . policy test internal/policy internal/policy/testdata/custom

bench:
	$(GO) test ./internal/app/ -run '^$$' -bench BenchmarkPipelineOverhead -benchtime 3s -cpu 1,4,8
	$(GO) test ./internal/broker/ ./internal/canonicalizer/ ./internal/policy/ ./internal/egress/ -run '^$$' -bench . -benchtime 2s

# Layered end-to-end benchmark (L0 direct … L4 full pipeline) over loopback
# Streamable HTTP; BENCH_OUT keeps the Markdown table.
BENCH_OUT ?= bench-e2e.md
bench-e2e:
	AIRLOCK_BENCH_E2E=1 AIRLOCK_BENCH_OUT=$(abspath $(BENCH_OUT)) $(GO) test ./internal/app/ -run '^TestBenchE2E$$' -count=1 -v -timeout 30m
