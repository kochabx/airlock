GO ?= go
export GOWORK := off
export CGO_ENABLED := 0

.PHONY: build test test-pg vet lint fix fix-check policy-test bench
build:
	$(GO) build -buildvcs=false ./...

# The race detector needs cgo; everything else builds without it.
test:
	CGO_ENABLED=1 $(GO) test -race ./...

# Store tests against a throwaway PostgreSQL in Docker.
PG_IMAGE ?= postgres:16-alpine
test-pg:
	@docker rm -f airlock-test-pg >/dev/null 2>&1 || true
	docker run -d --rm --name airlock-test-pg -e POSTGRES_USER=airlock -e POSTGRES_PASSWORD=airlock -e POSTGRES_DB=airlock -p 127.0.0.1:55432:5432 $(PG_IMAGE) >/dev/null
	@for i in $$(seq 1 30); do docker exec airlock-test-pg pg_isready -h 127.0.0.1 -U airlock -q && break; sleep 1; done
	CGO_ENABLED=1 AIRLOCK_TEST_POSTGRES_DSN='postgres://airlock:airlock@127.0.0.1:55432/airlock?sslmode=disable' $(GO) test -race -count=1 ./internal/approval/; status=$$?; docker rm -f airlock-test-pg >/dev/null; exit $$status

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
	$(GO) run . policy test internal/policy examples/production/policy

bench:
	$(GO) test ./internal/app/ -run '^$$' -bench BenchmarkPipelineOverhead -benchtime 3s -cpu 1,4,8
	$(GO) test ./internal/broker/ ./internal/canonicalizer/ ./internal/policy/ ./internal/egress/ -run '^$$' -bench . -benchtime 2s
