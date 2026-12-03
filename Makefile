GO ?= go
export GOWORK := off
export CGO_ENABLED := 0

.PHONY: build test vet fix fix-check policy-test bench
build:
	$(GO) build -buildvcs=false ./...

# The race detector needs cgo; everything else builds without it.
test:
	CGO_ENABLED=1 $(GO) test -race ./...

vet:
	$(GO) vet ./...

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
