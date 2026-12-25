# ==============================================================================
# Airlock Makefile
# ==============================================================================
.DEFAULT_GOAL := help

GO            ?= go
NPM           ?= npm
GOLANGCI_LINT ?= golangci-lint
PG_IMAGE      ?= postgres:18.6-alpine
BENCH_OUT     ?= bench-e2e.md

export GOWORK      := off
export CGO_ENABLED := 0

# ANSI colors (enabled by default; set NO_COLOR=1 to disable)
ifeq ($(NO_COLOR),)
  C_RESET  := \033[0m
  C_BOLD   := \033[1m
  C_GREEN  := \033[32m
  C_YELLOW := \033[33m
  C_CYAN   := \033[36m
else
  C_RESET  :=
  C_BOLD   :=
  C_GREEN  :=
  C_YELLOW :=
  C_CYAN   :=
endif

define log
	@printf "$(C_CYAN)$(C_BOLD)==>$(C_RESET) $(C_BOLD)%s$(C_RESET)\n" "$(1)"
endef

define ok
	@printf "$(C_GREEN)$(C_BOLD)✔$(C_RESET) %s\n" "$(1)"
endef

.PHONY: help build build-go test test-go test-pg vet lint fix fix-check policy-test \
        bench bench-e2e ui-install ui-build ui-check

help: ## 显示帮助信息（默认目标）
	@printf "$(C_BOLD)$(C_CYAN)用法:$(C_RESET) make $(C_GREEN)<target>$(C_RESET) [VAR=value]\n\n$(C_BOLD)$(C_CYAN)目标:$(C_RESET)\n"
	@awk 'BEGIN {FS = ":.*##"} \
		/^[a-zA-Z0-9_.-]+:.*?##/ { printf "  $(C_GREEN)%-14s$(C_RESET) %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@printf "\n$(C_BOLD)$(C_CYAN)常用变量:$(C_RESET)\n"
	@printf "  $(C_YELLOW)%-14s$(C_RESET) %s\n" "GO" "$(GO)"
	@printf "  $(C_YELLOW)%-14s$(C_RESET) %s\n" "NPM" "$(NPM)"
	@printf "  $(C_YELLOW)%-14s$(C_RESET) %s\n" "PG_IMAGE" "$(PG_IMAGE)"
	@printf "  $(C_YELLOW)%-14s$(C_RESET) %s\n" "BENCH_OUT" "$(BENCH_OUT)"

build: ui-build build-go ## 构建管理控制台前端与 Go 后端二进制
	$(call ok,构建完成)

build-go: ## 编译全部 Go 包（不含 CGO）
	$(call log,编译 Go 包...)
	$(GO) build -buildvcs=false ./...

test: ui-build test-go ## 构建前端并运行全量 Go 测试（含 -race）
	$(call ok,测试全部通过)

# The race detector needs cgo; AIRLOCK_UI_REQUIRED makes console tests fail instead of skipping.
test-go: ## 运行 Go 单元测试（CGO_ENABLED=1 -race）
	$(call log,运行 Go 测试 (-race)...)
	CGO_ENABLED=1 AIRLOCK_UI_REQUIRED=1 $(GO) test -race ./...

test-pg: ## 使用临时 Docker PostgreSQL 运行存储与审批测试
	$(call log,启动临时 PostgreSQL ($(PG_IMAGE)) 并运行存储测试...)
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
	CGO_ENABLED=1 AIRLOCK_TEST_POSTGRES_DSN='postgres://airlock:airlock@127.0.0.1:55432/airlock?sslmode=disable' $(GO) test -race -count=1 ./internal/dataplane/approval/ ./internal/storage/...
	$(call ok,PostgreSQL 集成测试通过)

policy-test: ## 运行 OPA Rego 策略与绕过测试套件
	$(call log,运行 OPA 策略测试...)
	$(GO) run . policy test internal/dataplane/policy internal/dataplane/policy/testdata/custom

vet: ## 运行 go vet 静态检查
	$(call log,运行 go vet...)
	$(GO) vet ./...

lint: ## 运行 golangci-lint v2 检查
	$(call log,运行 golangci-lint...)
	$(GOLANGCI_LINT) run ./...

fix: ## 运行 go fix 自动修复
	$(call log,运行 go fix...)
	$(GO) fix ./...

fix-check: ## CI 检查：若 go fix 仍有改动则失败
	$(call log,检查 go fix diff...)
	@out="$$($(GO) fix -diff ./...)"; status=$$?; echo "$$out"; test $$status -eq 0 && test -z "$$out"

# Management console (web/, React + Vite, Node >= 26.15.0).
# Embedded from internal/ingress/ui/dist and not committed.
web/node_modules/.package-lock.json: web/package.json web/package-lock.json
	$(call log,安装前端依赖 (web/)...)
	cd web && $(NPM) ci --no-audit --no-fund

ui-install: web/node_modules/.package-lock.json ## 安装 web/ 前端依赖

ui-build: ui-install ## 构建控制台静态资源到 internal/ingress/ui/dist
	$(call log,构建控制台前端...)
	cd web && $(NPM) run build

ui-check: ui-install ## 运行前端格式、类型、Lint 与单元测试
	$(call log,运行前端检查与测试...)
	cd web && $(NPM) run check && $(NPM) run check:types && $(NPM) run lint && $(NPM) test
	$(call ok,前端检查全部通过)

bench: ## 运行管道与核心模块微基准测试
	$(call log,运行微基准测试...)
	$(GO) test ./internal/app/ -run '^$$' -bench BenchmarkPipelineOverhead -benchtime 3s -cpu 1,4,8
	$(GO) test ./internal/broker/ ./internal/dataplane/canonicalizer/ ./internal/dataplane/policy/ ./internal/dataplane/egress/ -run '^$$' -bench . -benchtime 2s

# Layered end-to-end benchmark (L0 direct ... L4 full pipeline) over loopback Streamable HTTP.
bench-e2e: ## 运行端到端分层基准测试（输出至 BENCH_OUT）
	$(call log,运行端到端基准测试 -> $(BENCH_OUT)...)
	AIRLOCK_BENCH_E2E=1 AIRLOCK_BENCH_OUT=$(abspath $(BENCH_OUT)) $(GO) test ./internal/app/ -run '^TestBenchE2E$$' -count=1 -v -timeout 30m
