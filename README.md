# airlock

airlock 是面向 AI Agent 的通用 MCP 安全网关，支持通过 stdio 或 Streamable HTTP 接入外部工具与服务。网关不内置原生驱动，下游统一通过标准 MCP Server（容器 stdio / Streamable HTTP）或 OpenAPI 3.0/3.1 规范接入；网关负责认证与角色隔离、命令/查询规范化、四层 OPA 策略、写操作两阶段审批、出口脱敏与提示词注入检测，以及防篡改审计。

## 快速开始

```bash
airlock init --profile standalone --upstream k8s=https://k8s-mcp.internal/mcp
cp .env.example .env   # 填入 AIRLOCK_SECRET_KEY（openssl rand -base64 32）
set -a && . ./.env && set +a
airlock check -c airlock.yaml
airlock serve --ui -c airlock.yaml
```

`serve --ui` 默认在独立管理端口（`8081`）挂载 `/ui` 控制台，支持 `--seed-file` 首次空库导入。生产环境支持 Kubernetes（Helm `ha` / `standalone`）与 Linux 主机（Docker Compose + Caddy），详见 [部署指南](deploy/README.md)。

## 构建与验证

需要 Go 1.27+ 与 Node.js 26.15.0+（`make build` 会先构建 `web/` 控制台并嵌入二进制；纯 `go build` 不含 `/ui`）。

```bash
make build                                               # 构建控制台与二进制
make fix-check ui-check build vet lint test policy-test  # 全量检查与 -race 测试
helm lint charts                                         # Chart 校验
make test-pg                                             # 需要 Docker：PostgreSQL 存储测试
```

## 文档

| 文档 | 说明 |
|---|---|
| [docs/configuration.md](docs/configuration.md) | 配置规范、初始化、IAM 签名与运维命令 |
| [docs/architecture.md](docs/architecture.md) | 架构设计、数据面管道与信任边界 |
| [docs/plugins.md](docs/plugins.md) | 插件安装、签名、升级与卸载 |
| [deploy/](deploy/README.md) | Kubernetes 与 Linux 主机生产部署 |
| [api/openapi.yaml](api/openapi.yaml) | 管理与控制台 HTTP API 契约 |
| [examples/](examples/README.md) | Kubernetes、主机与 OIDC 配置示例 |
