# airlock

airlock 是通用的 MCP 安全网关，适用于各类 AI Agent 接入外部工具与服务的场景。任何标准 MCP 客户端都可以通过 stdio 或 Streamable HTTP 接入。网关对每个请求依次做身份认证、按角色和租户裁剪能力、参数校验、结构化命令与查询规范化（内置 Shell、MySQL、K8s Manifest/Patch、PromQL/LogQL、Redis 等解析器）、四层 OPA 决策、写操作两阶段审批、出口脱敏，并写入防篡改审计。

**网关不内置原生驱动**，下游通过标准 MCP Server（由 Runner 托管的容器 stdio 或 Streamable HTTP）以及 OpenAPI 3.0/3.1 规范（映射为虚拟 MCP 工具）接入。各类下游系统（业务 API、SaaS 服务、数据库、云平台、基础设施等）均由各自的最小权限身份兜底资源级权限；网关只负责下游管不到的部分：Agent 和角色到下游的路由、写操作人工审批、OPA 策略红线与变更窗口、出口脱敏与提示词注入检测、统一审计。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/configuration.md](docs/configuration.md) | 配置与运行规范：upstream、能力暴露与工具审核、身份、策略、审批、出口、审计、控制台、运维命令、部署 |
| [docs/architecture.md](docs/architecture.md) | 设计原则、数据面管道、包与依赖、信任边界、已知边界 |
| [docs/plugins.md](docs/plugins.md) | 插件安装、签名、升级与卸载 |
| [deploy/](deploy/README.md) | 生产部署、初始化和升级 |
| [api/openapi.yaml](api/openapi.yaml) | 审批、JIT、工具审核、账户、管理与控制台登录接口（由测试与实际路由逐条对齐） |
| [examples/](examples/README.md) | Kubernetes、主机和 OIDC 控制台配置 |

## 快速开始

生成配置骨架、填写环境变量并用 `airlock check` 校验后启动网关与管理控制台：

```bash
airlock init --profile standalone --upstream k8s=https://k8s-mcp.internal/mcp
cp .env.example .env
# 在 .env 中填入 AIRLOCK_SECRET_KEY（可用 openssl rand -base64 32 生成）
set -a && . ./.env && set +a
airlock check -c airlock.yaml
airlock serve --ui -c airlock.yaml
```

直接运行 `airlock` 等同于 `airlock serve`；未传 `-c`/`--config` 且未设置 `AIRLOCK_CONFIG` 时，若存在 `/etc/airlock/airlock.yaml` 则默认使用该路径。`serve --ui` 会在独立的管理端口（默认 `8081`）挂载 `/ui` 控制台，`--seed-file` 可在首次空库启动时导入一次性配置。初始化、管理员 setup token、IAM 变更签名与完整命令见 [初始化与 IAM 变更签名](docs/configuration.md#初始化与-iam-变更签名) 和 [运维命令](docs/configuration.md#运维命令)。

## 生产部署

支持 Kubernetes（Helm `ha` / `standalone` 两档预设）与 Linux 主机（Docker Compose + Caddy）两种部署形态。从 [部署指南](deploy/README.md) 选择对应方案，各指南提供参数准备、安装命令、首次初始化和验收步骤。

## 构建

需要 Go 1.27 和 Node.js 26.15.0 以上。控制台（`web/`，React 19 + TypeScript + Vite）会编译到 `internal/ingress/ui/dist`，再嵌入二进制；编译产物不进版本库。

```bash
make build
```

```bash
docker build -t YOUR_REGISTRY/airlock:YOUR_FIXED_BUILD_TAG .
```

只用 `go build` 也能编译，但这样控制台没有嵌入，`/ui/` 会返回 `503 console_not_built`。镜像、证书与 Secret 的准备步骤见生产指南。

## 验证

```sh
make fix-check ui-check build vet lint test policy-test
helm lint charts
make bench bench-e2e
make test-pg   # 需要 Docker：审批及持久化存储对真实 PostgreSQL 再跑一遍
```

`make test` 会先编译控制台，然后带 `-race` 运行全部测试。集成测试用假的 stdio MCP 子进程驱动网关，不需要 Kubernetes。以下内容都由测试校验：

- `examples/` 下的完整配置会被加载，并编译成工具目录。
- Chart 的两档预设会被渲染并检查。
- [api/openapi.yaml](api/openapi.yaml) 会和网关实际注册的路由逐条比对。
