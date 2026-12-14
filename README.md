# airlock

airlock 是面向运维场景的通用 MCP 安全网关。任何标准 MCP 客户端都可以通过 stdio 或 Streamable HTTP 接入。网关对每个请求依次做身份认证、按角色和租户裁剪能力、参数校验、运维语言规范化（Shell、MySQL、K8s Manifest/Patch、PromQL/LogQL、Redis）、四层 OPA 决策、写操作两阶段审批、出口脱敏，并写入防篡改审计。

**网关只接 MCP Server**（stdio 或 Streamable HTTP），不内置原生驱动。Kubernetes、SSH、数据库、云 API、作业平台都通过各自的 MCP Server 接入，资源级权限由下游自己的最小权限身份兜底。网关只负责下游管不到的部分：Agent 和角色到下游的路由、写操作人工审批、OPA 运维红线与变更窗口、出口脱敏与提示词注入检测、统一审计。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/configuration.md](docs/configuration.md) | 配置与运行规范：upstream、能力暴露与工具审核、身份、策略、审批、出口、审计、控制台、运维命令、部署 |
| [docs/architecture.md](docs/architecture.md) | 设计原则、数据面管道、包与依赖、信任边界、已知边界 |
| [docs/plugins.md](docs/plugins.md) | 插件安装、签名、升级与卸载 |
| [docs/deployment.md](docs/deployment.md) | 三种部署方式：Kubernetes Helm（[deploy/airlock-k8s](deploy/airlock-k8s/README.md)）、集群外主机 + Caddy（[deploy/airlock-host](deploy/airlock-host/README.md)）、独立管理集群 |
| [deploy/airlock-deps/README.md](deploy/airlock-deps/README.md) | PostgreSQL 与 Redis：Chart 内置开关（官方镜像、只允许 TLS 连接）或外部数据库 |
| [deploy/mcp-servers/README.md](deploy/mcp-servers/README.md) | Kubernetes、Grafana MCP 的 Helm 部署与可选 EKS MCP 接入 |
| [api/openapi.yaml](api/openapi.yaml) | 审批、JIT、工具审核、账户、管理与控制台登录接口（由测试与实际路由逐条对齐） |
| [examples/](examples/README.md) | 完整配置示例、片段、审批与运维命令 |

## 快速开始

本地体验只需要一条命令。`airlock dev` 在 `~/.config/airlock/dev` 里生成开发配置、随机密钥、SQLite 数据库和一个 Agent 令牌，然后启动网关和控制台，并打印 Claude Code、Cursor 的接入片段：

```bash
airlock dev --upstream k8s=http://127.0.0.1:8088/mcp
```

使用容器型 MCP 时，先启动 Runner：

```bash
export AIRLOCK_RUNNER_TOKEN="$(openssl rand -hex 32)"
airlock runner --driver=docker --listen=127.0.0.1:8443 &
export AIRLOCK_RUNNER_ENDPOINT=http://127.0.0.1:8443
airlock dev --stdio "everything=mcp/everything" --auto-approve-read
```

- 声明了 `readOnlyHint` 的工具会进入读规则，其余工具都要在控制台审批后才能执行。
- `--auto-approve-read` 让读工具的描述跳过审核。它只能在本机使用：监听地址必须是回环地址，也不能配 PostgreSQL。写操作照样要审批。
- 第一次打开控制台时，用一次性 setup token 创建管理员：网关启动时写在日志里，也可以用 `airlock account setup-token` 随时重新生成。

要生成一套正式配置，用 `airlock init`。它会写出 `airlock.yaml`、`upstreams.yaml`、`exports.yaml` 和 `.env.example`；`ha` 档还会在 `certs/` 下生成开发用的 CA 和客户端证书。生成后直接用 `airlock check` 校验：

```bash
airlock init --profile standalone --upstream k8s=https://k8s-mcp.internal/mcp
```

## 生产部署

使用 [生产快速部署指南](examples/kubernetes/README.md)。默认部署 airlock、Kubernetes MCP 和 Grafana MCP，采用两副本网关、PostgreSQL、Redis。所有 MCP 都放在一个 mTLS Gateway（Envoy Gateway）后面，只有持有 Airlock 客户端证书的连接能进入；Kubernetes MCP 使用只读的 ServiceAccount。

Chart 有两档预设：`profile: ha`（默认，多副本 + PostgreSQL + Redis + mTLS）和 `profile: standalone`（单副本，SQLite 存在 PVC 上，密钥由 Chart 生成，不需要外部数据库和 MCP Gateway，见 [standalone 示例](examples/standalone/README.md)）。准备私有配置、镜像、数据库连接与证书后，按指南直接执行 `helm upgrade --install airlock ./charts --set ...`。第三方 MCP 的安装命令在 [MCP 安装 README](deploy/mcp-servers/README.md)，直接使用上游 Chart 和 `--set` 参数，本仓库只维护 airlock 的 Chart。

默认只开放只读的 Pod、事件、日志查询和 PromQL 查询，可见的命名空间由每个账户的授权决定。初始化管理员、绑定 TOTP 并审核下游工具描述后，才能接入 Agent。写操作需单独启用，不能将未分类的新工具自动视为只读。

生产配置中的 Kubernetes 接入（`tls` 是访问 Gateway 的 mTLS 证书，所有 `https://` 上游共用）：

```yaml
tls:
  caFile: /etc/airlock-trust/ca.crt
  certFile: /etc/airlock-client/tls.crt
  keyFile: /etc/airlock-client/tls.key
upstreams:
  k8s:
    transport: http
    endpoint: https://mcp.mcp-gateway.svc.cluster.local/k8s/mcp
```

```yaml
rules:
  - upstream: k8s
    match:
      - pods_list_in_namespace
      - pods_get
      - events_list
    access: read
    scope: namespace
    roles:
      - readonly
    paramLocks:
      namespace: orders
```

其他场景见 [示例索引](examples/README.md)：Kubernetes-only、已有 Grafana MCP、受控单机 stdio；均使用明确的只读权限范围。EKS MCP 仅在需要 AWS 服务层面的能力时增加。

## 构建

需要 Go 1.27 和 Node.js 24 以上。控制台（`web/`，React 19 + TypeScript + Vite）会编译到 `internal/ingress/ui/dist`，再嵌入二进制；编译产物不进版本库。

```bash
make build
```

```bash
docker build -t YOUR_REGISTRY/airlock:YOUR_FIXED_BUILD_TAG .
```

只用 `go build` 也能编译，但这样控制台没有嵌入，`/ui/` 会返回 `503 console_not_built`。镜像、证书与 Secret 的准备步骤见生产指南。`serve --ui` 开启管理控制台，管理端与 Agent 端口分开。

## 验证

```sh
make fix-check build vet lint test policy-test
helm lint charts
make bench bench-e2e
make test-pg   # 需要 Docker：审批存储对真实 PostgreSQL 再跑一遍
```

`make test` 会先编译控制台，然后带 `-race` 运行全部测试。集成测试用假的 stdio MCP 子进程驱动网关，不需要 Kubernetes。以下内容都由测试校验：

- `examples/` 下的完整配置会被加载，并编译成工具目录。
- Chart 的两档预设会被渲染并检查。
- [api/openapi.yaml](api/openapi.yaml) 会和网关实际注册的路由逐条比对。
