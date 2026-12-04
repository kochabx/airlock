# 示例

下表四个目录各是一套可加载的完整配置（`airlock.yaml` 引用同目录的 `upstreams.yaml`、`exports.yaml`），由 `internal/app`、`internal/controlplane` 的测试保证能加载并编译出工具目录。`snippets/` 仅提供需要合并的片段。配置规则见 [docs/configuration.md](../docs/configuration.md)。

使用 Helm 部署 Kubernetes MCP 时，从 [k8s-mcp](k8s-mcp/) 开始，安装步骤见 [MCP Server 部署指南](../deploy/mcp-servers/README.md)。默认只读安装先使用读工具；启用写工具需要同步修改 MCP 配置、RBAC 和审批设置。`production` 展示可按需选用的生产功能，需要替换其中的示例服务地址和凭据配置。

| 目录 | 场景 | 暴露工具数 |
|---|---|---|
| [local-stdio](local-stdio/) | 最小用法：stdio 拉起本地 Kubernetes MCP，只暴露 Pod 列表、Pod 详情和事件 | 3 |
| [http-grafana](http-grafana/) | Streamable HTTP 模式，独立的 Agent、审批人和 Grafana 凭据 | 2 |
| [k8s-mcp](k8s-mcp/) | 接入 Helm 部署的 `kubernetes-mcp-server`，通配符规则批量暴露，按调用签发只读 / 写短期 Token；工具在控制台审核后暴露 | 审核后决定 |
| [production](production/) | 全部能力：端口隔离、mTLS、OIDC、TOTP、Postgres 审批库、Redis、Vault、签名策略 Bundle、取证加密、飞书卡片；`policy/` 为自定义 Rego 与策略数据 | 5 |

片段与操作：

- [snippets/route-by-arg.yaml](snippets/route-by-arg.yaml)：按参数路由到多集群
- [snippets/param-locks.yaml](snippets/param-locks.yaml)：参数锁
- [snippets/oidc-console.yaml](snippets/oidc-console.yaml)：控制台 SSO 登录
- [approval-api.md](approval-api.md)：Headless 审批 API、CLI、JIT 窗口、通知签名
- [operations.md](operations.md)：运维命令

## 运行

```sh
GOWORK=off go build -buildvcs=false -o ./bin/airlock .
./bin/airlock check -c examples/local-stdio/airlock.yaml
./bin/airlock serve -c examples/local-stdio/airlock.yaml
```

示例中的二进制路径、kubeconfig、证书和 `${VAR}` 环境变量要换成部署环境的值；`check` 会逐项列出缺失项和修复建议。审计默认写到配置目录下的 `audit.jsonl`（已被 `.gitignore` 忽略）。

## 锁定下游描述（k8s-mcp）

```sh
airlock exports sync -c examples/k8s-mcp/airlock.yaml           # 发现新增、变更，记为待审核
airlock exports review -c examples/k8s-mcp/airlock.yaml         # 列出待审核
airlock exports approve -c examples/k8s-mcp/airlock.yaml <id>   # 批准（也可在控制台「工具审核」）
airlock exports sync -c examples/k8s-mcp/airlock.yaml --check   # CI：有待审核时非零退出
```

换 `kubernetes-mcp-server` 版本后重新执行 `sync`。Helm 部署步骤及配套权限清单见 [deploy/mcp-servers](../deploy/mcp-servers/README.md)。
