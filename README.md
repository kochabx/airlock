# airlock

airlock 是面向运维场景的通用 MCP 安全网关。任何标准 MCP 客户端都可以通过 stdio 或 Streamable HTTP 接入。网关对每个请求依次做身份认证、按角色和租户裁剪能力、参数校验、运维语言规范化（Shell、MySQL、K8s Manifest/Patch、PromQL/LogQL、Redis）、四层 OPA 决策、写操作两阶段审批、出口脱敏，并写入防篡改审计。

**网关只接 MCP Server**（stdio 或 Streamable HTTP），不内置原生驱动。Kubernetes、SSH、数据库、云 API、作业平台都通过各自的 MCP Server 接入，资源级权限由下游自己的最小权限身份兜底。网关只负责下游管不到的部分：Agent 和角色到下游的路由、写操作人工审批、OPA 运维红线与变更窗口、出口脱敏与提示词注入检测、统一审计。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/configuration.md](docs/configuration.md) | 配置与运行规范：upstream、能力暴露与工具审核、身份、策略、审批、出口、审计、控制台、运维命令、部署 |
| [docs/architecture.md](docs/architecture.md) | 设计原则、数据面管道、包与依赖、信任边界、已知边界 |
| [docs/plugins.md](docs/plugins.md) | 插件安装、签名、升级与卸载 |
| [deploy/mcp-servers/README.md](deploy/mcp-servers/README.md) | Kubernetes、Prometheus MCP 的 Helm 部署与可选 EKS MCP 接入 |
| [docs/benchmark.md](docs/benchmark.md) | 性能基线 |
| [api/openapi.yaml](api/openapi.yaml) | 审批、JIT 与管理接口 |
| [examples/](examples/README.md) | 完整配置示例、片段、审批与运维命令 |

## 3 步接入一个 MCP 后端

以集群内单实例 `kubernetes-mcp-server` 为例（完整配置 [examples/k8s-mcp](examples/k8s-mcp/)，Helm 部署说明 [deploy/mcp-servers](deploy/mcp-servers/README.md)）。这个服务本身不持有凭据：只读调用用 `k8s-ro` 的短期 Token，写调用在审批通过后才用 `k8s-rw` 的短期 Token，均由 airlock 按调用签发。

1. **配 upstream**（`upstreams.yaml`）：

   ```yaml
   upstreams:
     k8s: {transport: http, endpoint: http://kubernetes-mcp.mcp-system.svc.cluster.local:8080/mcp}
   ```

2. **写规则**（`exports.yaml`），用通配符批量暴露，规则从上到下匹配：

   ```yaml
   rules:
     - {upstream: k8s, match: ["pods_exec", "resources_delete"], access: deny}   # 永不暴露
     - {upstream: k8s, match: ["resources_scale", "pods_delete"], access: write, scope: upstream, secretRef: "exec:k8s-rw", roles: [sre], approval: true}
     - {upstream: k8s, match: ["*"], exclude: ["*secret*"], access: read, scope: upstream, secretRef: "exec:k8s-ro", roles: [observer, dev, sre]}
   ```

3. **审核下游描述**：网关自动发现规则匹配的下游工具，新增或描述变化的先进入待审核；在控制台「工具审核」（或命令行）批准后才暴露，下游描述一变就暂停：

   ```sh
   airlock exports sync -c examples/k8s-mcp/airlock.yaml      # 发现并记录待审核
   airlock exports review -c examples/k8s-mcp/airlock.yaml    # 列出待审核
   airlock exports approve -c examples/k8s-mcp/airlock.yaml <id>...
   ```

## 构建与运行

```sh
GOWORK=off go build -buildvcs=false -o ./bin/airlock .
./bin/airlock check -c examples/local-stdio/airlock.yaml   # 上线前体检
./bin/airlock serve -c examples/local-stdio/airlock.yaml   # stdio；HTTP 模式见 examples/http-grafana
```

同机开发或由 MCP 客户端启动专用进程时用 stdio；跨机器或集中部署时用 Streamable HTTP，经 TLS 入口接入并按 Agent 分配凭据。`serve --ui` 额外开启内嵌管理控制台。

## 验证

```sh
make fix-check build vet test policy-test
make bench
make test-pg   # 需要 Docker：审批存储对真实 PostgreSQL 再跑一遍
```

`make test` 带 `-race`，集成测试用假 stdio MCP 子进程驱动网关，无需 Kubernetes。`examples/` 下的完整配置都由测试加载并编译成工具目录。
