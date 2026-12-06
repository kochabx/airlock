# MCP Server 部署

第三方 MCP Server 统一放在一个 mTLS Gateway 后面，只有 Airlock 能访问。本目录是线上实际使用的清单；每个子目录自带 README，按下面的顺序执行。Airlock 本身的安装、初始化和 Agent 验收见 [Kubernetes 部署](../../examples/kubernetes/README.md)。命令都在仓库根目录执行。

```
Airlock ──mTLS──▶ mcp Gateway（Envoy，校验 Airlock 客户端证书）──HTTP──▶ Kubernetes MCP / Grafana MCP / Acorn
                                                                  ▲
                                         NetworkPolicy：只允许 Gateway 的代理 Pod
```

| 目录 | 内容 | Gateway 路径 | 入口令牌 |
|---|---|---|---|
| [gateway/](gateway/README.md) | Envoy Gateway、证书（`certs.sh`）、`mcp` Gateway | — | — |
| [kubernetes/](kubernetes/README.md) | Kubernetes MCP：只读 RBAC、连接配置、路由、网络策略；可选写实例 | `/k8s/mcp` | 无 |
| [grafana/](grafana/README.md) | Grafana MCP：values、路由、网络策略 | `/grafana/mcp` | `GRAFANA_MCP_TOKEN` |
| [acorn/](acorn/README.md)（可选） | Acorn 日志检索：values 模板、路由、网络策略 | `/acorn/mcp` | `ACORN_MCP_TOKEN` |

第三方 Chart 都从上游安装，本仓库不复制、封装或维护；`charts/` 只有 Airlock 自己的 Chart。

## 1. 准备

**集群要求：**

- Gateway API **v1.6 及以上**的 CRD（`Gateway.spec.tls.frontend` 从 v1.6 起进入 standard 通道）。没有时由 Envoy Gateway 的 Chart 一并安装。
- CNI 支持 NetworkPolicy。EKS 的 VPC CNI 要开启 `enableNetworkPolicy`，否则策略不生效。
- Gateway 实现用 Envoy Gateway。k3s 自带的 Traefik 3.7 不支持客户端证书校验，不要用。

**参数：** 按 [Kubernetes 部署](../../examples/kubernetes/README.md) 准备好 `.local/production/`（命名空间、`ca.crt`、后端认证 Secret），从 [site.env.example](../../examples/kubernetes/site.env.example) 复制出 `site.env` 并填写，然后加载：

```bash
set -euo pipefail
source .local/production/site.env
# 先检查目标集群；不匹配时停止。
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
```

| 变量 | 用途 |
|---|---|
| `ENVOY_GATEWAY_VERSION` | Envoy Gateway 的 Chart 版本 |
| `MCP_GATEWAY_CLASS` | GatewayClass 名，用 `envoy-mcp` |
| `MCP_GATEWAY_HOST` | Airlock 访问 Gateway 的域名，也是 Gateway 证书的 SAN；同集群用 `mcp.mcp-gateway.svc.cluster.local` |
| `K8S_CHART_VERSION` / `K8S_IMAGE_VERSION` | Kubernetes MCP 的 Chart 和镜像版本 |
| `GRAFANA_URL` | Grafana 实例地址 |
| `ACORN_CHART_DIR` / `ACORN_GIT_REF` / `ACORN_IMAGE_TAG` | Acorn Chart 检出目录、审核过的提交、镜像版本 |
| `SITE_DIR` / `AIRLOCK_IMAGE_*` | Airlock 私有配置目录和镜像 |

## 2. 部署顺序

1. [gateway/](gateway/README.md)：装 Envoy Gateway → `certs.sh all` 签证书 → 装 `mcp` Gateway。
2. 按需安装 MCP：[kubernetes/](kubernetes/README.md)、[grafana/](grafana/README.md)、[acorn/](acorn/README.md)。每个都是「装 MCP → 加 NetworkPolicy → 加 HTTPRoute」。
3. 在 Airlock 里配置 upstream 和导出规则，部署并审核工具：[Kubernetes 部署第 6、7 节](../../examples/kubernetes/README.md#6-安装-airlock)。
4. 按下面第 4 节验收 mTLS。

**已有 MCP Server**：不用重装。照某个子目录的 `httproute.yaml` 给它加一条路由挂到 `mcp` Gateway，照 `networkpolicy.yaml` 把它改成只允许 Gateway 代理 Pod 访问；入口要 Bearer 时在 upstream 加 `secret`（见 [Bearer 令牌](#bearer-令牌)）。HTTPRoute 所在命名空间要加进 [gateway.yaml](gateway/gateway.yaml) 的 `allowedRoutes`。

**只提供 stdio 的服务**：用 `transport: stdio`，把程序装进 Airlock 镜像，不经过 Gateway，参考 [local-stdio](../../examples/local-stdio/README.md)。

## 3. 接入 Airlock

Airlock 的 upstream 以 [examples/kubernetes/upstreams.yaml](../../examples/kubernetes/upstreams.yaml) 为模板，把 `mcp.internal.example` 换成 `$MCP_GATEWAY_HOST`；导出规则以 [exports.yaml](../../examples/kubernetes/exports.yaml) 为模板。

- `endpoint` 的路径对应各子目录 `httproute.yaml` 的前缀，主机名必须与 Gateway 证书的 SAN 一致。
- 上游里不写证书：所有 `https://` 上游共用主配置的 `tls`（`caFile` 校验 Gateway，`certFile`/`keyFile` 是客户端证书）。[Airlock values](../../examples/kubernetes/helm/airlock-values.yaml) 已把 `airlock-trust` 挂到 `/etc/airlock-trust/`、`airlock-mcp-client` 挂到 `/etc/airlock-client/`。
- 没有被任何规则匹配的工具不会暴露；规则匹配到的工具要审核通过才对 Agent 可见，名称为 `<upstream>.<工具名>`。
- 新增服务时把 upstream 和规则合并进已有文件，不要重复 YAML 顶层键。新服务不会继承 Kubernetes MCP 的身份和权限。

### Bearer 令牌

Grafana MCP 和 Acorn 还会校验入口令牌，它和 Gateway 的 mTLS 是两道独立检查，都要配。

1. 在 upstream 下写 `secret: "${XXX_MCP_TOKEN}"`。只能是整值的环境变量引用，写明文会加载失败。默认发送 `Authorization: Bearer <值>`；要别的 header 时设 `header`（不能是 `Host` 或 `Cookie`）。
2. 把变量写进 `.local/production/runtime.env`（每行 `KEY=value`，不要输出到终端或日志）：

   ```
   GRAFANA_MCP_TOKEN=...
   ACORN_MCP_TOKEN=...
   ```

3. 更新 Secret 并滚动重启 Airlock：

   ```bash
   kubectl -n airlock create secret generic airlock-runtime \
     --from-env-file=.local/production/runtime.env --dry-run=client -o yaml | kubectl apply -f -
   ```

   ```bash
   kubectl -n airlock rollout restart deploy/airlock
   ```

各 MCP 的令牌相互独立；轮换时 MCP 入口和 Airlock 要协调更新。

## 4. 验收与排错

`airlock check` 应显示各 upstream `connected`。再确认陌生调用方进不来：不带客户端证书访问 Gateway，预期 TLS 握手失败（没有状态码）；直接访问 MCP 的 Service，预期被 NetworkPolicy 拦截而超时。

```bash
kubectl -n default run mtls-check --rm -it --restart=Never --image=curlimages/curl -- \
  sh -c "curl -sk -o /dev/null -w '%{http_code}\n' https://$MCP_GATEWAY_HOST/k8s/mcp; \
         curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://kubernetes-mcp.mcp-system.svc.cluster.local:8080/mcp"
```

| 现象 | 检查 |
|---|---|
| 工具不可见 | 真实工具名、规则匹配、工具审核、账户授权 |
| TLS 握手失败 | Gateway 证书 SAN 与 endpoint 主机名、`airlock-trust` 里的 CA、`airlock-mcp-client` 是否挂载、Gateway 的 `ResolvedRefs` |
| `404` | HTTPRoute 是否 `Accepted`、路径前缀、`hostnames` |
| 连接超时或 `503` | NetworkPolicy 的命名空间和 Pod 标签、Service 名和端口 |
| `401` / `403` | upstream `secret` 对应的环境变量、MCP 入口令牌（Acorn 看 `API_TOKEN_AI` 的 `scopes`）；Grafana 的 `403` 还要看 `allowedHosts.extra` |

## 5. 安全模型

一次调用经过三段，各段凭据互不替代：

| 段 | 谁证明身份 | 配置位置 |
|---|---|---|
| Agent → Airlock | Agent 的 API Token | Agent 客户端的 `Authorization: Bearer` |
| Airlock → Gateway → MCP | Airlock 客户端证书（Gateway 校验）；部分 MCP 还要入口令牌 | `tls` / upstream 的 `secret` |
| MCP → 后端 | MCP 自己（ServiceAccount、Grafana 服务账户令牌、Acorn 的数据库和 S3 凭据） | 各子目录的部署 |

- **Airlock → Gateway 是 mTLS**：Airlock 校验 Gateway 证书，Gateway 只接受专用客户端 CA 签发的证书，校验不过的连接到不了任何 MCP。证书只有两张，都由 `certs.sh` 签发和续期，各 MCP 不挂证书。
- **Gateway → MCP 是集群内明文 HTTP**：每个 MCP 的 NetworkPolicy 只允许 `envoy-gateway-system` 中带 `gateway.envoyproxy.io/owning-gateway-name: mcp` 标签的 Pod 访问。能在 `envoy-gateway-system` 创建 Pod 的人可以伪造这个标签，所以这个命名空间的部署权限只给集群管理员。`mcp-system` 里新增的 Pod 也要配自己的策略。
- **凭据不混用**：`grafana-mcp-backend`、Kubernetes MCP 的 kubeconfig 和 ServiceAccount、Acorn 的数据库和 S3 凭据、`API_TOKEN_OPS` 都不要写进 Airlock。Agent 的 API Token 不会转发给 MCP。要按调用区分下游凭据时，用导出规则上的 `secretRef`（`env:` / `exec:` / `vault:` / `oauth:`，见 [配置说明](../../docs/configuration.md)）。
- **Airlock 自己没有任何集群权限**。写操作要独立的 MCP 实例和写身份，见 [kubernetes/](kubernetes/README.md#写操作可选)。

## 6. 其他可选服务

**EKS MCP**（CloudWatch、EKS Insights、VPC、IAM）。集群内的 Pod、Deployment 运维优先用 Kubernetes MCP。

- [AWS 文档](https://awslabs.github.io/mcp/servers/eks-mcp-server/) 和 [源码](https://github.com/awslabs/mcp/blob/main/src/eks-mcp-server/awslabs/eks_mcp_server/server.py) 只有 stdio 入口，没有官方 Helm Chart，不要假设它有 HTTP 参数或服务地址。
- 需要时：把审核过的 Python 包预装进独立扩展镜像，配最小权限的 AWS 工作负载身份，通过 Airlock 的 stdio 方式接入。
- 不要透传复用 Kubernetes Token；默认不要启用 `--allow-write` 或敏感数据访问。
