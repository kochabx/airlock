# MCP Server 生产部署

本文说明如何安装第三方 MCP Server，如何通过 Kubernetes Gateway API 用 mTLS 统一保护它们，以及如何在 Airlock 中配置连接、工具导出和验收。网关本身的镜像、Secret 和数据库准备见 [生产快速部署](../../examples/production/README.md)。所有命令都在仓库根目录执行。

**目录**

- [概览](#概览)
- [1. 准备](#1-准备)
- [2. 证书与 Gateway](#2-证书与-gateway)
- [3. 安装 MCP Server](#3-安装-mcp-server)：[Kubernetes MCP](#31-kubernetes-mcp) · [Grafana MCP](#32-grafana-mcp) · [Acorn](#33-acorn可选)
- [4. 接入 Airlock](#4-接入-airlock)
- [5. 安全模型](#5-安全模型)
- [6. 配套权限与 Admission policy](#6-配套权限与-admission-policy)
- [7. 其他可选服务](#7-其他可选服务)

## 概览

```
Airlock ──mTLS──▶ Gateway（终止 TLS、校验 Airlock 客户端证书）──HTTP──▶ kubernetes-mcp:8080 / grafana-mcp:8000 / acorn-acorn:8080
                                                                    ▲
                                              NetworkPolicy：只允许 Gateway 数据面访问
```

- 所有 MCP 共用一个 Gateway 入口。证书只有两张：Gateway 的服务端证书和 Airlock 的客户端证书。各 MCP 不挂载任何证书，以明文 HTTP 监听。
- Gateway 只接受由 Airlock 专用客户端 CA 签发的证书，其他调用方在 TLS 握手阶段就被拒绝。
- Gateway 到 MCP 的最后一跳是集群内明文 HTTP，由 NetworkPolicy 保证只有 Gateway 能连到 MCP。

| 服务 | Chart 来源 | Service | Gateway 路径 | 默认权限 |
|---|---|---|---|---|
| Kubernetes MCP | `oci://ghcr.io/containers/charts/kubernetes-mcp-server`（项目官方） | `mcp-system/kubernetes-mcp:8080` | `/k8s/mcp` | MCP 自持 ServiceAccount 凭据，只读全部命名空间的 Pod、事件、Pod 日志和命名空间列表 |
| Grafana MCP | `grafana-community/grafana-mcp` 0.41.0 | `mcp-system/grafana-mcp:8000` | `/grafana/mcp` | 入口 Bearer 认证，只读指标查询 |
| Acorn（可选） | [`kochabx/acorn` 仓库的 `charts/`](https://github.com/kochabx/acorn/tree/main/charts) | `acorn/acorn-acorn:8080` | `/acorn/mcp` | 入口 Bearer 认证，只读日志检索，结果脱敏 |
| airlock | 本仓库 `charts/` | `airlock/airlock:8080` | — | 管理端隔离、两副本、加密 PostgreSQL、TLS Redis、工具审核 |

上表的 airlock 一行是同集群部署。Airlock 也可以放在集群外主机（Caddy）或独立管理集群，三种方式的差别和 `certs.sh` 参数见 [部署方式](../../docs/deployment.md)。

本仓库 `charts/` 只包含 Airlock 自己的 Chart。第三方 Chart 都从上游安装，本仓库不复制、封装或维护。

**部署顺序：**

1. 准备参数（[第 1 节](#1-准备)）。
2. 用 [certs.sh](certs.sh) 签发证书，安装 Gateway 和路由（[第 2 节](#2-证书与-gateway)）。
3. 安装需要的 MCP Server（[第 3 节](#3-安装-mcp-server)）。
4. 在 Airlock 中配置 upstream 和导出规则，部署 Airlock，然后审核工具（[第 4 节](#4-接入-airlock)）。

**已有 MCP Server 时**，跳过对应的安装步骤，为它加一条 HTTPRoute 挂到 `mcp` Gateway 上（参考 [routes.yaml](gateway/routes.yaml)），并把它的 NetworkPolicy 改成只允许 Gateway 数据面访问。如果入口需要 Bearer 认证，在 upstream 添加 `secret: "${XXX_MCP_TOKEN}"`（见 [5.3](#53-bearer-令牌)）。

## 1. 准备

先按 [生产指南](../../examples/production/README.md) 完成以下准备：

- 创建命名空间和 Airlock 自己的 TLS Secret。
- 准备 CA 信任包 `ca.crt`（Redis、PostgreSQL 等）。
- 创建后端认证 Secret。
- 从 [site.env.example](../../examples/production/site.env.example) 复制出 `.local/production/site.env` 并填写。

集群需要满足：

- 已安装 **Gateway API v1.6 及以上** 的 CRD（`Gateway.spec.tls.frontend` 从 v1.6 起进入 standard 通道）。
- Gateway 实现支持 `GatewayFrontendClientCertificateValidation`（客户端证书校验）。不支持时，改用该实现自己的策略 CRD 配置同样的客户端 CA。
- CNI 支持 NetworkPolicy。

然后加载参数：

```bash
set -euo pipefail
source .local/production/site.env
# 先检查目标集群；不匹配时停止安装。
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
```

`site.env` 中与本文相关的变量：

| 变量 | 用途 |
|---|---|
| `MCP_GATEWAY_CLASS` | Gateway 实现的 GatewayClass 名称（`kubectl get gatewayclass` 查看） |
| `MCP_GATEWAY_HOST` | Airlock 访问 Gateway 用的域名，也是 Gateway 证书的 SAN |
| `K8S_CHART_VERSION` / `K8S_IMAGE_VERSION` | Kubernetes MCP 的 Chart 和镜像版本 |
| `GRAFANA_URL` | Grafana 实例地址 |
| `ACORN_CHART_DIR` / `ACORN_GIT_REF` / `ACORN_IMAGE_TAG` | Acorn Chart 的检出目录、审核过的提交，以及镜像版本 |
| `SITE_DIR` / `AIRLOCK_IMAGE_*` | Airlock 私有配置目录和镜像 |

## 2. 证书与 Gateway

### 2.1 签发证书

| 证书 | 存放位置 | 用途 |
|---|---|---|
| Gateway 服务端证书 | Secret `mcp-gateway/mcp-gateway-tls` | SAN 为 `$MCP_GATEWAY_HOST`，Airlock 用 `ca.crt` 校验它 |
| Airlock 客户端 CA | ConfigMap `mcp-gateway/airlock-client-ca`（键 `ca.crt`） | Gateway 用它校验调用方，只给 Airlock 签证书 |
| Airlock 客户端证书 | Secret `airlock/airlock-mcp-client` | `CN=airlock`、用途 `clientAuth`，挂载到 `/etc/airlock-client/` |
| 信任包 | Secret `airlock/airlock-trust` | `ca.crt`，包含签发 Gateway 证书的 CA，挂载到 `/etc/airlock-trust/` |

后两行的 `airlock` 是 Airlock 所在的命名空间，用 `AIRLOCK_NAMESPACE` 修改。Airlock 在另一个集群时，用 `AIRLOCK_CONTEXT` 指定那个集群的 kubectl 上下文；Airlock 在集群外主机上时，设 `AIRLOCK_NAMESPACE=none`，再用 `certs.sh export` 导出这两份文件（见 [部署方式](../../docs/deployment.md)）。

[certs.sh](certs.sh) 负责生成、签发、校验，并创建上表中的全部对象。它在 `.local/production/`（`CERT_DIR`）中工作，私钥只保存在这里，不输出到终端。运行前先确保 `ca.crt` 中已有 Redis、PostgreSQL 等 CA，脚本只会向其中追加，不会删除。

**没有内部 CA 时**，一条命令完成：

```bash
deploy/mcp-servers/certs.sh all
```

它依次执行：

1. `request`：生成 Gateway 私钥和 CSR，SAN 为 `$MCP_GATEWAY_HOST`。
2. `sign`：首次运行时创建本地 CA `mcp-ca`（有效 10 年）并追加到 `ca.crt`，然后签发 Gateway 证书（默认 365 天，`CERT_DAYS` 可改）。
3. `client`：创建专用客户端 CA `client-ca`，签发 Airlock 客户端证书（默认 90 天，`CLIENT_DAYS` 可改）。
4. `apply`：校验证书链、用途和 SAN，然后创建 Secret 和 ConfigMap。

**使用内部 CA 签发 Gateway 证书时：**

1. 执行 `deploy/mcp-servers/certs.sh request`，把 `mcp-gateway.csr` 交给证书管理员，申请 TLS 服务端证书。
2. 把签回的 PEM 证书链保存为 `mcp-gateway.crt`（服务端证书在前，后跟中间证书），把签发 CA 的公共证书合并进 `ca.crt`。
3. 依次执行 `certs.sh client` 和 `certs.sh apply`。

客户端证书始终由脚本的专用 CA 签发。Gateway API 不能按证书主题（CN）过滤，所以这个 CA 必须只给 Airlock 签证书：凡是它签发的证书，持有者就只可能是 Airlock。不要用企业通用 CA 代替它。

**日常维护：**

- `certs.sh status`：查看各证书的主题、SAN 和到期时间。
- 续期：重新执行 `certs.sh all`。30 天内到期、或 SAN 与 `$MCP_GATEWAY_HOST` 不符的证书会沿用原私钥重签，其余跳过；`RENEW=1` 强制重签。内部 CA 签发的 Gateway 证书，替换 `mcp-gateway.crt` 后执行 `certs.sh apply`。
- Gateway 实现通常会监听 Secret 变化并自动加载新证书。Airlock 在每次新握手时重新读取客户端证书，Secret 同步到挂载卷（约一分钟）后生效，无需重启。

### 2.2 安装 Gateway 和路由

```bash
envsubst '$MCP_GATEWAY_CLASS $MCP_GATEWAY_HOST' < deploy/mcp-servers/gateway/gateway.yaml | kubectl apply -f -
envsubst '$MCP_GATEWAY_HOST' < deploy/mcp-servers/gateway/routes.yaml | kubectl apply -f -
kubectl -n mcp-gateway wait gateway/mcp --for=condition=Programmed --timeout=5m
```

- [gateway.yaml](gateway/gateway.yaml) 创建 `mcp-gateway` 命名空间和 `mcp` Gateway：
  - 443 端口的 HTTPS listener，使用 `mcp-gateway-tls`。
  - `spec.tls.frontend` 用 `airlock-client-ca` 校验客户端证书，模式为 `AllowValidOnly`，没有合法证书的连接在握手阶段就被拒绝。
  - 只接受来自 `mcp-system` 和 `acorn` 命名空间的 HTTPRoute。
- [routes.yaml](gateway/routes.yaml) 把 `/k8s/mcp`、`/grafana/mcp` 改写为 `/mcp` 后转发到对应 Service。请求超时设为 300 秒，给 Streamable HTTP 的 SSE 长连接留足时间，要大于 Airlock upstream 的 `timeoutSeconds`。

**让 Airlock 能解析 `$MCP_GATEWAY_HOST`。** 查出 Gateway 的地址：

```bash
kubectl -n mcp-gateway get gateway mcp -o jsonpath='{.status.addresses[*].value}'
```

在内部 DNS（或 CoreDNS 的自定义区域）中把 `$MCP_GATEWAY_HOST` 解析到这个地址。

**检查状态。** Gateway 的 listener 条件中 `ResolvedRefs` 应为 `True`。如果报 `InvalidCACertificateRef` 或 `InvalidCACertificateKind`，说明 ConfigMap 不存在，或者当前实现不支持用 ConfigMap 存放 CA（部分实现要求用 Secret）：

```bash
kubectl -n mcp-gateway describe gateway mcp
kubectl -n mcp-system get httproute
```

## 3. 安装 MCP Server

各 MCP 都以明文 HTTP 监听，不配置任何证书。NetworkPolicy 只允许 Gateway 数据面所在的命名空间 `mcp-gateway` 访问。

> 如果你的 Gateway 实现把数据面 Pod 放在别的命名空间（例如 Envoy Gateway 默认放在 `envoy-gateway-system`），要修改 [kubernetes/networkpolicy.yaml](kubernetes/networkpolicy.yaml) 和 [acorn/networkpolicy.yaml](acorn/networkpolicy.yaml) 中的命名空间。Cilium 的 Gateway 流量来自节点上的 Envoy，需要改用 CiliumNetworkPolicy 的 `fromEntities: [ingress]`。

### 3.1 Kubernetes MCP

先准备最小 RBAC、网络规则，以及不含用户凭据的连接配置，然后安装：

```bash
kubectl apply -f deploy/mcp-servers/kubernetes/rbac.yaml
kubectl apply -f deploy/mcp-servers/kubernetes/networkpolicy.yaml
kubectl -n mcp-system create configmap kubernetes-mcp-connection \
  --from-file=kubeconfig=examples/production/helm/kubernetes-kubeconfig.yaml \
  --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install kubernetes-mcp \
  oci://ghcr.io/containers/charts/kubernetes-mcp-server \
  --namespace mcp-system --create-namespace \
  --version "$K8S_CHART_VERSION" \
  --set-string fullnameOverride=kubernetes-mcp \
  --set-string image.version="$K8S_IMAGE_VERSION" \
  --set replicaCount=2 \
  --set ingress.enabled=false \
  --set service.type=ClusterIP --set service.port=8080 \
  --set serviceAccount.automountToken=true --set-string serviceAccount.name=k8s-ro --set rbac.create=false \
  --set config.stateless=true --set config.read_only=true \
  --set-string config.cluster_auth_mode=kubeconfig \
  --set-string config.kubeconfig=/etc/mcp-connection/kubeconfig \
  --set-json 'config.denied_resources=[{"group":"","version":"v1","kind":"Secret"}]' \
  --set-json 'extraVolumes=[{"name":"connection","configMap":{"name":"kubernetes-mcp-connection"}},{"name":"api-ca","configMap":{"name":"kube-root-ca.crt"}}]' \
  --set-json 'extraVolumeMounts=[{"name":"connection","mountPath":"/etc/mcp-connection","readOnly":true},{"name":"api-ca","mountPath":"/etc/mcp-api-ca","readOnly":true}]' \
  --set resources.requests.cpu=100m --set resources.requests.memory=128Mi \
  --set resources.limits.cpu=500m --set resources.limits.memory=512Mi \
  --wait --timeout 5m
```

### 3.2 Grafana MCP

需要通过 Grafana 查询 Prometheus 指标时安装。安装使用 [Grafana 项目推荐的 Chart](https://github.com/grafana/mcp-grafana#installation)，版本固定为 Chart 0.41.0（镜像 2.5.0）。[部署参数](../../examples/production/helm/grafana-mcp-values.yaml) 启用了入口 Bearer 认证，以及只读的 datasource 和 prometheus 工具。

安装前在 `mcp-system` 中准备 Secret `grafana-mcp-backend`，把 Grafana Viewer 服务账户的令牌存在 `token` 键下。

```bash
helm upgrade --install grafana-mcp grafana-mcp \
  --repo https://grafana-community.github.io/helm-charts --version 0.41.0 \
  --namespace mcp-system --create-namespace \
  --values examples/production/helm/grafana-mcp-values.yaml \
  --set-string grafana.url="${GRAFANA_URL:?设置 Grafana 实例地址}" \
  --set-string "allowedHosts.extra[0]=${MCP_GATEWAY_HOST:?设置 Gateway 域名}" \
  --wait --timeout 5m
kubectl -n mcp-system rollout status deployment/grafana-mcp
```

Grafana MCP 会校验 `Host` 头，只接受 `--allowed-hosts` 中的值。经 Gateway 转发的请求 `Host` 是 `$MCP_GATEWAY_HOST`，所以要用 `allowedHosts.extra` 加进去，否则会返回 `403`。

Airlock 使用的 `GRAFANA_MCP_TOKEN` 取自 Chart 创建的 `grafana-mcp` Secret 中的 `server-token` 键。

### 3.3 Acorn（可选）

[Acorn](https://github.com/kochabx/acorn) 把各节点的日志文件归档到 S3，并通过 MCP 统一检索在线文件和已归档文件。它由两部分组成：

- Agent：以 DaemonSet 运行，扫描节点目录。
- Server：以 Deployment 运行，提供 `/v1` API 和 `/mcp`。

Chart 没有发布到 Helm 仓库，需要从源码检出后安装。

**前置条件：**

- PostgreSQL 数据库和 S3 桶已创建。
- 已用与部署相同的数据库配置执行过 `acorn -c config.local.yaml admin migrate`，详见 [Acorn Chart 说明](https://github.com/kochabx/acorn/tree/main/charts)。

**第 1 步：检出审核过的 Chart 版本。**

```bash
git clone https://github.com/kochabx/acorn.git .local/acorn
git -C .local/acorn checkout "${ACORN_GIT_REF:?设置审核过的 Acorn 提交}"
```

**第 2 步：创建凭据 Secret。** 从 [Secret 示例](https://github.com/kochabx/acorn/blob/main/examples/kubernetes/secret.example.yaml) 复制出 `.local/production/acorn-secret.yaml`，填写后应用：

```bash
kubectl create namespace acorn --dry-run=client -o yaml | kubectl apply -f -
kubectl -n acorn apply -f .local/production/acorn-secret.yaml
```

| 键 | 说明 |
|---|---|
| `DATABASE_PASSWORD` | PostgreSQL 密码 |
| `STORAGE_S3_BUCKET` | 归档桶 |
| `STORAGE_S3_ACCESSKEY` / `STORAGE_S3_SECRETKEY` | 都留空时使用 AWS 默认凭证链（推荐配合工作负载身份） |
| `STORAGE_S3_KMS_KEY_ID` | 可选，SSE-KMS 密钥 ARN |
| `CLUSTER_INTERNALTOKEN` | Agent 与 Server 内网 RPC 共用，至少 32 字符 |
| `API_TOKEN_OPS` | 运维令牌，可访问 `/v1` 和 `/mcp`，不要交给 Airlock |
| `API_TOKEN_AI` | 只读 MCP 令牌（`scopes: [mcp]`，只能读 `files` 来源），由 Airlock 使用 |

**第 3 步：准备站点 values。** 复制 [Acorn values 模板](../../examples/production/helm/acorn-values.yaml) 为 `$SITE_DIR/acorn-values.yaml`，按现场修改以下各项：

- 数据库地址。
- S3 区域。
- 节点日志目录 `agent.hostPath`。

Helm 合并 map、替换 list。模板只覆盖与 Chart 默认值不同的键，凭据都保留在 Secret 中。Server 以明文 HTTP 监听，不设置 `server.tls.secretName`。

**第 4 步：安装 Acorn，加上网络策略和路由。**

```bash
helm upgrade --install acorn "${ACORN_CHART_DIR:?}" \
  --namespace acorn \
  --values "$SITE_DIR/acorn-values.yaml" \
  --set-string image.tag="${ACORN_IMAGE_TAG:?设置 Acorn 镜像版本}" \
  --wait --timeout 10m
kubectl -n acorn rollout status deployment/acorn-acorn-server
kubectl -n acorn rollout status daemonset/acorn-acorn-agent

kubectl apply -f deploy/mcp-servers/acorn/networkpolicy.yaml
envsubst '$MCP_GATEWAY_HOST' < deploy/mcp-servers/acorn/httproute.yaml | kubectl apply -f -
```

首次安装前，可以先用 `helm template acorn "$ACORN_CHART_DIR" --values "$SITE_DIR/acorn-values.yaml"` 检查渲染结果。

Release 名必须是 `acorn`：Service 名 `acorn-acorn`、[HTTPRoute](acorn/httproute.yaml) 的 `backendRefs` 和 [网络策略](acorn/networkpolicy.yaml) 中的 Pod 标签都依赖这个名字。改 release 名时，这三处要一起改。

网络策略：

- [acorn/networkpolicy.yaml](acorn/networkpolicy.yaml) 只允许 Gateway 数据面访问 Acorn Server 的 8080 端口。如果 Prometheus 需要抓取 `/metrics`，把监控命名空间加入该策略。运维人员访问 `/v1` 时使用 `kubectl port-forward`。
- Acorn Chart 自带的 NetworkPolicy 负责限制 Agent 的 9090 端口，只允许本次安装的 Server 访问。

## 4. 接入 Airlock

MCP 安装完成后，还要在 Airlock 中配置连接、声明允许导出的工具并完成审核，Agent 才能调用这些工具。本节沿用生产指南准备好的以下资源：

- `.local/production/` 私有配置目录
- 运行 Secret `airlock-runtime`
- Airlock 的信任包 `airlock-trust`
- PostgreSQL 和 Redis
- 网关镜像

### 4.1 配置 upstream

编辑 `.local/production/upstreams.yaml`，以 [生产连接模板](../../examples/production/upstreams.yaml) 为基础，把 `mcp.internal.example` 换成你的 `$MCP_GATEWAY_HOST`：

```yaml
upstreams:
  k8s:
    transport: http
    endpoint: https://mcp.internal.example/k8s/mcp
    timeoutSeconds: 30
    maxConcurrency: 16
    maxResponseBytes: 2097152
    circuitBreaker: {failureThreshold: 5, openSeconds: 30, halfOpenMaxCalls: 1}
  grafana:
    transport: http
    endpoint: https://mcp.internal.example/grafana/mcp
    secret: "${GRAFANA_MCP_TOKEN}"
    timeoutSeconds: 30
    maxConcurrency: 8
    maxResponseBytes: 2097152
    circuitBreaker: {failureThreshold: 5, openSeconds: 30, halfOpenMaxCalls: 1}
```

部署了 Acorn 时，在 `upstreams:` 下追加以下内容。`maxConcurrency` 等于 Acorn 的副本数乘以 `server.mcp.concurrency`：

```yaml
  acorn:
    transport: http
    endpoint: https://mcp.internal.example/acorn/mcp
    secret: "${ACORN_MCP_TOKEN}"
    timeoutSeconds: 30
    maxConcurrency: 8
    maxResponseBytes: 2097152
    circuitBreaker: {failureThreshold: 5, openSeconds: 30, halfOpenMaxCalls: 1}
```

- `endpoint` 的路径对应 [routes.yaml](gateway/routes.yaml) 和 [acorn/httproute.yaml](acorn/httproute.yaml) 中的前缀。主机名必须与 Gateway 证书的 SAN 一致。
- 上游里不写证书文件：它们来自 [生产主配置](../../examples/production/airlock.yaml) 的 `tls`（`caFile` 校验 Gateway 证书，`certFile`/`keyFile` 是出示给 Gateway 的客户端证书），所有 `https://` 上游默认共用。某个上游需要别的证书时，在它下面单独写 `caFile`/`certFile`/`keyFile`。[Airlock Helm values](../../examples/production/helm/airlock-values.yaml) 已把 `airlock-trust` 挂到 `/etc/airlock-trust/`，把 `airlock-mcp-client` 挂到 `/etc/airlock-client/`。
- `secret` 是 MCP 自己的入口令牌，与 mTLS 互不替代，见 [5.3](#53-bearer-令牌)。

### 4.2 配置工具导出

编辑 `.local/production/exports.yaml`，以 [生产导出模板](../../examples/production/exports.yaml) 为基础：

```yaml
# Only explicitly named tools enter review. New tools are never implicitly read-only.
# Explicit tools take precedence over rules with the same exposed name; use
# them when the description must tell the agent which tool to pick.
tools:
  - name: k8s.pods_log
    upstream: k8s
    tool: pods_log
    description: >-
      读取 Pod 容器的 console 日志（stdout/stderr，等同 kubectl logs）。查看某个现存 Pod
      的最新日志、报错或启动输出时首选此工具；容器重启过、要看上一次退出前的日志时设
      previous=true。Pod 已删除、需要按时间范围或关键字检索历史日志文件时改用
      acorn.search_content。Read a pod container's console logs (kubectl logs); first choice
      for the latest output of an existing pod.
    access: read
    scope: namespace
    roles: [observer]
    aliases: ["Pod 日志", "console 日志", "容器日志", "kubectl logs"]
    keywords: ["logs", "stdout", "stderr", "最新日志", "报错"]
    timeoutSeconds: 20
    retries: 1
    concurrency: 8
    ratePerSecond: 5
    maxBytes: 262144
    maxLines: 500
    inputSchema:
      type: object
      additionalProperties: false
      properties:
        namespace: {type: string, minLength: 1}
        name: {type: string, minLength: 1, description: Pod 名称}
        container: {type: string, minLength: 1, description: 容器名；Pod 有多个容器时填写}
        tail: {type: integer, minimum: 1, maximum: 500, description: 从末尾读取的行数，默认 100}
        previous: {type: boolean, description: 读取上一次已退出容器的日志}
      required: [namespace, name]
rules:
  # All namespaces: scope namespace still applies each account's namespace
  # grants ("*" or none means all), so one account can be narrowed later.
  - upstream: k8s
    match: [namespaces_list, pods_list, pods_list_in_namespace, pods_get, events_list]
    access: read
    scope: namespace
    roles: [observer]
    <<: &readLimits
      timeoutSeconds: 20
      retries: 1
      maxBytes: 262144
      maxLines: 300
    concurrency: 8
    ratePerSecond: 5
  - upstream: grafana
    match: [list_datasources]
    access: read
    scope: upstream
    roles: [observer]
    timeoutSeconds: 20
    retries: 1
    concurrency: 4
    ratePerSecond: 2
    maxBytes: 262144
    maxLines: 300
  - upstream: grafana
    match: [query_prometheus]
    access: read
    scope: upstream
    roles: [observer]
    canonical: {kind: promql, arg: expr}
    <<: *readLimits
    concurrency: 4
    ratePerSecond: 2
```

部署了 Acorn 时，在 `rules:` 下追加只读检索工具。`match` 以所部署版本 `tools/list` 实际返回的工具名为准：

```yaml
  - upstream: acorn
    match: [search_content]
    access: read
    scope: upstream
    roles: [observer]
    aliases: ["日志检索", "历史日志", "归档日志"]
    keywords: ["log files", "archive", "按时间查日志", "关键字搜索"]
    timeoutSeconds: 20
    retries: 1
    concurrency: 4
    ratePerSecond: 2
    maxBytes: 262144
    maxLines: 300
```

**让 Agent 选对日志工具。** 模型按工具描述选工具，所以要在描述里写清两个日志工具的分工：

| 需求 | 工具 | 原因 |
|---|---|---|
| 某个现存 Pod 的最新日志、报错、启动输出 | `k8s.pods_log` | 直接读容器的 stdout/stderr，等同 `kubectl logs` |
| 容器重启过，要看上次退出前的日志 | `k8s.pods_log`，`previous=true` | Kubernetes 只保留上一次容器的日志 |
| Pod 已删除、按时间范围或关键字查历史、跨节点搜索 | `acorn.search_content` | 检索节点上的日志文件和 S3 归档 |

- 规则导出的工具沿用上游描述，不能改写。`k8s.pods_log` 因此用显式 `tools:` 声明，自定义 `description` 写明"查现存 Pod 最新日志时首选"，以及什么时候改用 Acorn。显式声明要自带 `inputSchema`，和规则同名时显式声明优先。
- `aliases` 和 `keywords` 只在 `agent.discovery.mode: search` 时用于 `gateway.search_tools` 的中英文召回；`full` 模式下模型直接读描述，可以不配。
- `pods_log` 需要 RBAC 中的 `pods/log` 读权限，[kubernetes/rbac.yaml](kubernetes/rbac.yaml) 已包含。日志内容同样经过 Airlock 的出口治理（脱敏、注入检测、`maxLines` 截断）。
- 默认放开全部命名空间：RBAC 是集群级只读，导出规则不锁命名空间。`scope: namespace` 仍按账户的命名空间授权过滤，账户授权为 `*`（或不设）时可访问全部命名空间；只给某个账户授权部分命名空间时，它只能查这些命名空间，且不能调用不带命名空间的 `pods_list`、`namespaces_list`。

- `upstream` 必须对应 upstream 配置中的键。没有被任何规则匹配的工具不会暴露。
- 规则导出的工具审核通过后，默认名称为 `<upstream>.<工具名>`，例如 `k8s.pods_get`、`grafana.query_prometheus`、`acorn.search_content`；显式声明的工具使用 `name` 字段。
- `roles` 限定调用方角色。要把某个工具固定在一个命名空间，可以在规则上加 `paramLocks: {namespace: <名称>}`，并把 RBAC 收窄为对应命名空间的 Role。
- PromQL 校验不提供后端数据的租户隔离，数据范围仍需由 Prometheus 后端保证。Acorn 的来源范围由 `API_TOKEN_AI` 的 `allowedSources` 决定，脱敏由 Acorn 的 `query.redact` 完成。

### 4.3 主配置引用

保留 `.local/production/airlock.yaml` 中的 [完整生产配置](../../examples/production/airlock.yaml)，确认其中包含以下字段。不要用这个片段替换完整文件：

```yaml
tls:
  caFile: /etc/airlock-trust/ca.crt
  certFile: /etc/airlock-client/tls.crt
  keyFile: /etc/airlock-client/tls.key
upstreamsFile: upstreams.yaml
exportsFile: exports.yaml
```

两个文件路径都相对于主配置所在目录解析。

接入其他 MCP 时：

- 带 Bearer 认证的 HTTP MCP：在 upstream 中使用 `secret: "${YOUR_MCP_TOKEN}"`。
- 只提供 stdio 的服务：使用 `transport: stdio`，把程序和依赖安装到网关镜像中，参考 [local-stdio](../../examples/local-stdio/)。stdio 进程在 Airlock 容器内运行，不经过 Gateway。
- 新增服务时，把 upstream 和导出规则分别合并到已有文件中，不要重复声明 YAML 顶层键。新服务不会自动继承 Kubernetes MCP 的身份和权限。

### 4.4 部署 Airlock

```bash
set -euo pipefail
source .local/production/site.env
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
helm upgrade --install airlock ./charts \
  --namespace airlock --create-namespace \
  --values "$SITE_DIR/airlock-values.yaml" \
  --set-string image.repository="$AIRLOCK_IMAGE_REPOSITORY" \
  --set-string image.tag="$AIRLOCK_IMAGE_TAG" \
  --set replicaCount=2 \
  --set autoscaling.enabled=false --set ingress.enabled=false \
  --set controlPlane.enabled=false \
  --set-string existingSecret=airlock-runtime \
  --set-file "config.airlock\.yaml=$SITE_DIR/airlock.yaml" \
  --set-file "config.upstreams\.yaml=$SITE_DIR/upstreams.yaml" \
  --set-file "config.exports\.yaml=$SITE_DIR/exports.yaml" \
  --wait --timeout 5m
```

- 首次执行前，可以追加 `--dry-run` 检查渲染结果。
- 配置通过 Chart 的 ConfigMap 挂载到 `/etc/airlock/`。只改本机文件不会更新集群，每次变更都要完整重跑上面的 Helm 命令。
- 运行 Secret 中的环境变量变化后，需要滚动重启网关。

### 4.5 同步、审核与验收

```bash
kubectl -n airlock rollout status deployment/airlock --timeout=120s
kubectl -n airlock exec deployment/airlock -- \
  airlock check -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- \
  airlock exports sync -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- \
  airlock exports review -c /etc/airlock/airlock.yaml
```

1. **初始化**：首次安装时，按 [初始化步骤](../../examples/production/README.md#5-首次初始化与验收) 建立管理员并绑定 TOTP。首次执行 `check` 时，可能提示尚未初始化或有待审核项；完成初始化和审核后再检查一次。
2. **审核工具**：在控制台的「工具审核」中检查名称、描述和 Schema 后批准；也可以在网关 Pod 内逐项执行 `airlock exports approve -c /etc/airlock/airlock.yaml <工具ID>`。生产环境使用持久审批库，规则匹配不等于已获准暴露。
3. **签发 Agent 凭据**：为 Agent 创建独立账户，授予 `observer` 或 `sre` 角色、`production` 环境，命名空间设为 `*`（全部）或按需列出，然后签发它的 API Token。
4. **连接**：客户端使用 Streamable HTTP 地址 `https://airlock.airlock.svc.cluster.local:8080/mcp`，请求头为 `Authorization: Bearer <该账户的 API Token>`，并信任入口 CA。集群外的客户端需要配置实际可达、受控的 TLS 入口。
5. **验收**：从 Agent 实际调用以下工具：
   - `k8s.pods_list`，例如"看下现在有哪些 Pod"
   - `k8s.pods_log`，例如"看下某个 Pod 的最新日志"，确认 Agent 直接选了这个工具
   - `grafana.query_prometheus`，例如 `up{job="你的实际job"}`
   - 部署了 Acorn 时，调用 `acorn.search_content`

   确认以下几点：各命名空间的查询都能成功；Secret、exec 和写工具不可见；如果某个账户只授权了部分命名空间，它访问其他命名空间会被拒绝。
6. **验证 mTLS 拒绝陌生调用方**：在集群内用一个不带客户端证书的 Pod 访问 Gateway，预期 TLS 握手失败（curl 报 SSL 错误，没有状态码）；再直接访问 MCP 的 Service，预期被 NetworkPolicy 拦截而超时：

   ```bash
   kubectl -n default run mtls-check --rm -it --restart=Never --image=curlimages/curl -- \
     sh -c "curl -sk -o /dev/null -w '%{http_code}\n' https://$MCP_GATEWAY_HOST/k8s/mcp; \
            curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://kubernetes-mcp.mcp-system.svc.cluster.local:8080/mcp"
   ```

| 现象 | 检查 |
|---|---|
| 工具不可见 | 真实工具名、规则匹配、工具审核、账户授权 |
| TLS 握手失败 | Gateway 证书 SAN 与 endpoint 主机名、`airlock-trust` 中的 CA、`airlock-mcp-client` 是否挂载、Gateway 的 `ResolvedRefs` 条件 |
| `404` | HTTPRoute 是否 `Accepted`、路径前缀、`hostnames` |
| 连接超时或 `503` | NetworkPolicy 中 Gateway 数据面的命名空间、Service 名和端口 |
| `401` / `403` | upstream `secret` 对应的环境变量、MCP 入口令牌（Acorn 检查 `API_TOKEN_AI` 的 `scopes`）；Grafana 的 `403` 还要检查 `allowedHosts.extra` |

## 5. 安全模型

### 5.1 链路

1. **Airlock → Gateway：mTLS。** Airlock 用 `caFile` 校验 Gateway 证书，确认连的是自己的 Gateway；同时出示 `CN=airlock` 的客户端证书。Gateway 用 `airlock-client-ca` 校验它，校验不过的连接在握手阶段就被拒绝，请求到不了任何 MCP。
2. **Gateway → MCP：集群内明文 HTTP。** Gateway 终止 TLS 后按 HTTPRoute 转发。NetworkPolicy 只允许 Gateway 数据面所在的命名空间访问 MCP 端口，其他 Pod 无法绕过 Gateway 直连。
3. **证书集中管理。** 只有 Gateway 证书和 Airlock 客户端证书两张，都由 [certs.sh](certs.sh) 签发和续期，各 MCP 不挂载证书。

这一方案的前提是 Gateway 数据面命名空间受控：能在 `mcp-gateway` 中创建 Pod 的人，可以绕过 mTLS 直连 MCP。要对该命名空间的部署权限做限制。

### 5.2 认证

一次调用经过三段，各段凭据互不替代：

| 段 | 谁证明身份 | 配置位置 |
|---|---|---|
| Agent → Airlock | Agent 的 API Token（在控制台「用户」页为服务账户签发） | Agent 客户端的 `Authorization: Bearer` |
| Airlock → Gateway → MCP | Airlock 的客户端证书（Gateway 校验）；部分 MCP 还要求入口令牌 | upstream 的 `certFile` + `keyFile`，以及 `secret` |
| MCP → 后端 | MCP 自己（Kubernetes ServiceAccount、Grafana 服务账户令牌、Acorn 的数据库和 S3 凭据） | MCP 自身的部署（见第 3 节） |

### 5.3 Bearer 令牌

Grafana MCP 和 Acorn 自己还会校验入口令牌，这和 Gateway 的 mTLS 是两道独立的检查，都要配置。Kubernetes MCP 默认不校验令牌，依靠 mTLS 和 NetworkPolicy。

1. **在对应 upstream 下配置 `secret`**，值只能是整值的环境变量引用，写明文会导致加载失败。不写 `header` 时，Airlock 发送 `Authorization: Bearer <值>`；MCP 要求其他 header 时设置 `header`（不能是 `Host` 或 `Cookie`）。
2. **把变量写进网关运行 Secret 的来源文件** `.local/production/runtime.env`。每行一个 `KEY=value`，不要输出到终端或日志：

   ```
   GRAFANA_MCP_TOKEN=...
   ACORN_MCP_TOKEN=...
   ```

   `ACORN_MCP_TOKEN` 的值是 Acorn Secret 中的 `API_TOKEN_AI`。

3. **更新 Secret 并滚动重启 Airlock。** `airlock-runtime` 通过 Helm 的 `existingSecret` 注入为环境变量，变量改动后需要重启才能生效：

   ```bash
   kubectl -n airlock create secret generic airlock-runtime \
     --from-env-file=.local/production/runtime.env --dry-run=client -o yaml | kubectl apply -f -
   ```

   ```bash
   kubectl -n airlock rollout restart deploy/airlock
   ```

各 MCP 的令牌应各自独立。轮换时，MCP 入口和 Airlock 的凭据要协调更新。

### 5.4 证书轮换

- **Gateway 证书**：`certs.sh all`（或内部 CA 换证后 `certs.sh apply`）更新 `mcp-gateway-tls`，Gateway 实现会自动加载。
- **Airlock 客户端证书**：到期前执行 `certs.sh all` 续签。Airlock 每次新握手时重新读取 `certFile` 和 `keyFile`，无需重启。
- **客户端 CA**：先把新旧两个 CA 合并进 `airlock-client-ca` ConfigMap，换完 Airlock 证书后再移除旧 CA。

### 5.5 不要混用的凭据

以下凭据都属于 MCP 访问后端用的，不要写进 Airlock 的 upstream：

- `grafana-mcp-backend`：Grafana MCP 访问 Grafana。
- Kubernetes MCP 的 kubeconfig 和 ServiceAccount：访问集群。
- Acorn 的数据库和 S3 凭据。

`API_TOKEN_OPS` 也不要交给 Airlock。Agent 的 API Token 不会转发给 MCP。

需要按调用或按读写区分下游凭据时，改用导出规则上的 `secretRef`（`env:` / `exec:` / `vault:` / `oauth:`，见 [配置说明](../../docs/configuration.md)）。

## 6. 配套权限与 Admission policy

**RBAC**

- [kubernetes/rbac.yaml](kubernetes/rbac.yaml) 为 Kubernetes MCP 使用的 `mcp-system:k8s-ro` 授予集群级只读权限：Pod、事件、Pod 日志（`pods/log`）和命名空间列表，不含 Secret、exec 和写操作。MCP 挂载会自动轮换的 ServiceAccount Token，并通过 kubeconfig 的 tokenFile 读取。
- Airlock 使用独立的身份，没有任何集群权限。
- 写操作需要独立的 MCP 实例和写身份，并单独配置 upstream、审批和工具规则。

**NetworkPolicy**

- [kubernetes/networkpolicy.yaml](kubernetes/networkpolicy.yaml) 保护 `mcp-system` 命名空间，只允许 Gateway 数据面访问 Kubernetes MCP 的 8080 端口和 Grafana MCP 的 8000 端口。
- [acorn/networkpolicy.yaml](acorn/networkpolicy.yaml) 只允许 Gateway 数据面访问 Acorn Server 的 8080 端口。

这些策略要求集群 CNI 支持 NetworkPolicy。Gateway 数据面所在的命名空间请按你的实现核对（见 [第 3 节](#3-安装-mcp-server) 开头的说明）。

**Admission policy**

官方 Kubernetes MCP Helm Chart **默认不包含本仓库的 admission policy**。[Policy 和 Binding](kubernetes/admission-policy.yaml) 由管理员单独安装，由 Kubernetes API Server 执行，与 MCP 用 Helm 还是 YAML 安装无关：

```bash
# Kubernetes 1.30+，只在启用写权限前由管理员执行。
kubectl apply -f deploy/mcp-servers/kubernetes/admission-policy.yaml
```

- **匹配对象**：只匹配 `system:serviceaccount:mcp-system:k8s-rw`。
- **限制内容**：副本数，以及直接创建 Pod 时的部分安全字段。它只是局部限制，不是完整的 Pod 安全策略。
- **注意事项**：
  - 默认的写 RBAC 不允许创建 Pod。
  - 改变身份、权限范围或命名空间时，要重新审查这些规则。
  - 日常使用的 MCP 身份无权修改准入策略。

## 7. 其他可选服务

**EKS MCP** 适用于 CloudWatch、EKS Insights、VPC 和 IAM。集群内的 Pod 和 Deployment 运维，优先使用 Kubernetes MCP。

- [AWS 文档](https://awslabs.github.io/mcp/servers/eks-mcp-server/) 和 [源码](https://github.com/awslabs/mcp/blob/main/src/eks-mcp-server/awslabs/eks_mcp_server/server.py) 只给出了 stdio 入口，没有找到官方 Helm Chart。不要假设它有 HTTP 参数或服务地址。
- 需要时：
  1. 把审核过的 Python 包预装到独立的扩展镜像中。
  2. 配置最小权限的 AWS 工作负载身份。
  3. 通过 Airlock 的 stdio 方式接入。
- 不要直接透传复用 Kubernetes Token。
- 默认不要启用 `--allow-write` 或敏感数据访问。
