# MCP Server 生产部署

统一入口为 [生产快速部署](../../examples/production/README.md)，其中包含网关配置、网关镜像、Secret 创建命令和本项目 Helm 安装命令。本 README 同时说明第三方 MCP 的安装与 Airlock 侧的连接、工具导出、配置加载和验收。命令从仓库根目录执行。

| 服务 | Chart 来源 | 默认权限 |
|---|---|---|
| Kubernetes MCP | `oci://ghcr.io/containers/charts/kubernetes-mcp-server`（项目官方） | TLS、MCP 自持 ServiceAccount 凭据，仅 orders Pod/事件读取 |
| Prometheus MCP | `oci://ghcr.io/tjhop/charts/prometheus-mcp-server`（上游历史正式版） | TLS、只开放 query/range_query，后端凭据通过 Secret 挂载 |
| airlock | `charts` | TLS、管理端隔离、两副本、加密 PostgreSQL、TLS Redis、工具审核 |

根目录 `charts/` 仅保存本项目的 `airlock` Chart。Kubernetes MCP 与 Prometheus MCP 均从上游安装，不在本仓库复制、封装或维护第三方 Chart。


已有 Kubernetes MCP 时，直接修改 `.local/production/upstreams.yaml` 中的 `k8s.endpoint` 为实际 HTTPS MCP 地址，并配置其 CA。跳过 Kubernetes MCP 安装步骤，保留其现有集群身份配置。若 MCP 入口需要 Bearer 认证，在该 upstream 添加 `secret: "${K8S_MCP_TOKEN}"`，并将 `K8S_MCP_TOKEN` 写入 `airlock-runtime` 使用的 runtime.env 后更新 Secret、滚动重启 Airlock。入口认证与集群身份分别由 MCP 配置。导出规则和 upstream 的集群凭据由 MCP 管理。


## Helm 直接安装

先按 [生产指南](../../examples/production/README.md) 创建命名空间、TLS Secret、CA、后端认证 Secret，并加载参数：

```bash
set -euo pipefail
source .local/production/site.env
# 先检查目标集群；不匹配时停止安装。
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
```

### Kubernetes MCP

先准备最小 RBAC、网络规则与不含用户凭据的连接配置：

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
  --set tls.enabled=true --set-string tls.secretName=kubernetes-mcp-tls \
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

### Prometheus MCP

使用项目迁移前正式发布的 OCI Chart `0.18.0` 和匹配镜像 `v0.18.0`，已实际拉取核对。它们是同一 Prometheus MCP 项目的历史发行渠道，不是本仓库自维护 Chart。旧地址不再发布新版本，后续升级应在上游确认新的 Chart 来源并重新验证参数，不只替换镜像仓库。

```bash
helm upgrade --install prometheus-mcp \
  oci://ghcr.io/tjhop/charts/prometheus-mcp-server \
  --namespace mcp-system --create-namespace \
  --version "$PROM_CHART_VERSION" \
  --set-string fullnameOverride=prometheus-mcp \
  --set-string image.repository=ghcr.io/tjhop/prometheus-mcp-server \
  --set-string image.tag="$PROM_IMAGE_TAG" \
  --set replicaCount=1 --set ingress.enabled=false \
  --set service.type=ClusterIP --set service.port=8080 \
  --set containerPort=8080 --set-string mcp.transport=http \
  --set-string prometheus.url="$PROMETHEUS_URL" \
  --set-string prometheus.timeout=20s --set prometheus.truncationLimit=1000 \
  --set-json 'mcp.tools=["query","range_query"]' \
  --set tsdbAdmin.enabled=false \
  --set serviceAccount.automountServiceAccountToken=false \
  --set httpConfig.enabled=true \
  --set-string httpConfig.existingSecret=prometheus-mcp-backend \
  --set-json 'extraArgs=["--web.config.file=/etc/prometheus-mcp-server/web-config.yaml"]' \
  --set-json 'extraVolumes=[{"name":"listener-tls","secret":{"secretName":"prometheus-mcp-tls"}},{"name":"tmp","emptyDir":{"sizeLimit":"64Mi"}}]' \
  --set-json 'extraVolumeMounts=[{"name":"listener-tls","mountPath":"/etc/listener-tls","readOnly":true},{"name":"tmp","mountPath":"/tmp"}]' \
  --set-string readinessProbe.httpGet.scheme=HTTPS \
  --set-string livenessProbe.httpGet.scheme=HTTPS \
  --set resources.requests.cpu=100m --set resources.requests.memory=128Mi \
  --set resources.limits.cpu=500m --set resources.limits.memory=512Mi \
  --wait --timeout 5m
```

`prometheus-mcp-backend` 中的 `http-config.yaml`、`web-config.yaml` 和 `ca.crt` 挂载于 `/etc/prometheus-mcp-server/`；后端认证 Token 如使用文件，同样引用该目录。入口 TLS 证书独立挂载于 `/etc/listener-tls/`。`/metrics` HTTPS 探针只验证进程，后端访问必须通过实际 PromQL 查询验收。

以上命令只通过 `--set` / `--set-string` / `--set-json` 配置第三方 Chart，不保存第三方 Chart 或其 values 文件到本仓库。密码和私钥使用预先创建的 Secret，不通过 `--set` 传入。需要预览时，在完整安装命令末尾追加 `--dry-run`；审核后去掉该参数执行。升级时完整重跑命令，保持所有参数一致。

Kubernetes Chart 参数参考 [官方 values](https://github.com/containers/kubernetes-mcp-server/blob/main/charts/kubernetes-mcp-server/values.yaml)，Prometheus 参数参考 [0.18.0 values](https://github.com/prometheus/prometheus-mcp/blob/v0.18.0/charts/prometheus-mcp-server/values.yaml)。以选定版本的 `helm show values --version` 为准。

## Airlock 接入配置

上游 MCP 安装成功后，还需要在 Airlock 中配置连接、声明允许导出的工具并完成审核，Agent 才能调用。以下沿用生产指南准备好的 `.local/production/` 私有配置目录、运行 Secret、TLS/CA、PostgreSQL/Redis 和网关镜像。命令仍从仓库根目录执行。

### 1. 配置下游连接

编辑 `.local/production/upstreams.yaml`，内容与 [生产连接模板](../../examples/production/upstreams.yaml) 一致：

```yaml
# Fixed service names and certificate SANs; override in your site copy if needed.
upstreams:
  k8s:
    transport: http
    endpoint: https://kubernetes-mcp.mcp-system.svc.cluster.local:8080/mcp
    caFile: /etc/airlock-trust/ca.crt
    timeoutSeconds: 30
    maxConcurrency: 16
    maxResponseBytes: 2097152
    circuitBreaker: {failureThreshold: 5, openSeconds: 30, halfOpenMaxCalls: 1}
  prometheus:
    transport: http
    endpoint: https://prometheus-mcp.mcp-system.svc.cluster.local:8080/mcp
    caFile: /etc/airlock-trust/ca.crt
    timeoutSeconds: 30
    maxConcurrency: 8
    maxResponseBytes: 2097152
    circuitBreaker: {failureThreshold: 5, openSeconds: 30, halfOpenMaxCalls: 1}
```

endpoint 对应上面的 Service 名、命名空间、端口和 MCP 路径；修改服务名时同步修改 DNS、证书 SAN 与网络规则。`caFile` 是 Airlock 容器内的路径，由 [Airlock Helm values](../../examples/production/helm/airlock-values.yaml) 将 `airlock-trust` ConfigMap 挂载到 `/etc/airlock-trust/`。

认证分三段：Agent → Airlock 使用 Agent 自己的 API Token；Airlock → MCP 按该 MCP 的要求配置；MCP → 实际后端使用后端凭据。本例 Kubernetes MCP 使用自身的 kubeconfig 和 ServiceAccount 访问集群，入口由 TLS 和 NetworkPolicy 保护；Prometheus MCP 入口由 TLS 和 NetworkPolicy 保护，其访问 Prometheus 的凭据配置在 `prometheus-mcp-backend` Secret，不能用来替代 Airlock 的 API Token。

### 2. 配置工具导出与权限

编辑 `.local/production/exports.yaml`，内容与 [生产导出模板](../../examples/production/exports.yaml) 一致：

```yaml
# Only explicitly named tools enter review. New tools are never implicitly read-only.
rules:
  - upstream: k8s
    match: [pods_list_in_namespace, pods_get, events_list]
    access: read
    scope: namespace
    roles: [observer, sre]
    paramLocks: {namespace: orders}
    timeoutSeconds: 20
    retries: 1
    concurrency: 8
    ratePerSecond: 5
    maxBytes: 262144
    maxLines: 300
  - upstream: prometheus
    match: [query, range_query]
    access: read
    scope: upstream
    roles: [observer, sre]
    canonical: {kind: promql, arg: query}
    timeoutSeconds: 20
    retries: 1
    concurrency: 4
    ratePerSecond: 2
    maxBytes: 262144
    maxLines: 300
```

`upstream` 必须对应连接配置的键；未命中规则的工具不暴露。审核通过后的默认名称为 `k8s.pods_get`、`prometheus.query` 等。`roles` 限定调用方角色，`paramLocks` 将 Kubernetes 命名空间固定为 `orders`。PromQL 校验不提供后端数据的租户隔离，数据范围仍需由 Prometheus 后端保证。

### 3. 主配置引用与凭据

保留 `.local/production/airlock.yaml` 的 [完整生产配置](../../examples/production/airlock.yaml)，确认其中包含以下字段；不要用这个片段替换完整文件：

```yaml
upstreamsFile: upstreams.yaml
exportsFile: exports.yaml
```

两个文件路径相对于主配置目录解析。Airlock 通过 HTTP MCP 调用工具，集群凭据由 Kubernetes MCP 管理。导出规则和 upstream 均省略 `secretRef`。

接入其他带 Bearer 认证的 HTTP MCP 时，可在对应 upstream 中使用 `secret: "${YOUR_MCP_TOKEN}"`，并将该环境变量加入网关运行 Secret。凭据字段只接受整值环境变量引用。仅提供 stdio 的服务使用 `transport: stdio`，程序和依赖需安装到网关镜像，参考 [local-stdio](../../examples/local-stdio/)。新增服务时分别合并 upstream 与导出规则，不要重复声明 YAML 顶层键；它不会自动继承 Kubernetes 的身份和权限。

### 4. 部署 Airlock 配置

生产指南中的 Secret、CA、镜像和数据库准备完成后，安装或更新本项目网关：

```bash
set -euo pipefail
source .local/production/site.env
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
helm upgrade --install airlock ./charts \
  --namespace airlock --create-namespace \
  -f "$SITE_DIR/airlock-values.yaml" \
  --set-string image.repository="$AIRLOCK_IMAGE_REPOSITORY" \
  --set-string image.tag="$AIRLOCK_IMAGE_TAG" \
  --set replicaCount=2 --set serverTls.enabled=true \
  --set autoscaling.enabled=false --set ingress.enabled=false \
  --set controlPlane.enabled=false \
  --set-string existingSecret=airlock-runtime \
  --set-file "config.airlock\.yaml=$SITE_DIR/airlock.yaml" \
  --set-file "config.upstreams\.yaml=$SITE_DIR/upstreams.yaml" \
  --set-file "config.exports\.yaml=$SITE_DIR/exports.yaml" \
  --wait --timeout 5m
```

首次执行前可追加 `--dry-run` 检查渲染。配置通过 Chart 的 ConfigMap 挂载到 `/etc/airlock/`；只修改本机文件不会更新集群，后续变更需完整重跑 Helm 命令。运行 Secret 的环境变量变化后需滚动重启网关。

### 5. 同步、审核与验收

```bash
kubectl -n airlock rollout status deployment/airlock --timeout=120s
kubectl -n airlock exec deployment/airlock -- \
  airlock check -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- \
  airlock exports sync -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- \
  airlock exports review -c /etc/airlock/airlock.yaml
```

首次安装按 [初始化步骤](../../examples/production/README.md#5-首次初始化与验收) 建立管理员并绑定 TOTP。在控制台「工具审核」检查名称、描述和 Schema 后批准；也可在网关 Pod 内逐项执行 `airlock exports approve -c /etc/airlock/airlock.yaml <工具ID>`。生产使用持久审批库，规则匹配不代表已经获准暴露。首次 `check` 可能提示尚未初始化或有待审核项，完成后再次检查。

为 Agent 创建独立账户，授予 `observer` 或 `sre` 角色、`production` 环境和 `orders` 命名空间权限，再签发其 API Token。客户端使用 Streamable HTTP 地址 `https://airlock.airlock.svc.cluster.local:8080/mcp`，请求头为 `Authorization: Bearer <该账户的 API Token>`，并信任入口 CA。集群外客户端需配置实际可达的受控 TLS 入口。

从 Agent 实际调用 `k8s.pods_list_in_namespace` 和 `prometheus.query`（如 `up{job="你的实际job"}`），确认允许范围成功、其他命名空间被拒绝、Secret/exec/写工具不可见。工具不可见时检查真实工具名、规则匹配、工具审核和账户授权；连接失败时检查 Service、TLS/CA、NetworkPolicy 和 MCP 的后端凭据。

## 配套权限与身份

[kubernetes/rbac.yaml](kubernetes/rbac.yaml) 为 Kubernetes MCP 使用的 `mcp-system:k8s-ro` 授予 orders 命名空间的 Pod/事件读取。MCP 挂载自动轮转的 ServiceAccount Token，通过 kubeconfig 的 tokenFile 读取。Airlock 使用独立的无集群权限身份。

写操作需要独立的 MCP 实例和写身份，并单独配置 upstream、审批与工具规则。

[kubernetes/networkpolicy.yaml](kubernetes/networkpolicy.yaml) 保护 MCP 命名空间，只允许 airlock 的网关 Pod 访问 8080。集群 CNI 需支持策略，命名空间与 Pod 标签应按现场配置核对。

## Admission policy

官方 Kubernetes MCP Helm Chart **默认不包含本仓库的 admission policy**。[Policy 和 Binding](kubernetes/admission-policy.yaml) 由管理员单独安装，Kubernetes API Server 执行，与 MCP 用 Helm 还是 YAML 安装无关：

```bash
# Kubernetes 1.30+，只在启用写权限前由管理员执行。
kubectl apply -f deploy/mcp-servers/kubernetes/admission-policy.yaml
```

规则只匹配 `system:serviceaccount:mcp-system:k8s-rw`，限制副本数及部分直接创建 Pod 的安全字段。它是局部限制而非完整 Pod 安全策略。默认写 RBAC 不允许创建 Pod；改变身份、权限范围或命名空间时重新审查规则。日常 MCP 身份无权修改准入策略。

## 可选服务

当前默认部署不包含 EKS MCP、Grafana MCP 或 Acorn。

- EKS MCP：适用于 CloudWatch、EKS Insights、VPC、IAM；集群内 Pod/Deployment 运维优先使用 Kubernetes MCP。[AWS 文档](https://awslabs.github.io/mcp/servers/eks-mcp-server/) 和[源码](https://github.com/awslabs/mcp/blob/main/src/eks-mcp-server/awslabs/eks_mcp_server/server.py) 给出 stdio 入口，所查资料未提供官方 Helm Chart。不能假设存在 HTTP 参数或服务地址。若需要，预装审核过的 Python 包到独立扩展镜像、配置最小 AWS 工作负载身份，通过 airlock stdio 接入；不得直接复用 Kubernetes Token 透传。默认不要启用 `--allow-write` 或敏感数据访问。
- Grafana MCP：使用 [http-grafana](../../examples/http-grafana/) 配置，要求实际服务的 TLS 与只读后端凭据；它不等于 Prometheus MCP。

本目录替代已删除的旧手工 Deployment。仓库删文件不会删除集群里之前安装的 `k8s-mcp`；迁移时先验证新服务、切换 upstream，再单独清理旧资源。
