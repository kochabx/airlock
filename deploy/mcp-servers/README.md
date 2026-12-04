# MCP Server 生产部署

统一入口为 [生产快速部署](../../examples/production/README.md)，其中包含网关配置、Token 助手镜像、Secret 创建命令和本项目 Helm 安装命令。第三方 MCP 服务直接使用本 README 的上游 Helm 命令。命令从仓库根目录执行。

| 服务 | Chart 来源 | 默认权限 |
|---|---|---|
| Kubernetes MCP | `oci://ghcr.io/containers/charts/kubernetes-mcp-server`（项目官方） | TLS、无 Pod 凭据、请求 Token 透传，仅 orders Pod/事件读取 |
| Prometheus MCP | `oci://ghcr.io/tjhop/charts/prometheus-mcp-server`（上游历史正式版） | TLS、只开放 query/range_query，后端凭据通过 Secret 挂载 |
| airlock | `charts` | TLS、管理端隔离、两副本、加密 PostgreSQL、TLS Redis、工具审核 |

根目录 `charts/` 仅保存本项目的 `airlock` Chart。Kubernetes MCP 与 Prometheus MCP 均从上游安装，不在本仓库复制、封装或维护第三方 Chart。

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
  --set serviceAccount.automountToken=false --set rbac.create=false \
  --set tls.enabled=true --set-string tls.secretName=kubernetes-mcp-tls \
  --set config.stateless=true --set config.read_only=true \
  --set-string config.cluster_auth_mode=passthrough \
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

## 配套权限与身份

[kubernetes/rbac.yaml](kubernetes/rbac.yaml) 只为 `mcp-system:k8s-ro` 授予 orders 命名空间的 Pod/事件读取；`airlock:airlock-token-issuer` 只能为它签发 Token。[助手](kubernetes/token-helper.sh) 显式读取 `/etc/airlock/issuer-kubeconfig.yaml`，由生产 Chart 投射自动轮转的身份 Token，无需挂载管理员 kubeconfig。MCP 服务本身不挂载 Token，也不绑定角色。

默认不安装写身份；可选 [write-rbac.yaml](kubernetes/write-rbac.yaml) 仅允许 orders Deployment 伸缩。它会扩展签发器 Role，重新应用基线只读 RBAC 时会收回写 Token 签发权限；升级时需明确重新启用可选写配置。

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
