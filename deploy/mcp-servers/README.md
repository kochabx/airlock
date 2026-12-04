# MCP Server 部署指南（Helm）

本文从仓库根目录执行命令，默认部署 Kubernetes MCP 和 Prometheus MCP，接入 airlock。EKS MCP 作为 AWS 诊断能力的可选补充；Acorn 暂不安装。

| 服务 | 项目 | 部署方式 | 用途 |
|---|---|---|---|
| Kubernetes MCP | [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server) | 官方 OCI Helm Chart | Kubernetes 资源查询与操作，包含 EKS 集群内的资源 |
| Prometheus MCP | [prometheus/prometheus-mcp](https://github.com/prometheus/prometheus-mcp) | 项目 Helm Chart，注意迁移说明 | PromQL 查询、指标与告警分析 |
| EKS MCP（可选） | [awslabs EKS MCP](https://awslabs.github.io/mcp/servers/eks-mcp-server/) | 官方 stdio 入口；本文不假设存在官方 Helm Chart | CloudWatch、EKS Insights、VPC、IAM 等 AWS 能力 |

## 1. 准备参数

需要 Helm 3（支持 OCI）、kubectl，以及目标集群的部署权限。Prometheus 必须已部署并可从 MCP Pod 访问；本指南不安装 Prometheus 本体。

```bash
export MCP_NAMESPACE=mcp-system
export K8S_CHART_VERSION='填写已审核的 Chart 版本'
export K8S_IMAGE_VERSION='填写对应的镜像标签，如 vX.Y.Z'
export PROMETHEUS_URL='http://prometheus-operated.monitoring.svc.cluster.local:9090'

kubectl config current-context
helm version --short
kubectl create namespace "$MCP_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
```

Chart 版本和镜像标签分别确认，不使用 `latest`。先检查目标 Chart 的参数：

```bash
helm show chart oci://ghcr.io/containers/charts/kubernetes-mcp-server \
  --version "$K8S_CHART_VERSION"
helm show values oci://ghcr.io/containers/charts/kubernetes-mcp-server \
  --version "$K8S_CHART_VERSION" > /tmp/kubernetes-mcp-defaults.yaml
```

下文参数按上游 Chart 当前的 [values.yaml](https://github.com/containers/kubernetes-mcp-server/blob/main/charts/kubernetes-mcp-server/values.yaml) 编写，安装前与所选版本比对。Helm 会接受一些模板没有使用的未知参数，因此不能只以命令成功判断参数生效。

## 2. Kubernetes MCP

### 2.1 安装

沿用本仓库的凭据透传方案：MCP Pod 不挂载 ServiceAccount Token、不绑定 RBAC；airlock 为每次调用提供短期 Token。只读和写身份由 [kubernetes/rbac.yaml](kubernetes/rbac.yaml) 创建，Token 签发助手为 [kubernetes/token-helper.sh](kubernetes/token-helper.sh)。

命名空间创建后，按实际目标命名空间调整 RBAC 中的写权限 RoleBinding，再安装：

```bash
kubectl apply -f deploy/mcp-servers/kubernetes/rbac.yaml
```

将助手安装到 airlock 的 `/opt/airlock/bin/token-helper.sh`；运行环境需要 `kubectl`、`bc`、支持 `-d` 的 `date` 和 `sed -E`。助手须使用有 TokenRequest 权限的身份，例如清单中的 `airlock-token-issuer`，不能假设默认 airlock Helm Pod 已获得该身份。生产环境也可使用 Vault Kubernetes Secrets Engine 替代助手，配置见 [配置规范](../../docs/configuration.md)。

先创建只有 API Server 地址和 CA 路径的 kubeconfig。它不包含用户凭据：

```bash
cat > /tmp/kubernetes-mcp-kubeconfig.yaml <<'YAML'
apiVersion: v1
kind: Config
clusters:
  - name: in-cluster
    cluster:
      server: https://kubernetes.default.svc
      certificate-authority: /etc/kubernetes-mcp-ca/ca.crt
contexts:
  - name: in-cluster
    context:
      cluster: in-cluster
current-context: in-cluster
YAML

kubectl -n "$MCP_NAMESPACE" create configmap kubernetes-mcp-connection \
  --from-file=kubeconfig=/tmp/kubernetes-mcp-kubeconfig.yaml \
  --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install kubernetes-mcp \
  oci://ghcr.io/containers/charts/kubernetes-mcp-server \
  --namespace "$MCP_NAMESPACE" --create-namespace \
  --version "$K8S_CHART_VERSION" \
  --set-string fullnameOverride=kubernetes-mcp \
  --set-string image.version="$K8S_IMAGE_VERSION" \
  --set replicaCount=1 \
  --set ingress.enabled=false \
  --set service.type=ClusterIP \
  --set service.port=8080 \
  --set serviceAccount.automountToken=false \
  --set rbac.create=false \
  --set config.stateless=true \
  --set config.read_only=true \
  --set-string config.cluster_auth_mode=passthrough \
  --set-string config.kubeconfig=/etc/kubernetes-mcp-connection/kubeconfig \
  --set-json 'config.denied_resources=[{"group":"","version":"v1","kind":"Secret"}]' \
  --set-json 'extraVolumes=[{"name":"connection","configMap":{"name":"kubernetes-mcp-connection"}},{"name":"cluster-ca","configMap":{"name":"kube-root-ca.crt"}}]' \
  --set-json 'extraVolumeMounts=[{"name":"connection","mountPath":"/etc/kubernetes-mcp-connection","readOnly":true},{"name":"cluster-ca","mountPath":"/etc/kubernetes-mcp-ca","readOnly":true}]' \
  --set resources.requests.cpu=100m \
  --set resources.requests.memory=128Mi \
  --set resources.limits.cpu=500m \
  --set resources.limits.memory=512Mi \
  --wait --timeout 5m
```

这里先启用 `config.read_only=true`。需要写操作时，完整重跑安装命令并改为 `false`，同时配置 airlock 的写规则、审批和目标命名空间 RBAC。关闭只读开关不会自动授予 Kubernetes 权限。

本例的 Service 为 `kubernetes-mcp`。如果集群以前安装过手工管理的 `k8s-mcp`，先验证新服务并切换 upstream，再单独清理旧 Deployment、Service 和配置。删除仓库旧文件不会删除集群资源。

### 2.2 接入 airlock

合并到现有 `upstreams.yaml`，命名空间如有修改需同步替换：

```yaml
upstreams:
  k8s:
    transport: http
    endpoint: http://kubernetes-mcp.mcp-system.svc.cluster.local:8080/mcp
    timeoutSeconds: 60
```

`exports.yaml` 复用 [k8s-mcp 示例](../../examples/k8s-mcp/)，只读规则使用 `secretRef: exec:k8s-ro`。必须先准备示例所需的 Token 签发助手、签发身份与 RBAC；仅安装 MCP Chart 不会创建它们。示例清单固定使用 `mcp-system`，更换命名空间时要同步调整全部身份引用。

生产环境应用 [kubernetes/networkpolicy.yaml](kubernetes/networkpolicy.yaml)，只允许 `airlock` 命名空间中带 `app.kubernetes.io/name: airlock` 标签的 Pod 访问 MCP 命名空间内的 8080 端口。该清单选择 `mcp-system` 内所有 Pod，会同时保护 Kubernetes 和 Prometheus MCP；修改命名空间或 airlock 标签时同步调整，集群 CNI 必须支持 NetworkPolicy。

```bash
kubectl apply -f deploy/mcp-servers/kubernetes/networkpolicy.yaml
```

### 2.3 可选 admission policy

官方 Helm Chart 默认不包含本仓库的 admission policy。它是 Kubernetes API Server 执行的集群准入规则，不由 MCP Server 加载，也不受 MCP 的安装方式影响。Kubernetes 1.30+ 可由具有相应权限的管理员单独安装 [Policy 和 Binding](kubernetes/admission-policy.yaml)：

```bash
kubectl apply -f deploy/mcp-servers/kubernetes/admission-policy.yaml
kubectl get validatingadmissionpolicy k8s-rw-limits
kubectl get validatingadmissionpolicybinding k8s-rw-limits
```

策略只匹配 `system:serviceaccount:mcp-system:k8s-rw`：限制相关工作负载副本不超过 20，并限制直接创建 Pod 时的 privileged 容器和 hostNetwork。换用其他身份或命名空间后需修改 `matchConditions`。它是局部限制示例，不是完整 Pod 安全策略；Pod 模板、其他安全字段等需要额外规则。默认只读安装无需这份写入策略。

Helm 安装的 MCP 可以提交 Kubernetes 资源，前提是所选版本暴露相应工具、关闭只读限制且调用身份有目标资源权限。但不应给日常 `k8s-rw` 身份创建或修改准入策略的权限；本例 RBAC 也未授予该权限，应由管理员独立管理策略。

## 3. Prometheus MCP

### 3.1 选择并固定 Chart

项目已迁移到 Prometheus 组织。[迁移记录](https://github.com/prometheus/prometheus-mcp/blob/main/CHANGELOG.md) 说明从 0.19 系列开始更换镜像、二进制及环境变量，并停止向旧 OCI Chart 地址发布新版本。部分 README 仍保留旧地址，因此本文将旧版安装与新版选择分开。

如果使用迁移前发布的 Chart，先填写确实存在且已审核的版本：

```bash
export PROM_CHART='oci://ghcr.io/tjhop/charts/prometheus-mcp-server'
export PROM_CHART_VERSION='填写旧 OCI 中实际存在的版本'

helm show chart "$PROM_CHART" --version "$PROM_CHART_VERSION"
helm show values "$PROM_CHART" --version "$PROM_CHART_VERSION" \
  > /tmp/prometheus-mcp-defaults.yaml
```

该旧 OCI 地址属于同一项目的历史发行渠道。要使用迁移后的新版本，先在 [prometheus-community Helm Charts](https://github.com/prometheus-community/helm-charts) 确认正式发布的 Chart 名称、版本和 values，再替换 `PROM_CHART` 及安装参数；不要只将旧 Chart 的 `image.repository` 改成新镜像。本文未验证新 Chart 的发布状态。

### 3.2 安装

以下参数对应项目历史 Chart 的 [values 定义](https://github.com/prometheus/prometheus-mcp/blob/v0.18.0/charts/prometheus-mcp-server/values.yaml)。所选版本须支持这些键；不支持时先调整参数。

```bash
helm upgrade --install prometheus-mcp "$PROM_CHART" \
  --namespace "$MCP_NAMESPACE" --create-namespace \
  --version "$PROM_CHART_VERSION" \
  --set-string fullnameOverride=prometheus-mcp \
  --set replicaCount=1 \
  --set ingress.enabled=false \
  --set service.type=ClusterIP \
  --set service.port=8080 \
  --set-string prometheus.url="$PROMETHEUS_URL" \
  --set-string prometheus.timeout=30s \
  --set prometheus.truncationLimit=1000 \
  --set-string mcp.transport=http \
  --set-json 'mcp.tools=["query","range_query","label_names","label_values","metric_metadata","list_targets","list_alerts","list_rules","build_info"]' \
  --set tsdbAdmin.enabled=false \
  --set serviceAccount.automountServiceAccountToken=false \
  --set resources.requests.cpu=100m \
  --set resources.requests.memory=128Mi \
  --set resources.limits.cpu=500m \
  --set resources.limits.memory=512Mi \
  --wait --timeout 5m
```

显式选择查询工具，避免默认 `all` 将 `reload`、`quit` 等管理操作一起暴露。Prometheus MCP 不需要 Kubernetes API RBAC；它需要的是 Prometheus HTTP API 的网络访问和认证权限。使用 NetworkPolicy 限制 MCP 入口，仅允许 airlock 访问。

如果 Prometheus 需要认证，在本机准备权限为 `0600` 的 `http-config.yaml`（按所选版本支持的 Prometheus HTTP client 配置格式），然后创建 Secret：

```bash
kubectl -n "$MCP_NAMESPACE" create secret generic prometheus-mcp-http \
  --from-file=http-config.yaml=./http-config.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
```

完整重跑安装命令，追加 `--set httpConfig.enabled=true --set-string httpConfig.existingSecret=prometheus-mcp-http`。不要通过 `--set` 传密码。这个 Secret 用于 MCP 访问 Prometheus，不是 MCP 入口的认证配置。请求 Authorization 透传行为需按所选 Server 版本确认。

### 3.3 接入 airlock

将此项与 `k8s` 合并到同一个 `upstreams` 映射：

```yaml
upstreams:
  prometheus:
    transport: http
    endpoint: http://prometheus-mcp.mcp-system.svc.cluster.local:8080/mcp
    timeoutSeconds: 60
```

在 `exports.yaml` 合并查询工具规则：

```yaml
rules:
  - upstream: prometheus
    match: [query, range_query, label_names, label_values, metric_metadata, list_targets, list_alerts, list_rules, build_info]
    access: read
    scope: upstream
    roles: [observer, dev, sre]
```

若要启用 PromQL 参数规范化与查询范围限制，按 [配置规范](../../docs/configuration.md) 为查询工具增加对应配置。

## 4. EKS MCP（可选）

建议先使用 Kubernetes MCP 管理 EKS 集群内的资源，需要 CloudWatch、EKS Insights、VPC 或 IAM 工具时再增加 EKS MCP。

截至本次核对（2026-12-04），[AWS 官方文档](https://awslabs.github.io/mcp/servers/eks-mcp-server/) 给出的启动方式为 stdio；[源码入口](https://github.com/awslabs/mcp/blob/main/src/eks-mcp-server/awslabs/eks_mcp_server/server.py) 未提供 HTTP transport 启动参数，所查文档未提供官方 Helm Chart。不能凭空填写 `awslabs/eks-mcp-server` Chart 或 `/mcp` 服务地址。

本仓库支持让 airlock 启动 stdio 子进程。先在 airlock 运行环境安装固定版本的 Python 包：

```bash
uv tool install 'awslabs.eks-mcp-server==<已审核且已发布的版本>'
```

在宿主机运行时确认实际二进制路径；在 Kubernetes 中部署时，应将 Python 和该包预装入自定义 airlock 镜像，并使用固定路径（例如 `/opt/eks-mcp/bin/awslabs.eks-mcp-server`）。本仓库默认 airlock 镜像只有 Go 程序和 CA，不能直接运行这个 Python 服务。

对应 upstream 示例（路径按实际安装位置修改）：

```yaml
upstreams:
  eks:
    transport: stdio
    command: /opt/eks-mcp/bin/awslabs.eks-mcp-server
    args: []
    passEnv:
      - PATH
      - HOME
      - AWS_REGION
      - AWS_DEFAULT_REGION
      - AWS_ACCESS_KEY_ID
      - AWS_SECRET_ACCESS_KEY
      - AWS_SESSION_TOKEN
      - AWS_ROLE_ARN
      - AWS_WEB_IDENTITY_TOKEN_FILE
      - AWS_CONTAINER_CREDENTIALS_FULL_URI
      - AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
    timeoutSeconds: 120
```

默认不加 `--allow-write` 和 `--allow-sensitive-data-access`。后者会额外开放日志、事件及 Secret 等敏感数据访问，按需启用。IAM 模式需 AWS 身份；访问 Kubernetes 还需目标 EKS Access Entry 与对应授权。`EKS_AUTH_MODE=kubeconfig` 只注册 Kubernetes 相关工具，不能替代 AWS IAM 来访问 CloudWatch 等服务。

stdio 子进程不会自动继承全部环境变量，必须使用 `passEnv` 白名单；工作负载身份引用的 Token 文件还必须真实挂载并对进程可读。此服务不能直接套用 Kubernetes MCP 的逐请求 Bearer Token 方案。

若通过现有 airlock Chart 部署自定义镜像：

```bash
helm upgrade --install airlock ./deploy/helm/airlock \
  --namespace airlock --create-namespace \
  -f ./airlock-production-values.yaml \
  --set-string image.repository=YOUR_REGISTRY/airlock-with-eks-mcp \
  --set-string image.tag=YOUR_FIXED_TAG \
  --wait --timeout 5m
```

`airlock-production-values.yaml` 是你自行准备的完整生产配置，需包含合并后的 upstream、exports、审批库、Secret 和签名公钥等配置，参考 [airlock values](../helm/airlock/values.yaml)。这条命令部署的是本仓库的 airlock Chart，不是 AWS 官方 EKS MCP Chart。本 Chart 当前没有 ServiceAccount 和 projected token volume 的配置入口，使用 IRSA / EKS Pod Identity 前须先补齐工作负载身份支持；仅设置上面几个环境变量不会获得 AWS 身份。

## 5. 验证与工具审核

```bash
kubectl -n "$MCP_NAMESPACE" get pods,svc
kubectl -n "$MCP_NAMESPACE" rollout status deployment/kubernetes-mcp --timeout=120s
kubectl -n "$MCP_NAMESPACE" rollout status deployment/prometheus-mcp --timeout=120s
kubectl -n "$MCP_NAMESPACE" logs deployment/kubernetes-mcp --tail=100
kubectl -n "$MCP_NAMESPACE" logs deployment/prometheus-mcp --tail=100
```

合并配置并重启网关后，在有相同网络与凭据的 airlock 运行环境中执行（配置路径按实际修改）：

```bash
airlock check -c /etc/airlock/airlock.yaml
airlock exports sync -c /etc/airlock/airlock.yaml
airlock exports review -c /etc/airlock/airlock.yaml
airlock exports approve -c /etc/airlock/airlock.yaml <逐项审核通过的工具ID>
```

通过 MCP 客户端分别调用 Kubernetes 查询和 Prometheus 的 `query`（如 `up`），确认实际身份权限与返回结果。HTTP GET `/mcp` 的状态码不能代替 MCP 协议验证。集群内明文 HTTP 示例需要与 airlock 的 TLS 要求匹配；启用严格下游 TLS 时，为服务配置 TLS 或使用 [mTLS sidecar](../mtls-sidecar/README.md)。

## 6. 升级、回滚与卸载

升级时更新固定版本，先用原安装命令将 `--wait --timeout 5m` 替换为 `--dry-run` 检查渲染，再完整执行安装命令。每次都保留完整参数或将其整理为受版本管理的 values 文件；不要只传一个新参数而遗漏原有配置。不要把包含 Secret 的 dry-run 输出上传到公开日志。

```bash
helm history kubernetes-mcp -n "$MCP_NAMESPACE"
helm history prometheus-mcp -n "$MCP_NAMESPACE"

# 将 REVISION 替换为已验证的历史版本。
helm rollback kubernetes-mcp REVISION -n "$MCP_NAMESPACE" --wait --timeout 5m
helm rollback prometheus-mcp REVISION -n "$MCP_NAMESPACE" --wait --timeout 5m

# 确认不再使用后卸载。
helm uninstall kubernetes-mcp -n "$MCP_NAMESPACE"
helm uninstall prometheus-mcp -n "$MCP_NAMESPACE"
```

每次升级或回滚都重新执行工具同步与审核。手工创建的连接 ConfigMap、认证 Secret、RBAC 与 NetworkPolicy 不会随 Helm 自动卸载，确认无引用后单独清理。

本文已核对上游文档与参数定义；未连接实际集群执行安装，也未验证 OCI 拉取、镜像构建或 AWS 权限。
