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

#### HTTPS 如何实现

Service 本身不做 HTTPS：ClusterIP Service 只在四层转发 TCP，不解密、不持有证书。TLS 在两端的容器里完成：

1. **服务端：MCP 进程自己用 TLS 监听。** 安装时的 `tls.enabled=true` + `tls.secretName=kubernetes-mcp-tls` 让 chart 把证书 Secret 挂进 Pod，`kubernetes-mcp-server` 用它在 8080 提供 HTTPS；Prometheus MCP 的 `prometheus-mcp-tls` 挂在 `/etc/listener-tls/`。Service 为 `ClusterIP:8080`，`ingress.enabled=false`，中间没有任何 TLS 终止点。
2. **证书：自己用 CA 签发，存成 Secret。** 按 [生产指南](../../examples/production/README.md) 用 `kubectl -n mcp-system create secret tls <name>-tls --cert=... --key=...` 创建。证书 SAN 必须覆盖 Service 的集群内域名：

   | Secret | 必须包含的 SAN |
   |---|---|
   | `kubernetes-mcp-tls` | `kubernetes-mcp.mcp-system.svc.cluster.local` |
   | `prometheus-mcp-tls` | `prometheus-mcp.mcp-system.svc.cluster.local` |

   upstream `endpoint` 的主机名必须与 SAN 完全一致，否则握手失败；改服务名时 DNS、证书 SAN 和 NetworkPolicy 要一起改。
3. **客户端：Airlock 用 CA 校验服务端证书。** 签发 CA 放进 `airlock-trust` ConfigMap，由 Helm values 挂到 Airlock 容器的 `/etc/airlock-trust/`，upstream 的 `caFile: /etc/airlock-trust/ca.crt` 指向它。Airlock 不提供跳过校验的选项。

整条链路：Airlock（用 CA 校验）→ Service（四层透传）→ MCP Pod（出示自己的证书）。这是单向 TLS：链路加密、服务端身份可信，但 MCP 不验证调用方是不是 Airlock，见下一节。

#### 认证

一次调用经过三段，各段凭据互不替代：

| 段 | 谁证明身份 | 配在哪 |
|---|---|---|
| Agent → Airlock | Agent 的 API Token（控制台「用户」页为服务账户签发） | Agent 客户端的 `Authorization: Bearer` |
| Airlock → MCP | Airlock 自己 | 本文件 upstream 的 `secret` / `certFile`+`keyFile` |
| MCP → 后端 | MCP 自己（Kubernetes ServiceAccount、Prometheus 凭据） | MCP 自身的部署（见上文） |

**上面的模板在 Airlock → MCP 这一段不做身份认证**：`caFile` 只让 Airlock 校验 MCP 的服务端证书（单向 TLS），MCP 并不知道调用方是谁。此时唯一的访问控制是 NetworkPolicy：只放行 Airlock Pod 访问 `mcp-system` 的 8080 端口。凡能绕过该策略到达 MCP 的进程，都可以绕开 Airlock 的鉴权、审批和审计直接调用工具。生产环境建议再加下面两种方式之一（推荐 mTLS），并保留 NetworkPolicy。

**方式一：Bearer Token**（MCP 入口必须配置为校验同一个 Token，否则只是发送而无人验证）

1. `secret` 与 `endpoint`、`caFile` 同级，写在对应 upstream 下，值只能是整值环境变量引用，写明文会加载失败：

   ```yaml
   upstreams:
     k8s:
       transport: http
       endpoint: https://kubernetes-mcp.mcp-system.svc.cluster.local:8080/mcp
       caFile: /etc/airlock-trust/ca.crt
       secret: "${K8S_MCP_TOKEN}"
       # header: X-Api-Key   # 可选：MCP 要求其他 header 时填写，值按原样发送
       ...
     prometheus:
       ...
       secret: "${PROM_MCP_TOKEN}"
   ```

   不写 `header` 时，Airlock 发送 `Authorization: Bearer <值>`（值本身含空格时原样发送，例如 `Basic ...`）。`header` 不能是 `Host` 或 `Cookie`。

2. 把变量写进网关运行 Secret 的来源文件 `.local/production/runtime.env`（每行 `KEY=value`，不要输出到终端或日志）：

   ```
   K8S_MCP_TOKEN=...
   PROM_MCP_TOKEN=...
   ```

3. 更新 Secret 并滚动重启 Airlock（`airlock-runtime` 由 Helm 的 `existingSecret` 注入为环境变量，变量改动需要重启才生效）：

   ```bash
   kubectl -n airlock create secret generic airlock-runtime \
     --from-env-file=.local/production/runtime.env --dry-run=client -o yaml | kubectl apply -f -
   ```

   ```bash
   kubectl -n airlock rollout restart deploy/airlock
   ```

4. 在 MCP 一侧配置同一个 Token 作为入口校验（具体参数见该 MCP 的文档）。Kubernetes MCP 和 Prometheus MCP 的 Token 应各自独立，轮换时先让 MCP 同时接受新旧值，再更新 Airlock。

**方式二：双向 TLS（mTLS，推荐）**

在单向 TLS 的基础上，再让 Airlock 出示客户端证书，MCP 侧校验它的 CA 和身份（`CN=airlock`），不是 Airlock 的连接在握手阶段就被拒绝。完整步骤如下（命令从仓库根目录执行，私钥只放在 `.local/production/`，不要输出到终端或提交）。

1. **准备客户端 CA**。可以复用签发服务端证书的 CA；更推荐单独建一个只用于签客户端证书的 CA，这样服务端证书泄露也无法冒充 Airlock：

   ```bash
   umask 077
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
     -subj "/CN=airlock-client-ca" \
     -keyout .local/production/client-ca.key -out .local/production/client-ca.crt
   ```

2. **签发 Airlock 的客户端证书**。`CN` 必须是 `airlock`（sidecar 按它放行），用途必须含 `clientAuth`：

   ```bash
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
     -subj "/CN=airlock" \
     -keyout .local/production/airlock-client.key -out .local/production/airlock-client.csr
   openssl x509 -req -days 90 -in .local/production/airlock-client.csr \
     -CA .local/production/client-ca.crt -CAkey .local/production/client-ca.key -CAcreateserial \
     -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n") \
     -out .local/production/airlock-client.crt
   openssl verify -CAfile .local/production/client-ca.crt .local/production/airlock-client.crt
   ```

   已使用 cert-manager 时，改为用同一 Issuer 签一个 `Certificate`（`commonName: airlock`、`usages: [client auth]`、`secretName: airlock-mcp-client`），并跳过下一步的手工创建。

3. **把证书交给两端**：客户端证书和私钥进 Airlock 命名空间，客户端 CA（只要公钥证书）进 MCP 命名空间：

   ```bash
   kubectl -n airlock create secret tls airlock-mcp-client \
     --cert=.local/production/airlock-client.crt --key=.local/production/airlock-client.key \
     --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n mcp-system create secret generic airlock-client-ca \
     --from-file=ca.crt=.local/production/client-ca.crt --dry-run=client -o yaml | kubectl apply -f -
   ```

4. **挂载到 Airlock 容器**。在 `.local/production/airlock-values.yaml` 的 `extraVolumes` / `extraVolumeMounts` 中追加（保留已有的 `listener-tls`、`trust`）：

   ```yaml
   extraVolumes:
     - name: mcp-client
       secret: {secretName: airlock-mcp-client}
   extraVolumeMounts:
     - {name: mcp-client, mountPath: /etc/airlock-client, readOnly: true}
   ```

5. **在 upstream 中引用**，与 `caFile` 并列：

   ```yaml
   upstreams:
     k8s:
       transport: http
       endpoint: https://kubernetes-mcp.mcp-system.svc.cluster.local:8443/mcp
       caFile: /etc/airlock-trust/ca.crt
       certFile: /etc/airlock-client/tls.crt
       keyFile: /etc/airlock-client/tls.key
       ...
     prometheus:
       ...
       certFile: /etc/airlock-client/tls.crt
       keyFile: /etc/airlock-client/tls.key
   ```

   并在主配置 `airlock.yaml` 中打开强制检查，之后任何漏配客户端证书的非本机 upstream 都会加载失败：

   ```yaml
   tls:
     requireDownstreamMtls: true
   ```

6. **让 MCP 侧要求并校验客户端证书**。MCP 服务本身支持客户端证书校验时，把 `airlock-client-ca` 配成它的客户端 CA 并打开强制校验即可，端口保持 8080。不支持时（多数社区 MCP 如此），按 [mTLS sidecar](../mtls-sidecar/README.md) 在同一个 Pod 里放一个 nginx：
   - MCP 进程关闭自身 TLS，只监听 `127.0.0.1:8080`；
   - sidecar 监听 `:8443`，服务端证书挂 `kubernetes-mcp-tls`（SAN 不变），客户端 CA 挂 `airlock-client-ca`，`ssl_verify_client on`，并只放行 `CN=airlock`；
   - Service 的端口改指 sidecar 的 8443，upstream `endpoint` 同步改为 `:8443`（上面第 5 步示例即此情形）；
   - [NetworkPolicy](kubernetes/networkpolicy.yaml) 的放行端口从 8080 改为 8443。

   Prometheus MCP 同样处理。

7. **部署并验证**：用 [生产指南](../../examples/production/README.md) 中的 `helm upgrade --install airlock ./charts ...` 命令重新部署（`--set-file` 会带上更新后的 `airlock.yaml` 和 `upstreams.yaml`），然后：

   - 正向：`kubectl -n airlock rollout status deploy/airlock` 完成，Airlock 日志中没有 upstream 的 TLS / 连接错误，Agent 调 `k8s.pods_list_in_namespace` 成功。
   - 反向：确认不带 Airlock 证书的客户端连不上。NetworkPolicy 会先拦住其他 Pod，因此临时在策略中放行一个测试 Pod，验证后立即恢复：

     ```bash
     kubectl -n mcp-system run mtls-check --rm -it --restart=Never --image=curlimages/curl -- \
       curl -sk -o /dev/null -w '%{http_code}\n' https://kubernetes-mcp.mcp-system.svc.cluster.local:8443/mcp
     ```

     预期是握手失败（curl 报 SSL 错误、无状态码）；若用其他 CN 的证书访问，预期返回 `403`。

8. **轮换**：Airlock 在每次新握手时重新读取 `certFile` / `keyFile`，更新 `airlock-mcp-client` Secret 后等待 kubelet 同步挂载（约一分钟）即可，无需重启；cert-manager 会自动续签。轮换客户端 CA 时，先让 MCP 侧的 `airlock-client-ca` 同时包含新旧 CA，换完 Airlock 证书后再移除旧 CA。sidecar 的 nginx 需 `nginx -s reload` 或重启 Pod 才会加载新的服务端证书。

**不要混用的凭据**：`prometheus-mcp-backend` 中的凭据是 MCP 访问 Prometheus 用的，Kubernetes MCP 的 kubeconfig/ServiceAccount 是访问集群用的，二者都不要写进 Airlock 的 upstream；Agent 的 API Token 也不会转发给 MCP。需要按调用、按读写区分下游凭据时，改用导出规则上的 `secretRef`（`env:` / `exec:` / `vault:` / `oauth:`，见 [配置说明](../../docs/configuration.md)）。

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
