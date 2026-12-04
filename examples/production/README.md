# 生产快速部署：airlock + Kubernetes MCP + Prometheus MCP

这是默认生产入口。部署三个 Helm release：`airlock`、`kubernetes-mcp`、`prometheus-mcp`。默认仅查询 `orders` 命名空间的 Pod/事件与一个 Prometheus 后端，不开放执行命令、Secret、写资源或 Prometheus 管理接口。工具描述审核通过后才对 Agent 可见。

配置使用真实的 Kubernetes Service DNS、挂载路径、投射身份和 TokenRequest 流程。你只需提供自己环境的镜像版本、数据库连接、后端 URL、CA 和证书。示例不附带任何可用凭据，也没有预设你的集群地址。所有命令从仓库根目录执行。

## 1. 基础设施与参数

需要：

- Kubernetes 及支持 NetworkPolicy 的 CNI；两台可调度节点供 airlock 分散部署。部署机安装支持 OCI 的 Helm 3、kubectl、jq、Docker 和 openssl。
- 可用的生产 PostgreSQL 和启用 TLS、认证的 Redis。使用托管服务或已有运维体系提供备份、恢复与监控。本例不把无备份的单 Pod 数据库当作生产依赖。
- 一个 Prometheus HTTP API；默认使用 HTTPS，地址在 `site.env` 的 `PROMETHEUS_URL` 修改。
- 由可信 CA 签发的三组 TLS 证书及 CA trust bundle；可使用企业 PKI 或 cert-manager，私钥不得提交 Git。
- 部署管理员拥有创建命名空间、RBAC 和相关资源的权限。运行中的 airlock 只持有为 `k8s-ro` 签发短 Token 的权限。

固定命名空间为 `airlock`、`mcp-system`、`orders`；修改时必须同步更改 RBAC、DNS、NetworkPolicy、助手和参数锁，不能只改 `helm -n`。

证书 SAN：

| Secret / 命名空间 | 必须覆盖的 DNS |
|---|---|
| `airlock-tls` / `airlock` | `airlock.airlock.svc.cluster.local`；端口转发管理时还需 `localhost` |
| `kubernetes-mcp-tls` / `mcp-system` | `kubernetes-mcp.mcp-system.svc.cluster.local` |
| `prometheus-mcp-tls` / `mcp-system` | `prometheus-mcp.mcp-system.svc.cluster.local` |

CA bundle 应包含以上服务、Redis 和 PostgreSQL 的签发 CA；Prometheus 后端的 CA 单独放入 backend Secret。证书链应包含所需中间 CA，不使用跳过校验选项。

```bash
umask 077
mkdir -p .local/production
cp examples/production/{airlock,upstreams,exports}.yaml .local/production/
cp examples/production/helm/airlock-values.yaml .local/production/
cp examples/production/site.env.example .local/production/site.env
```

编辑私有目录中的 `site.env`、`airlock.yaml` 中的 Redis 地址及 `site.env` 中的 `PROMETHEUS_URL`。`site.env` 中全部 `YOUR_...` 必须替换成真实值，镜像和 Chart 不使用 `latest`。配置目录已被 Git 忽略。

`charts/` 仅包含本项目的 airlock Chart。Kubernetes MCP 和 Prometheus MCP 从上游 OCI 安装，完整 `helm upgrade --install --set ...` 命令见 [MCP 安装 README](../../deploy/mcp-servers/README.md)。已拉取核对 Kubernetes Chart `0.1.3` 与 Prometheus Chart `0.18.0`；版本升级前重新审核参数与镜像。Prometheus 使用同一项目迁移前的正式版发行渠道，不能将旧 Chart 直接配新版本镜像。

## 2. 构建可签发短期 Token 的 airlock 镜像

```bash
set -euo pipefail
source .local/production/site.env
# BASE_TAG 固定为当前审核过的源码构建版本。
export BASE_TAG='YOUR_REGISTRY/airlock-base:YOUR_SOURCE_BUILD_TAG'
docker build -t "$BASE_TAG" .
docker build -f examples/production/Dockerfile \
  --build-arg AIRLOCK_IMAGE="$BASE_TAG" \
  -t "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG" .
docker push "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG"
```

扩展镜像安装 `kubectl` 和 `jq` 并包含 Token 助手；部署前检查 kubectl 与目标集群版本偏差在支持范围内，扫描并固定最终镜像构建产物。私有仓库拉取凭据使用平台已有的工作负载凭据机制或 Chart 的 `imagePullSecrets` 配置。

airlock 使用 `airlock-token-issuer` 身份，只有它的投射 Token 可访问签发接口。每次调用新签发的 `k8s-ro` Token 使用 API 返回的真实过期时间；MCP Pod 本身没有集群凭据。助手显式指定 kubeconfig，不依赖被凭据执行器清空的环境变量。

## 3. 准备 Secret 和信任配置

先确认 `kubectl config current-context` 与预期一致，再创建命名空间：

```bash
for ns in airlock mcp-system orders; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
done
```

在 `.local/production/runtime.env` 中通过密码管理器写入以下四项（每行 `KEY=value`，无 `export`；不要将该文件输出到终端或 CI 日志）：

```dotenv
AIRLOCK_PLANS_DSN=postgres://airlock:URL_ENCODED_PASSWORD@YOUR_POSTGRES_HOST:5432/airlock?sslmode=verify-full&sslrootcert=/etc/airlock-trust/ca.crt
AIRLOCK_PLANS_KEY=YOUR_32_BYTE_HEX_OR_BASE64_KEY
AIRLOCK_CONSOLE_SESSION_KEY=YOUR_OTHER_32_BYTE_HEX_OR_BASE64_KEY
AIRLOCK_REDIS_PASSWORD=YOUR_REDIS_PASSWORD
```

两个加密密钥分别用 `openssl rand -hex 32` 生成并安全备份，所有副本共用。数据库账号仅授予专用数据库/Schema 的建表、迁移和读写权限，不授予数据库超级用户；部署前创建数据库并检查 TLS 主机名。更换加密密钥前必须评估已有记录解密，不可每次安装重新生成。

将实际证书放到私有目录的 `airlock.crt/key`、`kubernetes-mcp.crt/key`、`prometheus-mcp.crt/key`；CA bundle 放到 `ca.crt`，Prometheus 后端 CA 放到 `prometheus-ca.crt`：

```bash
kubectl -n airlock create secret generic airlock-runtime \
  --from-env-file=.local/production/runtime.env --dry-run=client -o yaml | kubectl apply -f -
kubectl -n airlock create secret tls airlock-tls \
  --cert=.local/production/airlock.crt --key=.local/production/airlock.key \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n airlock create configmap airlock-trust \
  --from-file=ca.crt=.local/production/ca.crt --dry-run=client -o yaml | kubectl apply -f -
for name in kubernetes-mcp prometheus-mcp; do
  kubectl -n mcp-system create secret tls "$name-tls" \
    --cert=".local/production/$name.crt" --key=".local/production/$name.key" \
    --dry-run=client -o yaml | kubectl apply -f -
done
cp examples/production/helm/prometheus-http-config.yaml .local/production/
```

如果后端有认证，编辑私有 `prometheus-http-config.yaml`，加入只读后端凭据，例如 `authorization: {type: Bearer, credentials_file: /etc/prometheus-mcp-server/token}`，再在下面创建 Secret 的命令中添加 `--from-file=token=你的私有Token文件`。不要把认证信息写到 Helm `--set` 中。若使用无需认证的集群内后端，应通过 NetworkPolicy 限制访问，并清楚这是后端的认证边界。

```bash
kubectl -n mcp-system create secret generic prometheus-mcp-backend \
  --from-file=http-config.yaml=.local/production/prometheus-http-config.yaml \
  --from-file=web-config.yaml=examples/production/helm/prometheus-web-config.yaml \
  --from-file=ca.crt=.local/production/prometheus-ca.crt \
  --dry-run=client -o yaml | kubectl apply -f -
```

生产使用 Secret 管理系统或受控流水线维护这些对象，启用 Kubernetes Secret 静态加密并限制读取权限。不要将上述输出导出到公开构建日志。

## 4. 直接使用 Helm 安装

先按 [MCP 安装 README](../../deploy/mcp-servers/README.md#helm-直接安装) 的完整 `helm upgrade --install --set ...` 命令安装 Kubernetes MCP 与 Prometheus MCP，并创建其中的 RBAC、NetworkPolicy 和连接 ConfigMap。第三方服务不使用本地 Chart、values 文件或封装脚本。

再安装本项目网关。`--set-file` 用于完整配置文本，普通参数使用 `--set` / `--set-string`，不将凭据写入 Helm 参数：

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
  --set-file "config.issuer-kubeconfig\.yaml=examples/production/helm/issuer-kubeconfig.yaml" \
  --wait --timeout 5m
```

首次执行前，给完整命令追加 `--dry-run` 检查渲染结果，审核后去掉该参数再执行。Dry-run 不会检查证书、数据库连通性或实际下游权限。所有 `YOUR_...` 必须替换成真实值。

airlock 两副本共享 PostgreSQL 和 Redis；审计 JSONL 通过 stderr 交给现有日志采集器，采集端必须持久化、限制访问并设置保留策略。Hash 链按进程记录，不能把多副本混合日志视作一条全局链，也不能替代外部不可变存储。默认不开 HPA、公开 Ingress、Vault、OIDC、飞书或额外策略服务，避免引入未配置的依赖。Redis TLS 不关闭；使用 Redis ACL 时需确认当前客户端所需命令权限。

NetworkPolicy 限制 MCP 入口仅允许 airlock Pod，网关数据面仅允许 `agents` 命名空间，管理面仅允许 `ops` 命名空间。对这些命名空间的创建、标签和部署权限也必须受控。按实际网络规划补充出口策略：DNS、Kubernetes API、MCP、PostgreSQL、Redis、监控后端，不能凭示例猜测你的外部 CIDR。

## 5. 首次初始化与验收

```bash
kubectl -n airlock rollout status deployment/airlock --timeout=120s
kubectl -n airlock exec deployment/airlock -- \
  airlock check -c /etc/airlock/airlock.yaml
export AIRLOCK_SETUP_POD="$(kubectl -n airlock get pod -l app.kubernetes.io/name=airlock,app.kubernetes.io/instance=airlock -o jsonpath='{.items[0].metadata.name}')"
kubectl -n airlock port-forward "pod/$AIRLOCK_SETUP_POD" 8081:8081
```

通过受控终端在 `$AIRLOCK_SETUP_POD` 同一 Pod 的日志中取得一次性 setup token（不要分享日志），浏览器访问 `https://localhost:8081/ui/`，信任企业 CA，建立管理员并绑定 TOTP。创建独立的 `observer` / `sre` Agent 账号，设置租户、环境 `production`、命名空间 `orders` 后签发各自的 API Token；不要给 Agent 管理员或审批人身份。控制台“工具审核”逐项检查真实名称、描述、Schema，批准后才启用 Agent。首次 `check` 对尚未建立管理员或待审核项可能有提示，初始化后再执行一次。

也可在 Pod 内同步描述并由管理员审核指定 ID：

```bash
kubectl -n airlock exec deployment/airlock -- airlock exports sync -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- airlock exports review -c /etc/airlock/airlock.yaml
# 逐项检查后运行：airlock exports approve -c /etc/airlock/airlock.yaml <工具ID>
```

Agent 使用 `https://airlock.airlock.svc.cluster.local:8080/mcp` 和自己的 API Token；客户端信任 CA。集群外接入需另建受控 TLS 入口，管理面与 Agent 入口分开，不能直接将整个 8081 公开。Chart 的可选 Ingress 仅路由 `/mcp`，须按控制器配置后端 HTTPS 与证书校验，并使 NetworkPolicy 放行实际 ingress controller 命名空间；OIDC 自动发现还需增加对应数据面 metadata 路由。不要只开 Ingress 而遗漏这些配套配置。

上线前实际验证：orders Pod 查询成功，其他命名空间查询失败，Secret/exec/写工具不可见；PromQL 查询 `up{job="你的实际job"}` 成功；重启一个网关副本后用户、工具审核和共享限额仍有效。Prometheus 后端凭据应只看到允许的数据；PromQL 校验与 namespace 参数锁不是 Prometheus 多租户隔离措施。

## 6. 升级与写操作

修改固定镜像或 Chart 版本后，使用完整 Helm 命令 dry-run、审核并重新安装，再同步下游描述。Secret 环境变量变更后滚动重启 airlock；修改 Prometheus backend Secret 后重启 Prometheus MCP，确认认证生效。回滚分别使用 `helm history` / `helm rollback`，数据库迁移和加密密钥的回滚兼容性需单独核对。

默认不部署写身份。确需伸缩时，管理员单独审核并安装 [write-rbac.yaml](../../deploy/mcp-servers/kubernetes/write-rbac.yaml)、[admission-policy.yaml](../../deploy/mcp-servers/kubernetes/admission-policy.yaml)（Kubernetes 1.30+），将 Kubernetes MCP 安装命令的 `--set config.read_only=true` 改为 `false` 后完整重跑，再合并 [写规则片段](../snippets/k8s-write.yaml)。只开放 `resources_scale`，副本上限 20；请求者与审批者分离，先在受控工作负载上验证审批、执行和失败恢复。当前上游 `resources_scale` 没有原生 Dry-Run 参数，本例不伪造预演；若组织策略要求真实 Dry-Run，应保持写操作关闭，直到接入支持预演的工具。不能只凭配置加载成功即上线写入。

`policy/` 保留可选的 Rego 模板与测试；本基线使用内置策略，不自动加载这些业务授权样例。需要时通过审核后的签名 Bundle 启用。EKS MCP 与 Grafana 接入属于额外配置，不是本基线依赖，参见 [MCP 部署指南](../../deploy/mcp-servers/README.md) 与 [HTTP Grafana 配置](../http-grafana/)。

本示例的自动检查覆盖配置加载、Chart 渲染和相关测试；没有你环境的数据库、证书、集群和镜像仓库，无法替代上述实际部署验收。

切换配置不会自动卸载原有 MCP release 或移除旧 RBAC，确认无引用后由管理员单独清理。
