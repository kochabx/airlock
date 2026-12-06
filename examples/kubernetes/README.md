# 生产快速部署：airlock + Kubernetes MCP + Grafana MCP

这是默认生产入口。部署三个 Helm release：`airlock`、`kubernetes-mcp`、`grafana-mcp`。默认只读查询全部命名空间的 Pod、事件和 Pod 日志，以及一个 Prometheus 后端，不开放执行命令、Secret、写资源或 Prometheus 管理接口。工具描述审核通过后才对 Agent 可见。

配置使用 Kubernetes Service DNS 和挂载路径，Kubernetes MCP 自行管理集群身份。你只需提供自己环境的镜像版本、数据库连接、后端 URL、CA 和证书。示例不附带任何可用凭据，也没有预设你的集群地址。所有命令从仓库根目录执行。


已有 Kubernetes MCP 时，直接修改 `.local/production/upstreams.yaml` 中的 `k8s.endpoint` 为实际 HTTPS MCP 地址，并配置其 CA。跳过 Kubernetes MCP 安装步骤，保留其现有集群身份配置。若 MCP 入口需要 Bearer 认证，在该 upstream 添加 `secret: "${K8S_MCP_TOKEN}"`，并将 `K8S_MCP_TOKEN` 写入 `airlock-runtime` 使用的 runtime.env 后更新 Secret、滚动重启 Airlock。入口认证与集群身份分别由 MCP 配置。导出规则和 upstream 的集群凭据由 MCP 管理。


## 1. 基础设施与参数

需要：

- Kubernetes 及支持 NetworkPolicy 的 CNI；两台可调度节点供 airlock 分散部署。部署机安装支持 OCI 的 Helm 3、kubectl、Docker 和 openssl。
- 可用的生产 PostgreSQL 和启用 TLS、认证的 Redis。使用托管服务或已有运维体系提供备份、恢复与监控。本例不把无备份的单 Pod 数据库当作生产依赖；验收或小规模环境可以打开 Chart 的 `postgresql.enabled` / `redis.enabled`，见 [Airlock 依赖](../../deploy/airlock-deps/README.md)。
- 一个已配置 Prometheus 数据源的 Grafana 实例及只读服务账户；默认使用 HTTPS，地址在 `site.env` 的 `GRAFANA_URL` 修改。
- CA trust bundle；Airlock 只监听明文 HTTP，需要从集群外访问时由 Ingress 提供 HTTPS（`ingress.tlsSecret`，可使用企业 PKI 或 cert-manager，私钥不得提交 Git）。MCP 侧的 Gateway 证书和 Airlock 客户端证书由 [certs.sh](../../deploy/mcp-servers/certs.sh) 签发。
- Gateway API v1.6+ 的 CRD，以及支持客户端证书校验的 Gateway 实现。所有 MCP 都经由一个 mTLS Gateway 访问，见 [MCP 部署指南](../../deploy/mcp-servers/README.md#2-证书与-gateway)。
- 部署管理员拥有创建命名空间、RBAC 和相关资源的权限。运行中的 airlock 通过 MCP 访问工具，集群权限授予 MCP 的身份。

固定命名空间为 `airlock`、`mcp-system`、`mcp-gateway`；修改时必须同步更改 RBAC、DNS、NetworkPolicy 和 HTTPRoute，不能只改 `helm -n`。Kubernetes MCP 默认可读全部命名空间，要收窄时见 [MCP 部署指南](../../deploy/mcp-servers/README.md#42-配置工具导出)。

证书 SAN：

| Secret / 命名空间 | 必须覆盖的 DNS |
|---|---|
| `airlock-tls` / `airlock`（仅 `ingress.enabled` 时） | `ingress.host` |
| `mcp-gateway-tls` / `mcp-gateway` | `site.env` 中的 `MCP_GATEWAY_HOST`（由 `certs.sh` 签发） |

CA bundle 应包含 MCP Gateway、Redis 和 PostgreSQL 的签发 CA。证书链应包含所需中间 CA，不使用跳过校验选项。

```bash
umask 077
mkdir -p .local/production
cp examples/production/{airlock,upstreams,exports}.yaml .local/production/
cp examples/production/helm/airlock-values.yaml .local/production/
cp examples/production/site.env.example .local/production/site.env
```

编辑私有目录中的 `site.env`、`airlock.yaml` 中的 Redis 地址及 `site.env` 中的 `GRAFANA_URL`。`site.env` 中全部 `YOUR_...` 必须替换成真实值，镜像和 Chart 不使用 `latest`。配置目录已被 Git 忽略。

`charts/` 仅包含本项目的 airlock Chart。Kubernetes MCP 和 Grafana MCP 的固定版本及 Helm 安装命令见 [MCP 部署指南](../../deploy/mcp-servers/README.md)。

## 2. airlock 镜像

CI 会把镜像推送到私有的 `ghcr.io/kochabx/airlock`，只构建 linux/amd64，拉取需要凭据（第 3 节创建 `ghcr-pull`）：`main` 分支的每次提交推送 `:main` 和 `:sha-<短 commit>`（其他分支不构建）；打 tag `v1.2.3` 时推送 `:1.2.3`。`site.env` 中的 `AIRLOCK_IMAGE_TAG` 写版本号或 `sha-…`，不要写 `main` 或 `latest`。

需要自己构建时（比如改过代码）：

```bash
set -euo pipefail
source .local/production/site.env
docker build -t "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG" .
docker push "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG"
```

## 3. 准备 Secret 和信任配置

先确认 `kubectl config current-context` 与预期一致，再创建命名空间：

```bash
for ns in airlock mcp-system; do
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

拉取私有镜像的凭据：在 GitHub 创建只勾选 `read:packages` 的 classic PAT，写入 `GHCR_PULL_TOKEN`（只放在当前 shell，不写进文件或历史），然后：

```bash
kubectl -n airlock create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io --docker-username=kochabx --docker-password="$GHCR_PULL_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -
```

两个加密密钥分别用 `openssl rand -hex 32` 生成并安全备份，所有副本共用。数据库账号仅授予专用数据库/Schema 的建表、迁移和读写权限，不授予数据库超级用户；部署前创建数据库并检查 TLS 主机名。更换加密密钥前必须评估已有记录解密，不可每次安装重新生成。

CA bundle 放到私有目录的 `ca.crt`。启用 Ingress 时，把 `ingress.host` 的 Web 证书放到 `airlock.crt/key` 并创建 `airlock-tls`。MCP Gateway 证书、Airlock 客户端证书和 `airlock-trust` 由 [certs.sh](../../deploy/mcp-servers/certs.sh) 创建（它会把签发 Gateway 证书的 CA 追加进 `ca.crt`）：

```bash
kubectl -n airlock create secret generic airlock-runtime \
  --from-env-file=.local/production/runtime.env --dry-run=client -o yaml | kubectl apply -f -
deploy/mcp-servers/certs.sh all
kubectl -n mcp-system create secret generic grafana-mcp-backend \
  --from-file=token=.local/production/grafana-viewer-token \
  --dry-run=client -o yaml | kubectl apply -f -
```

执行前将只读 Grafana 服务账户令牌保存到上述私有 token 文件。安装 Grafana MCP 后，将其入口 Secret `grafana-mcp` 的 `server-token` 解码后作为 `GRAFANA_MCP_TOKEN` 加入私有 runtime.env，再重跑上方 airlock-runtime Secret 命令。

生产使用 Secret 管理系统或受控流水线维护这些对象，启用 Kubernetes Secret 静态加密并限制读取权限。不要将上述输出导出到公开构建日志。

## 4. 直接使用 Helm 安装

先按 [MCP 部署指南](../../deploy/mcp-servers/README.md#2-证书与-gateway) 安装 Gateway 和路由，再按 [第 3 节](../../deploy/mcp-servers/README.md#3-安装-mcp-server) 的完整 `helm upgrade --install --set ...` 命令安装 Kubernetes MCP 与 Grafana MCP，并创建其中的 RBAC、NetworkPolicy 和连接 ConfigMap。Grafana MCP 使用仓库中的 Helm values 覆盖上游默认值。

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
  --set-string "imagePullSecrets[0].name=ghcr-pull" \
  --set replicaCount=2 \
  --set autoscaling.enabled=false --set ingress.enabled=false \
  --set controlPlane.enabled=false \
  --set-string existingSecret=airlock-runtime \
  --set-file "config.airlock\.yaml=$SITE_DIR/airlock.yaml" \
  --set-file "config.upstreams\.yaml=$SITE_DIR/upstreams.yaml" \
  --set-file "config.exports\.yaml=$SITE_DIR/exports.yaml" \
  --wait --timeout 5m
```

首次执行前，给完整命令追加 `--dry-run` 检查渲染结果，审核后去掉该参数再执行。Dry-run 不会检查证书、数据库连通性或实际下游权限。所有 `YOUR_...` 必须替换成真实值。

airlock 两副本共享 PostgreSQL 和 Redis；审计 JSONL 通过 stderr 交给现有日志采集器，采集端必须持久化、限制访问并设置保留策略。Hash 链按进程记录，不能把多副本混合日志视作一条全局链，也不能替代外部不可变存储。默认不开 HPA、公开 Ingress、Vault、OIDC、飞书或额外策略服务，避免引入未配置的依赖。Redis TLS 不关闭；使用 Redis ACL 时需确认当前客户端所需命令权限。

NetworkPolicy 限制 MCP 仅允许 mTLS Gateway 的数据面访问（Gateway 只接受 Airlock 的客户端证书），网关数据面仅允许 `agents` 命名空间，管理面仅允许 `ops` 命名空间。对这些命名空间的创建、标签和部署权限也必须受控。按实际网络规划补充出口策略：DNS、Kubernetes API、MCP、PostgreSQL、Redis、监控后端，不能凭示例猜测你的外部 CIDR。

## 5. 首次初始化与验收

```bash
kubectl -n airlock rollout status deployment/airlock --timeout=120s
kubectl -n airlock exec deployment/airlock -- \
  airlock check -c /etc/airlock/airlock.yaml
export AIRLOCK_SETUP_POD="$(kubectl -n airlock get pod -l app.kubernetes.io/name=airlock,app.kubernetes.io/instance=airlock -o jsonpath='{.items[0].metadata.name}')"
kubectl -n airlock port-forward "pod/$AIRLOCK_SETUP_POD" 8081:8081
```

通过受控终端在 `$AIRLOCK_SETUP_POD` 同一 Pod 的日志中取得一次性 setup token（不要分享日志），浏览器访问 `https://localhost:8081/ui/`，信任企业 CA，建立管理员并绑定 TOTP。为每个 Agent 创建独立账号，授予 `observer` 角色，设置租户、环境 `production`、命名空间 `*`（全部，或按需列出）后签发各自的 API Token；不要给 Agent 管理员或审批人身份。控制台“工具审核”逐项检查真实名称、描述、Schema，批准后才启用 Agent。首次 `check` 对尚未建立管理员或待审核项可能有提示，初始化后再执行一次。

也可在 Pod 内同步描述并由管理员审核指定 ID：

```bash
kubectl -n airlock exec deployment/airlock -- airlock exports sync -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- airlock exports review -c /etc/airlock/airlock.yaml
# 逐项检查后运行：airlock exports approve -c /etc/airlock/airlock.yaml <工具ID>
```

Agent 使用 `https://airlock.airlock.svc.cluster.local:8080/mcp` 和自己的 API Token；客户端信任 CA。集群外接入需另建受控 TLS 入口，管理面与 Agent 入口分开，不能直接将整个 8081 公开。Chart 的可选 Ingress 仅路由 `/mcp`，须按控制器配置后端 HTTPS 与证书校验，并使 NetworkPolicy 放行实际 ingress controller 命名空间；OIDC 自动发现还需增加对应数据面 metadata 路由。不要只开 Ingress 而遗漏这些配套配置。

上线前实际验证：各命名空间的 Pod 列表和日志查询成功，Secret/exec/写工具不可见；PromQL 查询 `up{job="你的实际job"}` 成功；重启一个网关副本后用户、工具审核和共享限额仍有效。Prometheus 后端凭据应只看到允许的数据；PromQL 校验不是 Prometheus 多租户隔离措施。

## 6. 升级与写操作

修改固定镜像或 Chart 版本后，使用完整 Helm 命令 dry-run、审核并重新安装，再同步下游描述。Secret 环境变量变更后滚动重启 airlock；修改 Grafana backend Secret 后重启 Grafana MCP，确认认证生效。回滚分别使用 `helm history` / `helm rollback`，数据库迁移和加密密钥的回滚兼容性需单独核对。

写操作需要部署独立的 Kubernetes MCP 写实例，为其配置经过审核的最小写权限，再增加独立 upstream 与审批规则。只读 MCP 使用 `k8s-ro` 身份，写实例使用独立的 `k8s-rw` 身份。可参考 [write-rbac.yaml](../../deploy/mcp-servers/kubernetes/write-rbac.yaml) 中的伸缩 Role 和 RoleBinding，以及 [admission-policy.yaml](../../deploy/mcp-servers/kubernetes/admission-policy.yaml) 的限制，并核对写实例实际使用的身份。

`policy/` 保留可选的 Rego 模板与测试；本基线使用内置策略，不自动加载这些业务授权样例。需要时通过审核后的签名 Bundle 启用。EKS MCP 属于额外配置，不是本基线依赖，参见 [MCP 部署指南](../../deploy/mcp-servers/README.md) 与 [HTTP Grafana 配置](../http-grafana/)。

本示例的自动检查覆盖配置加载、Chart 渲染和相关测试；没有你环境的数据库、证书、集群和镜像仓库，无法替代上述实际部署验收。

切换配置不会自动卸载原有 MCP release 或移除旧 RBAC，确认无引用后由管理员单独清理。
