# Kubernetes 生产部署

本流程安装两个 Airlock 副本，通过 mTLS 接入只读 Kubernetes MCP 和 Grafana MCP。生产环境使用已有的 TLS PostgreSQL 和 Redis。验收或接受数据库单点的小规模环境可以选择 Chart 内置数据库。

## 一键安装

以下命令以仓库根目录为例。也可以从其他目录用脚本的绝对路径执行。脚本会按提示读取目标集群、镜像、存储和 Grafana 凭据，安装 MCP Gateway、两个 MCP Server、Airlock 和 Airlock Runner，然后等待两个 Deployment 就绪并运行 `airlock check`。

```bash
./deploy/install.sh --driver k8s
# 非交互示例：仅安装 Airlock（不装 MCP）
./deploy/install.sh install --driver k8s --profile standalone --mcps none
# 非交互示例：安装 HA + 内置数据库 + kubernetes 与 strata MCP
./deploy/install.sh install --driver k8s --profile ha --storage builtin --mcps k8s,strata
```

默认使用 `ghcr.io/kochabx/airlock`。镜像 tag 留空时，脚本用 curl 和 jq 查询公开包的 `latest`，并把解析出的 digest 固定到本次部署。也可以直接填写已发布的 tag。

目标 context 默认使用当前 kubeconfig context，直接回车即可。如需手动输入，填 `kubectl config get-contexts` 的 `NAME` 列。

先准备 Grafana Viewer 服务账户令牌、镜像。安装会创建 `airlock` 命名空间。Airlock 的 ClusterIP Service 提供 Agent 端口 8080 和控制台端口 8081，控制台仍需登录。此部署不为 Airlock Pod 创建 NetworkPolicy。MCP 后端仍只允许 Gateway 访问，Airlock 通过 mTLS 访问 Gateway。私有镜像需要在 `airlock` 命名空间预先创建镜像拉取 Secret（见下文）。选 `external` 时，准备启用 TLS 的 PostgreSQL、Redis 与签发 CA。一键安装的存储默认值为 `builtin`，集群需有默认 StorageClass。脚本在重跑时沿用证书和已有的加密密钥。备份 `/etc/airlock/certs/` 和运行时 Secret 中的加密密钥。

安装通过后按 [初始化和验收](#5-初始化和验收) 操作。已有自定义 Ingress、OIDC 或其他 Helm 参数的环境，按下文分步执行并沿用站点参数。

## 升级

```bash
./deploy/install.sh upgrade --driver k8s               # 全部已安装组件
./deploy/install.sh upgrade --driver k8s airlock       # Airlock 与已启用的 Runner
./deploy/install.sh upgrade --driver k8s k8s           # 仅 Kubernetes MCP
./deploy/install.sh upgrade --driver k8s grafana       # 仅 Grafana MCP
./deploy/install.sh upgrade --driver k8s strata        # 仅 Strata MCP
./deploy/install.sh upgrade --driver k8s gateway       # 仅 MCP Gateway
./deploy/install.sh upgrade --driver k8s mcp           # Gateway 与已安装的 MCP Server
./deploy/install.sh add --driver k8s grafana           # 事后追加启用 MCP
./deploy/install.sh remove --driver k8s grafana        # 事后移除 MCP
```

升级要求目标 Helm release 已安装，并沿用已有 Helm values、运行时 Secret 和证书。Airlock 默认沿用当前镜像仓库，按提示输入新 tag。使用公开仓库时可留空，脚本会解析并固定 `latest` 的 digest。

脚本默认使用 Kubernetes MCP Chart `0.1.3`、Grafana MCP Chart `0.41.0` 和 Envoy Gateway `v1.10.0`。可在命令前分别设置 `K8S_CHART_VERSION`、`GRAFANA_CHART_VERSION` 和 `ENVOY_GATEWAY_VERSION` 指定目标版本。Kubernetes MCP 镜像沿用现有值，升级镜像时加上 `K8S_IMAGE_VERSION`。

## 卸载

```bash
./deploy/install.sh uninstall --driver k8s
```

确认后会卸载 Helm release，并删除 `airlock`、`mcp-system`、`mcp-gateway`、`envoy-gateway-system` 四个命名空间及其中所有资源，包括内置 PostgreSQL 的 PVC、Redis 和运行时 Secret。底层 PV 的回收由存储的回收策略决定，使用 `Retain` 时需在存储端清理。外部 PostgreSQL、Redis 和共享 CRD 保留。

本地会删除 `CERT_DIR`（默认 `/etc/airlock/certs`）中的部署证书、信任包和私钥，包括已导出的客户端证书。安装时指定过 `CERT_DIR`，卸载也请传入相同路径。

## 1. 确认目标和参数

从已检出待部署版本的仓库根目录，在同一个 Bash 会话按顺序运行。需要 Helm 3.10+ 或 4、kubectl、openssl、envsubst、base64 和可访问镜像仓库的网络。集群需要至少两个可调度节点、支持 NetworkPolicy 的 CNI、部署所需的 CRD 和 RBAC 权限。命令使用标准 Kubernetes DNS 后缀 `cluster.local`。内置数据库还需要默认 StorageClass。Grafana 需配置 Prometheus 数据源，并准备 Viewer 服务账户令牌。

```bash
set -euo pipefail
umask 077
current_context=$(kubectl config current-context)
read -rp "目标 Kubernetes context（NAME）[$current_context]，回车使用默认值: " EXPECTED_CONTEXT
EXPECTED_CONTEXT=${EXPECTED_CONTEXT:-$current_context}
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
kubectl --context "$EXPECTED_CONTEXT" get nodes
read -rp 'Airlock 镜像仓库（不含 tag）: ' AIRLOCK_IMAGE_REPOSITORY
read -rp 'Airlock 固定镜像 tag: ' AIRLOCK_IMAGE_TAG
read -rp 'Grafana URL（MCP Pod 可访问）: ' GRAFANA_URL
test -n "$AIRLOCK_IMAGE_REPOSITORY"
test -n "$AIRLOCK_IMAGE_TAG"
test -n "$GRAFANA_URL"
export EXPECTED_CONTEXT GRAFANA_URL
export SITE_DIR="$PWD/.local/production/$EXPECTED_CONTEXT"
export CERT_DIR="$SITE_DIR/certs"
export MCP_GATEWAY_HOST="${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}"
install -d -m 700 "$SITE_DIR" "$CERT_DIR"
```

镜像可从已有仓库拉取。使用 CI 镜像时填写 `ghcr.io/kochabx/airlock`，tag 填发布版本号或 `sha-短提交号`。现有 CI 构建 linux/amd64。自建镜像时，先登录你的镜像仓库，再执行下面两条命令。部署节点架构需与镜像匹配。

```bash
docker build -t "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG" .
docker push "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG"
```

## 2. 准备存储

以下两段只执行对应的一段。已有部署要切换存储时，先迁移数据并验证备份。外部数据库地址需能从目标集群访问，数据库证书必须与连接时使用的主机名匹配。

### 外部数据库（生产）

预先创建 Airlock 专用 PostgreSQL 数据库和具备建表、迁移及读写权限的账户，准备开启 TLS 的 Redis。预先准备两者的签发 CA 的 PEM 信任包。PostgreSQL 连接串中将密码做 URL 编码，并带上以下查询参数。

```text
sslmode=verify-full&sslrootcert=/etc/airlock-trust/ca.crt
```

```bash
AIRLOCK_DATA=external
DATA_FLAGS=(--set postgresql.enabled=false --set redis.enabled=false)
read -rp '数据库 PEM 信任包的绝对路径: ' DATA_CA
deploy/kubernetes/pki/certs.sh database-ca "$DATA_CA"
read -rp 'Redis TLS 地址（主机名:端口）: ' REDIS_ADDRESS
read -rsp 'PostgreSQL 完整 DSN: ' AIRLOCK_PLANS_DSN; printf '\n'
read -rsp 'Redis 密码: ' AIRLOCK_REDIS_PASSWORD; printf '\n'
test -n "$REDIS_ADDRESS"
test -n "$AIRLOCK_PLANS_DSN"
test -n "$AIRLOCK_REDIS_PASSWORD"
sed "s|redis.airlock-data.svc.cluster.local:6379|$REDIS_ADDRESS|" \
  examples/kubernetes/airlock.yaml > "$SITE_DIR/airlock.yaml"
DATA_FLAGS+=(--set-file "config.airlock\.yaml=$SITE_DIR/airlock.yaml")
```

### 内置数据库

```bash
AIRLOCK_DATA=builtin
DATA_FLAGS=(--set postgresql.enabled=true --set redis.enabled=true)
```

Chart 自动配置连接地址和生成密码。证书在下一步签发。配置、备份和续期见 [PostgreSQL 与 Redis](../deps/README.md)。

## 3. 安装 Gateway 和 MCP

保持第一节的 Bash 会话。按提示输入 Grafana Viewer 服务账户令牌。命令安装 Envoy Gateway、签发 mTLS 证书、部署两个 MCP Server，并等待两条路由就绪。前置条件和实际握手测试见 [MCP 部署指南](mcp/README.md)。

```bash
# 在子 Shell 中调用部署模块安装 Gateway 与指定 MCP，保留当前会话的变量。
(
  DEPLOY_ROOT="$PWD/deploy" REPO_ROOT="$PWD"
  source deploy/lib/common.sh
  source deploy/mcp/registry.sh
  source deploy/kubernetes/gateway.sh
  mcp_load_all
  require_tools kubectl helm openssl envsubst
  select_context "$EXPECTED_CONTEXT"
  install_gateway
  mcp_call kubernetes prompt
  mcp_call grafana prompt
  mcp_call kubernetes k8s_install
  mcp_call grafana k8s_install
)
if [[ "$AIRLOCK_DATA" == builtin ]]; then
  deploy/kubernetes/pki/certs.sh data
fi
```

## 4. 写入凭据并安装 Airlock

命令从 Grafana MCP 的 Secret 读取令牌。首次安装生成加密密钥，重跑时沿用现有密钥。与数据库一起备份这把密钥。

```bash
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
(
  set -euo pipefail
  runtime_env=$(mktemp "$SITE_DIR/runtime.XXXXXX")
  trap 'rm -f "$runtime_env"' EXIT
  existing=$(kubectl -n airlock get secret airlock-runtime --ignore-not-found \
    -o jsonpath='{.metadata.name}')
  if [[ -n "$existing" ]]; then
    key=$(kubectl -n airlock get secret airlock-runtime \
      -o jsonpath='{.data.AIRLOCK_SECRET_KEY}' | base64 -d)
    test -n "$key"
  else
    key=$(openssl rand -hex 32)
  fi
  grafana_token=$(kubectl --context "${MCP_SOURCE_CONTEXT:-$EXPECTED_CONTEXT}" -n mcp-system get secret grafana-mcp \
    -o jsonpath='{.data.server-token}' | base64 -d)
  test -n "$grafana_token"
  printf 'AIRLOCK_SECRET_KEY=%s\nGRAFANA_MCP_TOKEN=%s\n' "$key" "$grafana_token" > "$runtime_env"
  if [[ "$AIRLOCK_DATA" == external ]]; then
    printf 'AIRLOCK_PLANS_DSN=%s\nAIRLOCK_REDIS_PASSWORD=%s\n' \
      "$AIRLOCK_PLANS_DSN" "$AIRLOCK_REDIS_PASSWORD" >> "$runtime_env"
  fi
  kubectl -n airlock create secret generic airlock-runtime --from-env-file="$runtime_env" \
    --dry-run=client -o yaml | kubectl apply --server-side --field-manager=airlock-deploy -f -
)
unset AIRLOCK_PLANS_DSN AIRLOCK_REDIS_PASSWORD
```

私有仓库可在安装前执行下面这段创建镜像拉取 Secret，然后运行一键脚本并填写 `airlock-pull`。分步部署时也可以在此处创建。GHCR 用户名填具有包访问权限的 GitHub 用户，密码填具备 `read:packages` 的 classic PAT。公开仓库直接继续。

```bash
kubectl create namespace airlock --dry-run=client -o yaml | kubectl apply -f -
read -rp '镜像仓库域名: ' REGISTRY_HOST
read -rp '镜像仓库用户名: ' REGISTRY_USER
read -rsp '镜像仓库密码或令牌: ' REGISTRY_TOKEN; printf '\n'
kubectl -n airlock create secret docker-registry airlock-pull \
  --docker-server="$REGISTRY_HOST" --docker-username="$REGISTRY_USER" \
  --docker-password="$REGISTRY_TOKEN" --dry-run=client -o yaml | kubectl apply -f -
unset REGISTRY_TOKEN
```

```bash
PULL_FLAGS=()
if [[ -n "$(kubectl -n airlock get secret airlock-pull --ignore-not-found -o name)" ]]; then
  PULL_FLAGS=(--set-string 'imagePullSecrets[0].name=airlock-pull')
fi
sed "s|mcp.internal.example|$MCP_GATEWAY_HOST|g" examples/kubernetes/seed.yaml > "$SITE_DIR/seed.yaml"
helm upgrade --install airlock ./charts --kube-context "$EXPECTED_CONTEXT" -n airlock \
  -f examples/kubernetes/helm/airlock-values.yaml \
  "${DATA_FLAGS[@]}" "${PULL_FLAGS[@]}" \
  --set runner.enabled=true \
  --set-string image.repository="$AIRLOCK_IMAGE_REPOSITORY" \
  --set-string image.tag="$AIRLOCK_IMAGE_TAG" \
  --set-file "config.seed\.yaml=$SITE_DIR/seed.yaml" \
  --wait --timeout 10m
# 重跑安装且只修改了运行时 Secret 时，确保 Pod 重新读取凭据。
kubectl -n airlock rollout restart deploy/airlock
kubectl -n airlock rollout status deploy/airlock --timeout=5m
```

## 5. 初始化和验收

```bash
kubectl -n airlock exec deploy/airlock -- airlock check -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deploy/airlock -- airlock account setup-token -c /etc/airlock/airlock.yaml
kubectl -n airlock port-forward svc/airlock 8081:8081
```

1. 浏览器打开 `http://localhost:8081/ui/`，使用 setup token 创建管理员并绑定 TOTP。已有管理员时跳过生成 token。
2. 在「工具审核」检查待审核工具的描述与 Schema，批准需要上线的版本。
3. 在「角色管理」新建并启用业务角色 `readonly`。添加以下两条授权，检查命中预览后保存。

   | 类型 | 访问级别 | 上游范围 | 匹配模式 |
   | --- | --- | --- | --- |
   | 工具 | `read` | `k8s` | `pods_log, namespaces_list, pods_list, pods_list_in_namespace, pods_get, events_list` |
   | 工具 | `read` | `grafana` | `list_datasources, query_prometheus` |

4. 在「账户管理」创建独立服务账户，选择 `readonly` 作为访问角色。需要按命名空间限制 Kubernetes 访问时，在「作用域限制」添加 `namespace`，填写允许的命名空间，例如 `orders`。保存账户并签发 API Token。

Agent 在集群内连接 `http://airlock.airlock.svc.cluster.local:8080/mcp`，使用 `Authorization: Bearer`。用该身份确认允许范围内的 Pod、事件和日志以及 Grafana 指标能读取，受限命名空间和写工具不可用。跨网络访问时按 [HTTPS 入口](../README.md#https-入口) 配置。部署失败先看 Pod 事件和应用日志。

```bash
kubectl -n airlock get pods,pvc
kubectl -n airlock get events --sort-by=.lastTimestamp
kubectl -n airlock logs deploy/airlock --tail=100
```

## 升级和回滚

升级时备份数据库和密钥，更新镜像版本，重新执行第 4 节的 Helm 命令，再跑第 5 节的检查。以下命令查看备选版本。需要回滚时先确认数据库迁移与目标版本兼容。

如果旧的外部数据库部署仍使用 YAML 中的 `readonly`，且已有账户绑定该角色，可以先在控制台用另一个名称创建同等权限的动态角色，并将账户切换到该角色，再应用新版配置。YAML 角色生效期间，其名称由静态配置占用。

```bash
helm history airlock -n airlock
read -rp '要回滚到的 Helm revision: ' AIRLOCK_REVISION
helm rollback airlock "$AIRLOCK_REVISION" -n airlock --wait --timeout 10m
```

将 stderr 的审计 JSONL 交给现有日志采集器持久化，配置访问权限和保留期。多副本的哈希链各自独立。证书维护见 [Gateway 指南](mcp/gateway/README.md#4-证书维护)。
