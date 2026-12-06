# Kubernetes 部署：Airlock + Kubernetes MCP + Grafana MCP

这是推荐的生产部署方式。Airlock 用本仓库的 Helm Chart 部署，两个 MCP Server 用各自上游的 Chart 部署，全部放在一个 mTLS Gateway 后面。所有命令都在仓库根目录执行。

```
Agent ──API Token──▶ Airlock (airlock ns, 2 副本) ──mTLS──▶ Envoy Gateway ──HTTP──▶ Kubernetes MCP / Grafana MCP (mcp-system ns)
                          │                                                        ▲
                          └── PostgreSQL + Redis(TLS)              NetworkPolicy：只允许 Gateway 的代理 Pod
```

默认能做和不能做的：

| 能做（只读） | 不能做 |
|---|---|
| 查看全部命名空间的 Pod、事件、Pod 日志 | 执行命令（exec）、读取 Secret |
| 通过一个 Prometheus 数据源做 PromQL 查询 | 修改任何资源（写操作要单独启用，见 [第 9 节](#9-升级回滚和写操作)） |
| 每个 Agent 账户只看到授权给它的命名空间 | 调用 Prometheus 管理接口 |

工具描述在控制台审核通过之前，Agent 看不到任何工具。示例不附带任何凭据，也没有预设你的集群地址。

**目录**

1. [前提](#1-前提)
2. [准备私有目录和参数](#2-准备私有目录和参数)
3. [镜像](#3-镜像)
4. [Secret](#4-secret)
5. [证书、Gateway 和 MCP Server](#5-证书gateway-和-mcp-server)
6. [安装 Airlock](#6-安装-airlock)
7. [首次初始化与验收](#7-首次初始化与验收)
8. [只接部分 MCP 或已有 MCP](#8-只接部分-mcp-或已有-mcp)
9. [升级、回滚和写操作](#9-升级回滚和写操作)

## 1. 前提

**集群**

- Kubernetes，至少两个可调度节点（Airlock 两副本分散部署）。
- CNI 支持 NetworkPolicy。EKS 的 VPC CNI 要开启 `enableNetworkPolicy`，否则策略不生效。
- 部署人有创建命名空间、RBAC 和 CRD 的权限。

**外部依赖**

- 生产 PostgreSQL，以及开启 TLS 和认证的 Redis。用托管服务或已有运维体系负责备份、恢复和监控。验收或小规模环境可以改用 Chart 内置的 `postgresql.enabled` / `redis.enabled`，见 [Airlock 依赖](../../deploy/airlock-deps/README.md)。
- 一个配置了 Prometheus 数据源的 Grafana，以及一个只读服务账户。
- CA 信任包 `ca.crt`：包含 PostgreSQL 和 Redis 的签发 CA。MCP Gateway 的 CA 由 `certs.sh` 自动追加。

**部署机工具**：支持 OCI 的 Helm 3、kubectl、Docker、openssl、envsubst。

**固定命名空间**：`airlock`、`mcp-system`、`mcp-gateway`、`envoy-gateway-system`。要改的话，必须同时改 RBAC、NetworkPolicy、HTTPRoute 和证书 SAN，不能只改 `helm -n`。

**Web 入口**：Airlock 只监听明文 HTTP。需要从集群外访问时，由 Ingress 提供 HTTPS（`ingress.tlsSecret`，证书来自企业 PKI 或 cert-manager，私钥不要提交到 Git）。这张 Web 证书和 MCP 那一侧的 mTLS 证书没有关系。

## 2. 准备私有目录和参数

把示例复制到私有目录 `.local/production/`（已被 Git 忽略）：

```bash
umask 077
mkdir -p .local/production
cp examples/kubernetes/{airlock,upstreams,exports}.yaml .local/production/
cp examples/kubernetes/helm/airlock-values.yaml .local/production/
cp examples/kubernetes/site.env.example .local/production/site.env
```

然后编辑私有目录里的文件：

| 文件 | 要改的内容 |
|---|---|
| `site.env` | 所有 `YOUR_...` 换成真实值；镜像和 Chart 版本不要用 `latest`。各变量含义见 [MCP 部署指南「准备」](../../deploy/mcp-servers/README.md#1-准备) |
| `airlock.yaml` | `storage.redis.address` 改成你的 Redis 地址 |
| `upstreams.yaml` | `mcp.internal.example` 换成 `site.env` 里的 `MCP_GATEWAY_HOST` |

**检查点**：`grep -r YOUR_ .local/production/` 没有输出。

## 3. 镜像

CI 把镜像推送到私有仓库 `ghcr.io/kochabx/airlock`，只有 linux/amd64：

| 触发 | 推送的标签 |
|---|---|
| `main` 分支的每次提交 | `:main`、`:sha-<短 commit>` |
| 打 tag `v1.2.3` | `:1.2.3`、`:1.2`、`:latest` |

`site.env` 的 `AIRLOCK_IMAGE_TAG` 写版本号或 `sha-…`，不要写 `main` 或 `latest`。拉取凭据在第 4 节创建。

改过代码、需要自己构建时：

```bash
set -euo pipefail
source .local/production/site.env
docker build -t "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG" .
docker push "$AIRLOCK_IMAGE_REPOSITORY:$AIRLOCK_IMAGE_TAG"
```

## 4. Secret

先确认 `kubectl config current-context` 指向目标集群，再创建命名空间：

```bash
for ns in airlock mcp-system; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
done
```

**运行时密钥。** 用密码管理器把下面四项写进 `.local/production/runtime.env`（每行 `KEY=value`，不加 `export`；不要把这个文件输出到终端或 CI 日志）：

```dotenv
AIRLOCK_PLANS_DSN=postgres://airlock:URL_ENCODED_PASSWORD@YOUR_POSTGRES_HOST:5432/airlock?sslmode=verify-full&sslrootcert=/etc/airlock-trust/ca.crt
AIRLOCK_PLANS_KEY=YOUR_32_BYTE_HEX_OR_BASE64_KEY
AIRLOCK_CONSOLE_SESSION_KEY=YOUR_OTHER_32_BYTE_HEX_OR_BASE64_KEY
AIRLOCK_REDIS_PASSWORD=YOUR_REDIS_PASSWORD
```

- 两个密钥分别用 `openssl rand -hex 32` 生成，所有副本共用，**必须备份**。更换 `AIRLOCK_PLANS_KEY` 前要评估已有记录能否解密，不能每次安装都重新生成。
- 数据库账号只授予专用库的建表、迁移和读写权限，不给超级用户。部署前先建好数据库，并确认 TLS 主机名能通过校验。

```bash
kubectl -n airlock create secret generic airlock-runtime \
  --from-env-file=.local/production/runtime.env --dry-run=client -o yaml | kubectl apply -f -
```

**镜像拉取凭据。** 在 GitHub 创建只勾选 `read:packages` 的 classic PAT，放进当前 shell 的 `GHCR_PULL_TOKEN`（不要写进文件或命令历史）：

```bash
kubectl -n airlock create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io --docker-username=kochabx --docker-password="$GHCR_PULL_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -
```

**Grafana 后端令牌。** 把只读 Grafana 服务账户的令牌保存到 `.local/production/grafana-viewer-token`：

```bash
kubectl -n mcp-system create secret generic grafana-mcp-backend \
  --from-file=token=.local/production/grafana-viewer-token \
  --dry-run=client -o yaml | kubectl apply -f -
```

**Web 证书（只在启用 Ingress 时）。** 把 `ingress.host` 的证书放到 `airlock.crt` / `airlock.key`，创建 `airlock-tls`。

生产环境用 Secret 管理系统或受控流水线维护这些对象，开启 Secret 静态加密，并限制读取权限。

## 5. 证书、Gateway 和 MCP Server

按 [MCP 部署指南](../../deploy/mcp-servers/README.md) 依次完成：

1. [gateway/](../../deploy/mcp-servers/gateway/README.md)：安装 Envoy Gateway；`deploy/mcp-servers/gateway/certs.sh all` 签发 Gateway 证书和 Airlock 客户端证书，创建 `airlock-trust`、`airlock-mcp-client` 等 Secret；安装 `mcp` Gateway。
2. [kubernetes/](../../deploy/mcp-servers/kubernetes/README.md)、[grafana/](../../deploy/mcp-servers/grafana/README.md)：安装两个 MCP，以及它们的 RBAC、NetworkPolicy、HTTPRoute 和连接 ConfigMap。

装好 Grafana MCP 后，把它的入口 Secret `grafana-mcp` 中的 `server-token` 解码，作为 `GRAFANA_MCP_TOKEN=...` 追加到 `runtime.env`，再重新执行第 4 节创建 `airlock-runtime` 的命令。

**检查点**：

- `kubectl -n mcp-gateway get gateway mcp`：`PROGRAMMED` 为 `True`。
- `kubectl -n airlock get secret airlock-trust airlock-mcp-client airlock-runtime`：三个都存在。
- `kubectl -n mcp-system get pods`：两个 MCP 都是 Running。

## 6. 安装 Airlock

配置文件用 `--set-file` 传入，普通参数用 `--set` / `--set-string`，凭据一律不写进 Helm 参数：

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

第一次执行前，先在命令末尾加 `--dry-run` 检查渲染结果，确认后再去掉执行。dry-run 不会检查证书、数据库连通性或下游权限。

**部署后的注意事项：**

- **审计日志**：审计 JSONL 写到 stderr，交给现有日志采集器。采集端必须持久化、限制访问并设置保留期。哈希链按进程记录，多副本的日志不能当成一条全局链，也不能代替外部不可变存储。
- **网络策略**：Chart 的 NetworkPolicy 只允许 `agents` 命名空间访问 Agent 入口，只允许 `ops` 命名空间访问管理端。这些命名空间的创建、打标签和部署权限也要受控。出口策略按实际网络补充：DNS、Kubernetes API、Gateway、PostgreSQL、Redis、监控后端。
- **默认不开启**：HPA、公开 Ingress、Vault、OIDC、飞书、额外的策略服务。需要时再按 [配置说明](../../docs/configuration.md) 单独启用。Redis 的 TLS 不要关；如果用 Redis ACL，确认放行了客户端需要的命令。

## 7. 首次初始化与验收

**第 1 步：确认 Airlock 起来了。**

```bash
kubectl -n airlock rollout status deployment/airlock --timeout=120s
kubectl -n airlock exec deployment/airlock -- airlock check -c /etc/airlock/airlock.yaml
```

第一次 `check` 可能提示还没有管理员、还有待审核的工具，初始化后再跑一次。

**第 2 步：创建管理员。**

```bash
export AIRLOCK_SETUP_POD="$(kubectl -n airlock get pod -l app.kubernetes.io/name=airlock,app.kubernetes.io/instance=airlock -o jsonpath='{.items[0].metadata.name}')"
kubectl -n airlock port-forward "pod/$AIRLOCK_SETUP_POD" 8081:8081
```

在同一个 Pod 的日志里找到一次性 setup token（不要分享日志），浏览器打开 `http://localhost:8081/ui/`，创建管理员并绑定 TOTP。

**第 3 步：审核工具。** 在控制台「工具审核」逐项检查真实的名称、描述和 Schema，批准后才对 Agent 可见。也可以在 Pod 里用命令行：

```bash
kubectl -n airlock exec deployment/airlock -- airlock exports sync -c /etc/airlock/airlock.yaml
kubectl -n airlock exec deployment/airlock -- airlock exports review -c /etc/airlock/airlock.yaml
# 逐项检查后运行：airlock exports approve -c /etc/airlock/airlock.yaml <工具ID>
```

**第 4 步：给 Agent 发凭据。** 每个 Agent 一个独立账户，授予 `observer` 角色，设置租户、环境 `production`、命名空间（`*` 表示全部，或按需列出），然后签发 API Token。不要给 Agent 管理员或审批人身份。

Agent 连接 `http://airlock.airlock.svc.cluster.local:8080/mcp`，带上自己的 API Token。集群外的 Agent 要另建受控的 HTTPS 入口：

- 管理端（8081）不能直接公开，和 Agent 入口分开。
- Chart 自带的 Ingress 只路由 `/mcp`。启用时要让 NetworkPolicy 放行 Ingress 控制器所在的命名空间。
- 用 OIDC 时，还要为自动发现加上 metadata 路由。

**第 5 步：验收清单。**

- [ ] 各命名空间的 Pod 列表和日志查询成功。
- [ ] Secret、exec 和写工具都看不到。
- [ ] 只授权了部分命名空间的账户，访问其他命名空间会被拒绝。
- [ ] PromQL 查询 `up{job="你的实际job"}` 成功；Grafana 服务账户只能看到允许的数据（PromQL 校验不是 Prometheus 的多租户隔离）。
- [ ] 重启一个 Airlock 副本后，账户、工具审核和共享限额仍然有效。

## 8. 只接部分 MCP 或已有 MCP

**只接 Kubernetes MCP**：

- 从 `upstreams.yaml` 删掉 `grafana` 上游，从 `exports.yaml` 删掉 `upstream: grafana` 的规则。
- 跳过 Grafana MCP 的安装、`grafana-mcp-backend` Secret 和 `GRAFANA_MCP_TOKEN`。

**只接 Grafana MCP**：反过来，删掉 `k8s` 上游、`upstream: k8s` 的规则和 `tools` 里的 `k8s.pods_log`，跳过 Kubernetes MCP 的安装。

**已经有 MCP Server**：

1. 不用重装，给它加一条 HTTPRoute 挂到 `mcp` Gateway 上（参考 [kubernetes/httproute.yaml](../../deploy/mcp-servers/kubernetes/httproute.yaml)）。
2. 把它的 NetworkPolicy 改成只允许 Gateway 的代理 Pod 访问（参考 [kubernetes/networkpolicy.yaml](../../deploy/mcp-servers/kubernetes/networkpolicy.yaml)）。
3. `upstreams.yaml` 里的 `endpoint` 写成 Gateway 上的路径。如果它的入口要求 Bearer，加上 `secret: "${XXX_MCP_TOKEN}"`，并把这个变量写进 `runtime.env`、更新 `airlock-runtime`、滚动重启 Airlock。

## 9. 升级、回滚和写操作

**升级**：改了镜像或 Chart 版本后，用完整 Helm 命令先 `--dry-run`，审核后重新安装，再同步一次下游工具描述（`airlock exports sync`）。

- 改了 `airlock-runtime` 里的变量：滚动重启 Airlock。
- 改了 `grafana-mcp-backend`：重启 Grafana MCP，确认认证正常。

**回滚**：用 `helm history` / `helm rollback`。数据库迁移和加密密钥能否兼容回滚，要单独核对。

**写操作**：要另外部署一个 Kubernetes MCP 写实例，使用独立的 `k8s-rw` 身份和经过审核的最小写权限，再加独立的上游和审批规则。参考：

- [snippets/k8s-write.yaml](../snippets/k8s-write.yaml)：伸缩 Deployment 的审批规则；
- [write-rbac.yaml](../../deploy/mcp-servers/kubernetes/write-rbac.yaml)：伸缩用的 Role 和 RoleBinding；
- [admission-policy.yaml](../../deploy/mcp-servers/kubernetes/admission-policy.yaml)：在 API Server 侧再加一层限制。

**本目录的可选文件**（默认都没有启用）：

- `policy/`：Rego 策略模板和测试（`make policy-test`）。需要时通过审核后的签名 Bundle 启用。
- `assets.yaml`：资产库，让工具参数里的资产名决定环境和等级。启用时在 `airlock.yaml` 加 `assetsFile: assets.yaml`，见 [配置说明](../../docs/configuration.md)。

**清理**：切换配置不会自动卸载旧的 MCP release 或删除旧 RBAC，确认没有引用后由管理员手动清理。

本目录的自动检查只覆盖配置加载、Chart 渲染和相关测试，不能代替在你环境里的实际验收。
