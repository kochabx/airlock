# Airlock Helm 部署（Kubernetes）

在 Kubernetes 集群中使用 `./charts` 安装或升级 Airlock。全部命令在仓库根目录执行，默认使用 `/etc/airlock/` 存放本机配置文件，不依赖 `site.env`。

前置依赖：

- **MCP Gateway 与下游 MCP Server**：见 [deploy/mcp-servers/README.md](../mcp-servers/README.md)（完成 Envoy Gateway、证书签发和所需的 MCP Server 安装）。
- **PostgreSQL 与 Redis**：见 [deploy/airlock-deps/README.md](../airlock-deps/README.md)（可直接开启 Chart 内置数据库，或连接外部数据库）。

## 1. 准备配置文件

把示例配置复制到 `/etc/airlock/` 并按需调整：

```bash
mkdir -p /etc/airlock
cp examples/kubernetes/airlock.yaml examples/kubernetes/upstreams.yaml examples/kubernetes/exports.yaml /etc/airlock/
cp examples/kubernetes/helm/airlock-values.yaml /etc/airlock/
```

- `/etc/airlock/upstreams.yaml`：同集群部署时将 `mcp.internal.example` 替换为 `mcp.mcp-gateway.svc.cluster.local`（与 Gateway 证书 SAN 一致）。
- `/etc/airlock/airlock.yaml`：
  - 使用 Chart **内置 PostgreSQL / Redis** 时，在 `airlock-values.yaml` 中开启 `postgresql.enabled: true`、`redis.enabled: true`，并按 [airlock-deps/README.md](../airlock-deps/README.md#12-helm-values) 配置 `storage`。
  - 使用 **外部 PostgreSQL / Redis** 时，在 `airlock.yaml` 中填写 `storage.redis.address` 等地址，DSN 和密码通过环境变量引用 `${AIRLOCK_PLANS_DSN}` / `${AIRLOCK_REDIS_PASSWORD}`。

## 2. 创建运行时 Secret（`airlock-runtime`）

生成加密密钥和控制台会话密钥；如使用外部数据库或 Grafana/Acorn MCP 入口令牌，一并写入：

```bash
kubectl create namespace airlock --dry-run=client -o yaml | kubectl apply -f -

kubectl -n airlock create secret generic airlock-runtime \
  --from-literal=AIRLOCK_PLANS_KEY="$(openssl rand -base64 32)" \
  --from-literal=AIRLOCK_CONSOLE_SESSION_KEY="$(openssl rand -base64 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
```

> 使用外部 PostgreSQL/Redis 时补充 `--from-literal=AIRLOCK_PLANS_DSN=...` 与 `--from-literal=AIRLOCK_REDIS_PASSWORD=...`；接入 Grafana / Acorn MCP 时补充 `GRAFANA_MCP_TOKEN` / `ACORN_MCP_TOKEN`（见 [Bearer 令牌](../mcp-servers/README.md#bearer-令牌)）。

## 3. 确认证书 Secret

确认 [certs.sh](../mcp-servers/gateway/certs.sh) 已在 `airlock` 命名空间创建以下 Secret：

```bash
kubectl -n airlock get secret airlock-trust airlock-mcp-client airlock-runtime
```

如果开启了 Chart 内置数据库（`postgresql.enabled` / `redis.enabled`），还需确认已执行 `certs.sh data` 生成 `airlock-postgresql-tls` 和 `airlock-redis-tls`。

## 4. 安装或升级 Airlock

### 方式 A：从镜像仓库拉取

```bash
helm upgrade --install airlock ./charts \
  --namespace airlock --create-namespace \
  -f /etc/airlock/airlock-values.yaml \
  --set-string image.repository=ghcr.io/kochabx/airlock \
  --set-string image.tag=<版本号或sha标签> \
  --set-string existingSecret=airlock-runtime \
  --set-file "config.airlock\.yaml=/etc/airlock/airlock.yaml" \
  --set-file "config.upstreams\.yaml=/etc/airlock/upstreams.yaml" \
  --set-file "config.exports\.yaml=/etc/airlock/exports.yaml" \
  --wait --timeout 5m
```

### 方式 B：本地源码构建并导入 k3s

```bash
docker build -t airlock:local .
docker save airlock:local | k3s ctr images import -

helm upgrade --install airlock ./charts \
  --namespace airlock --create-namespace \
  -f /etc/airlock/airlock-values.yaml \
  --set-string image.repository=airlock \
  --set-string image.tag=local \
  --set-string image.pullPolicy=Never \
  --set-string existingSecret=airlock-runtime \
  --set-file "config.airlock\.yaml=/etc/airlock/airlock.yaml" \
  --set-file "config.upstreams\.yaml=/etc/airlock/upstreams.yaml" \
  --set-file "config.exports\.yaml=/etc/airlock/exports.yaml" \
  --wait --timeout 5m
```

仅修改配置后也可直接带上 `--reuse-values` 升级滚动生效。

## 5. 初始化与验收

1. **检查 Pod 状态与连通性**：

   ```bash
   kubectl -n airlock rollout status deployment/airlock --timeout=120s
   kubectl -n airlock exec deployment/airlock -- airlock check -c /etc/airlock/airlock.yaml
   ```

2. **创建管理员并绑定 TOTP**：

   ```bash
   kubectl -n airlock port-forward svc/airlock 8081:8081
   ```

   在 Pod 日志中查看一次性 setup token（`kubectl -n airlock logs deploy/airlock`），浏览器打开 `http://localhost:8081/ui/` 创建管理员并绑定 TOTP。

3. **审核上线工具**：进入控制台「工具」→「版本审核」批准已发现的下游工具，之后 Agent 即可调用。
4. **签发 Agent Token**：在「账户管理」为 Agent 创建 `observer` 角色的服务账户并签发 API Token，Agent 连接 `http://airlock.airlock.svc.cluster.local:8080/mcp`。
