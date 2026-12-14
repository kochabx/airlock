# Airlock Helm 部署（Kubernetes）

在 Kubernetes 集群中使用 `./charts` 安装或升级 Airlock。全部命令在仓库根目录执行，默认使用 `/etc/airlock/` 存放本机配置文件，不依赖 `site.env`。

前置依赖：

- **MCP Gateway 与下游 MCP Server**：见 [deploy/mcp-servers/README.md](../mcp-servers/README.md)（完成 Envoy Gateway、证书签发和所需的 MCP Server 安装）。
- **PostgreSQL 与 Redis**：见 [deploy/airlock-deps/README.md](../airlock-deps/README.md)（可直接开启 Chart 内置数据库，或连接外部数据库）。

## 1. 准备配置文件

> **Agent 所在命名空间**：示例 `airlock-values.yaml` 的 `networkPolicy.ingressNamespaces: [agents]` 只放行 `agents` 命名空间访问 8080（MCP 入口），`adminNamespaces: [ops]` 只放行 `ops` 访问 8081（控制台）。部署前改成 Agent 和运维工具实际所在的命名空间，否则 Agent 连接会超时；`kubectl port-forward` 不受影响。
>
> **telemetry**：示例 `airlock.yaml` 开启了 `telemetry: true`，未配置 OTLP 地址时默认发往 `localhost:4318`，日志会反复出现 `connection refused` 的 WARN，不影响功能。没有 OpenTelemetry Collector 时改成 `telemetry: false`，有则通过 `OTEL_EXPORTER_OTLP_ENDPOINT` 等 OpenTelemetry 环境变量（写进 `airlock-runtime`）指定 Collector，见 [配置说明](../../docs/configuration.md)。

把示例配置复制到 `/etc/airlock/` 并按需调整：

```bash
mkdir -p /etc/airlock
cp examples/kubernetes/airlock.yaml examples/kubernetes/upstreams.yaml examples/kubernetes/exports.yaml /etc/airlock/
cp examples/kubernetes/helm/airlock-values.yaml /etc/airlock/
```

- `/etc/airlock/upstreams.yaml`：**必须**把 `mcp.internal.example` 换成 Gateway 地址（与 Gateway 证书 SAN 一致），否则 Airlock 启动时报 `lookup mcp.internal.example ... no such host` 并退出。同集群部署：

  ```bash
  sed -i 's/mcp\.internal\.example/mcp.mcp-gateway.svc.cluster.local/g' /etc/airlock/upstreams.yaml
  grep endpoint /etc/airlock/upstreams.yaml
  ```
- `/etc/airlock/airlock.yaml`：
  - 使用 Chart **内置 PostgreSQL / Redis** 时，在 `airlock-values.yaml` 中开启 `postgresql.enabled: true`、`redis.enabled: true`，并按 [airlock-deps/README.md](../airlock-deps/README.md#12-helm-values) 配置 `storage`：`storage.postgres` 下加 `password: "${AIRLOCK_POSTGRES_PASSWORD}"`，`storage.redis.address` 改为 `airlock-redis.airlock.svc.cluster.local:6379`（缺任一项 `helm` 渲染直接失败）：

    ```bash
    sed -i 's#^    dsn: "${AIRLOCK_PLANS_DSN}"$#&\n    password: "${AIRLOCK_POSTGRES_PASSWORD}"#' /etc/airlock/airlock.yaml
    sed -i 's#redis.airlock-data.svc.cluster.local:6379#airlock-redis.airlock.svc.cluster.local:6379#' /etc/airlock/airlock.yaml
    printf 'postgresql:\n  enabled: true\nredis:\n  enabled: true\n' >> /etc/airlock/airlock-values.yaml
    ```
  - 使用 **外部 PostgreSQL / Redis** 时，在 `airlock.yaml` 中填写 `storage.redis.address` 等地址，DSN 和密码通过环境变量引用 `${AIRLOCK_PLANS_DSN}` / `${AIRLOCK_REDIS_PASSWORD}`。

## 2. 创建运行时 Secret（`airlock-runtime`）

生成实例共享的加密密钥 `AIRLOCK_SECRET_KEY`；如使用外部数据库或 Grafana/Acorn MCP 入口令牌，一并写入：

```bash
kubectl create namespace airlock --dry-run=client -o yaml | kubectl apply -f -

kubectl -n airlock create secret generic airlock-runtime \
  --from-literal=AIRLOCK_SECRET_KEY="$(openssl rand -base64 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
```

> 接入 Grafana MCP 时，`GRAFANA_MCP_TOKEN` 取自 Chart 生成的 Secret：`--from-literal=GRAFANA_MCP_TOKEN="$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' | base64 -d)"`。
>
> 使用外部 PostgreSQL/Redis 时补充 `--from-literal=AIRLOCK_PLANS_DSN=...` 与 `--from-literal=AIRLOCK_REDIS_PASSWORD=...`；接入 Grafana / Acorn MCP 时补充 `GRAFANA_MCP_TOKEN` / `ACORN_MCP_TOKEN`（见 [Bearer 令牌](../mcp-servers/README.md#bearer-令牌)）。

## 3. 确认证书 Secret

确认 [certs.sh](../mcp-servers/gateway/certs.sh) 已在 `airlock` 命名空间创建以下 Secret：

```bash
kubectl -n airlock get secret airlock-trust airlock-mcp-client airlock-runtime
```

开启了 Chart 内置数据库（`postgresql.enabled` / `redis.enabled`）时，**安装前必须**签发数据库证书，否则 `airlock-postgresql-0` 会一直卡在 `ContainerCreating`，事件里是 `secret "airlock-postgresql-tls" not found`。release 名和命名空间要与第 4 节一致：

```bash
AIRLOCK_RELEASE=airlock AIRLOCK_NAMESPACE=airlock deploy/mcp-servers/gateway/certs.sh data
kubectl -n airlock get secret airlock-postgresql-tls airlock-redis-tls
```

默认有效期 365 天（`CERT_DAYS`）。要 10 年不更换：`RENEW=1 CERT_DAYS=3650 AIRLOCK_RELEASE=airlock AIRLOCK_NAMESPACE=airlock deploy/mcp-servers/gateway/certs.sh data`，然后 `kubectl -n airlock rollout restart sts/airlock-postgresql deploy/airlock-redis` 让数据库加载新证书。

如果集群使用自定义 DNS 域，在 Helm values 中设置 `clusterDomain`，并在运行 `certs.sh data` 时用 `CLUSTER_DOMAIN` 传入相同值。自定义 `config.airlock.yaml` 时，`storage.redis.address` 也要使用该域名。

`data` 用 `certs.sh all` 创建的 `mcp-ca` 签发，要在同一台机器、同一个 `CERT_DIR`（默认 `/etc/airlock/certs`）上执行。已经装上但卡住时，补签后 Pod 会自动重试挂载，不用重装。

## 4. 安装或升级 Airlock

### 方式 A：从镜像仓库拉取

```bash
helm upgrade --install airlock ./charts \
  --namespace airlock --create-namespace \
  -f /etc/airlock/airlock-values.yaml \
  --set-string image.repository=ghcr.io/kochabx/airlock \
  --set-string image.tag=sha-5acedfc \
  --set-string existingSecret=airlock-runtime \
  --set-file "config.airlock\.yaml=/etc/airlock/airlock.yaml" \
  --set-file "config.upstreams\.yaml=/etc/airlock/upstreams.yaml" \
  --set-file "config.exports\.yaml=/etc/airlock/exports.yaml" \
  --wait --timeout 5m
```

`image.tag` 换成要部署的版本：CI（`.github/workflows/image.yml`）给 main 的提交打 `main` 和 `sha-<短提交>` 标签，例如 `sha-5acedfc`，不是裸的 `5acedfc`（会报 `NotFound`）；发版标签 `v1.2.3` 对应 `1.2.3`。拉取报 `failed to resolve reference` 时（标签不存在或镜像为私有，私有时需 `imagePullSecrets`），改用方式 B。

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

   各 upstream 应为 `connected`，`storage`、`redis` 为 `OK`。`grafana` 显示 `no tools route to this server`、`k8s` 提示 `k8s.pods_log` 未 pin 都不影响使用。

   新 Pod 首次启动时可能重启一次，上一次日志是 `postgres: ... connect: connection refused`：新 Pod 的 IP 加入 NetworkPolicy 放行规则前，首个数据库连接会被拒绝，Airlock 退出后由 kubelet 重启即恢复。重启次数持续增长才需要排查（PostgreSQL 是否就绪、`airlock-postgresql` NetworkPolicy）。

2. **创建管理员并绑定 TOTP**：

   ```bash
   kubectl -n airlock port-forward svc/airlock 8081:8081
   ```

   另开一个终端生成一次性 setup token：

   ```bash
   kubectl -n airlock exec deploy/airlock -- airlock account setup-token -c /etc/airlock/airlock.yaml
   ```

   浏览器打开 `http://localhost:8081/ui/`，填入 token，设置管理员用户名、密码并绑定 TOTP。

   - token 有效期 24 小时。每执行一次都会生成新的 token，之前的随即失效（包括 Pod 启动时写在日志里的那个）。
   - 报 `an administrator exists already`：管理员已经创建过，setup token 不再可用，用下面的 `reset-password` 找回登录。
   - 不要靠重启 Pod 换 token：token 由所有副本共享，有效期内重启不会生成新的，日志里只会出现 `use the setup token another replica logged`。
   - 密码只保存哈希，无法查看。忘记密码：`kubectl -n airlock exec deploy/airlock -- airlock account reset-password -c /etc/airlock/airlock.yaml <用户名>`，会输出一个临时密码；TOTP 设备丢失：`airlock account reset-totp`。

3. **审核上线工具**：进入控制台「工具」→「版本审核」批准已发现的下游工具，之后 Agent 即可调用。也可以用命令行：

   ```bash
   kubectl -n airlock exec deploy/airlock -- airlock exports sync -c /etc/airlock/airlock.yaml
   kubectl -n airlock exec deploy/airlock -- airlock exports review -c /etc/airlock/airlock.yaml
   kubectl -n airlock exec deploy/airlock -- airlock exports approve -c /etc/airlock/airlock.yaml <id>...
   ```
4. **签发 Agent Token**：在「账户管理」为 Agent 创建 `readonly` 角色的服务账户并签发 API Token，Agent 连接 `http://airlock.airlock.svc.cluster.local:8080/mcp`。

### Runner 凭据

使用 GitOps 时，在 Helm release 所在命名空间预先创建含 `token` 键的 Secret，并设置 `runner.existingSecret` 为其名称。网关与 Runner 引用同一个 Secret。轮换后重启两个 Deployment，确保它们重新读取环境变量。`runner.namespace` 指定 MCP 工作负载所在命名空间。
