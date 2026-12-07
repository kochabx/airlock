# Airlock 依赖：PostgreSQL 与 Redis

Airlock 需要哪些依赖，取决于部署方式（见 [部署方式](../../docs/deployment.md)）：

| 部署方式 | 持久数据（账户、审批计划、工具审核、审计） | 共享计数（限流、TOTP 防重放等） | 需要额外安装吗 |
|---|---|---|---|
| 集群外主机 + docker compose（[airlock-host](../airlock-host/README.md)） | SQLite 文件 | 进程内存 | **不需要**，单实例 |
| Helm + Chart 内置数据库 | Chart 自带的 PostgreSQL | Chart 自带的 Redis | 打开 `postgresql.enabled` / `redis.enabled` |
| Helm + 外部数据库 | 托管或已有的 PostgreSQL | 托管或已有的 Redis | 自行准备，见[第 2 节](#2-外部-postgresql-与-redis生产) |

Chart 只要 `replicaCount` 大于 1 或开启了 HPA，就必须用 `storage.mode: postgres`，也就是 PostgreSQL 和 Redis 都要有。

## 1. Chart 内置数据库（验收、小规模）

两者都用 Docker 官方镜像，默认版本是 `postgres:18.6-alpine` 和 `redis:8.10.0-alpine`，可以通过 `postgresql.image` / `redis.image` 修改。

| | PostgreSQL | Redis |
|---|---|---|
| 运行方式 | StatefulSet，1 个副本，PVC（默认 10Gi） | Deployment，1 个副本，不落盘 |
| 连接加密 | 只允许 TLS 连接（`pg_hba.conf` 里只有 `hostssl`），使用 scram-sha-256 认证 | 明文端口关闭（`--port 0`），只开 TLS 端口，并要求密码 |
| 网络访问 | NetworkPolicy 只允许 Airlock 的 Pod 访问 5432 | NetworkPolicy 只允许 Airlock 的 Pod 访问 6379 |
| 运行权限 | 非 root（UID 70），根文件系统只读，去掉了全部 capabilities | 非 root（UID 999），根文件系统只读，去掉了全部 capabilities |
| 密码 | 自动生成并保存在 `<release>-postgresql` Secret 里。升级时沿用原密码，卸载时也保留 | 自动生成，保存在 `<release>-redis` Secret 里 |
| 证书 | `certs.sh data` 签发，存为 Secret `<release>-postgresql-tls` | `certs.sh data` 签发，存为 Secret `<release>-redis-tls` |

Airlock 连接 PostgreSQL 用的 DSN（`sslmode=verify-full`）和两个密码（`AIRLOCK_POSTGRES_PASSWORD`、`AIRLOCK_REDIS_PASSWORD`），都由 Chart 以环境变量的形式注入，不用写进 `existingSecret`。

### 1.1 签发证书

在仓库根目录执行。`data` 用 `mcp-ca` 签发两张服务端证书。`mcp-ca` 已经在 Airlock 挂载的信任包 `ca.crt` 里，Airlock 能直接校验，不需要再改信任包。

```bash
deploy/mcp-servers/gateway/certs.sh sign
```

```bash
AIRLOCK_RELEASE=airlock AIRLOCK_NAMESPACE=airlock deploy/mcp-servers/gateway/certs.sh data
```

- `sign`：创建 `mcp-ca`，并把它加入 `ca.crt`。已经跑过 `certs.sh all` 的话可以跳过这一步。
- `data`：证书的 SAN 是 `<release>-postgresql.<namespace>.svc.cluster.local` 和 `<release>-redis.<namespace>.svc.cluster.local`，所以 release 名和命名空间要和实际安装时一致。

### 1.2 Helm values

```yaml
postgresql:
  enabled: true
  persistence:
    size: 10Gi
    storageClass: ""
redis:
  enabled: true
config:
  airlock.yaml: |
    # ……其余配置不变……
    storage:
      mode: postgres
      postgres:
        dsn: "${AIRLOCK_PLANS_DSN}"           # 由 Chart 注入
        password: "${AIRLOCK_POSTGRES_PASSWORD}"  # 由 Chart 注入，必填
      redis:
        address: airlock-redis.airlock.svc.cluster.local:6379   # <release>-redis.<namespace>.svc.cluster.local
        password: "${AIRLOCK_REDIS_PASSWORD}"  # 由 Chart 注入
        tls: true                              # CA 沿用顶层 tls.caFile（/etc/airlock-trust/ca.crt）
```

如果 `storage` 写得和内置数据库对不上，`helm template` / `helm upgrade` 会直接失败，并给出正确的写法，不会装出一个连不上数据库的 Airlock。Chart 的 `mtls`（ha 模式默认开启）会把 `airlock-trust` 挂载到 `/etc/airlock-trust`，DSN 里的 `sslrootcert` 用的就是这个路径（`postgresql.caFile`）。

### 1.3 安装与验收

```bash
helm upgrade --install airlock ./charts -n airlock --values /etc/airlock/airlock-values.yaml
```

```bash
kubectl -n airlock get pods -l app.kubernetes.io/part-of=airlock
```

```bash
kubectl -n airlock exec sts/airlock-postgresql -- psql -U airlock -d airlock -Atc "select ssl, version from pg_stat_ssl join pg_stat_activity using (pid) where usename='airlock' and client_addr is not null"
```

最后一条命令每个 Airlock 连接返回一行，`ssl` 列应该是 `t`。在 Airlock 日志里确认没有出现 `postgres:` 或 `redis:` 开头的报错。

### 1.4 备份与恢复

内置 PostgreSQL 只有一个副本，**没有自动备份**。审批记录、账户和审计链都存在里面，至少要定期导出一份，放到集群外：

```bash
kubectl -n airlock exec sts/airlock-postgresql -- pg_dump -U airlock -d airlock -Fc > airlock-$(date +%F).dump
```

恢复：先把 Airlock 缩到 0 个副本，然后执行：

```bash
kubectl -n airlock exec -i sts/airlock-postgresql -- pg_restore -U airlock -d airlock --clean --if-exists < airlock-YYYY-MM-DD.dump
```

- 卸载 Release 时，StatefulSet 的 PVC 和密码 Secret 都会保留，重新安装后能接上原来的数据。要彻底清除，需要手动删除这两样。
- PostgreSQL 大版本升级（比如 18 → 19）不能只改镜像标签，要先导出，换新版本后再导入。

### 1.5 Redis 重启的影响

Redis 里只存可以重建的共享状态，不落盘。重启后：

- 限流和调用计数从零开始。
- 已用过的 TOTP 验证码记录清空。验证码本身 30 秒就过期，重启后只留下很短的重放窗口。
- 假名盐会换新，之后同一调用者的假名会变。
- 会话里按需激活的工具和临时查询结果要重新获取。
- 工具漂移不受影响：Airlock 会拿 PostgreSQL 里已审核的指纹重新比对，下次检查时会再次发现漂移并暂停对应工具。

### 1.6 证书续签

和其他证书一样，到期前 30 天内重新运行 `certs.sh data` 即可续签。更新 Secret 后，重启两个数据库让它们读取新证书：

```bash
kubectl -n airlock rollout restart sts/airlock-postgresql deploy/airlock-redis
```

### 1.7 什么时候换成外部数据库

出现以下任何一种情况，就该换成外部数据库：

- 需要数据库高可用或时间点恢复（PITR）
- 审计要求异地备份
- Airlock 要多副本长期运行，不能接受数据库单点故障

迁移方法：用 `pg_dump` 导出内置库，在外部库导入，把 `postgresql.enabled` / `redis.enabled` 改回 `false`，再按第 2 节配置。

## 2. 外部 PostgreSQL 与 Redis（生产）

用托管服务或现有运维体系提供的数据库，备份、监控和高可用由它们负责。

**PostgreSQL**

- 给 Airlock 单独建一个库和一个用户（只给这个库的权限），不要和业务共用账户。
- 开启 TLS。Airlock 用 `sslmode=verify-full` 校验，签发数据库证书的 CA 要放进 `airlock-trust` 的 `ca.crt`。
- 开启自动备份和 PITR，并定期演练恢复。

**Redis**

- 开启 TLS 和密码（或 ACL 用户）。签发证书的 CA 同样放进 `ca.crt`；`storage.redis.caFile` 不写时沿用 `airlock.yaml` 顶层 `tls.caFile`，也就是这个 `ca.crt`。
- 不需要持久化，原因见 1.5。

**连接配置**

DSN 和密码写进 `existingSecret`（默认 `airlock-runtime`），`airlock.yaml` 里只用变量引用：

```bash
kubectl -n airlock create secret generic airlock-runtime \
  --from-literal=AIRLOCK_PLANS_DSN='postgres://airlock:URL_ENCODED_PASSWORD@pg.example.internal:5432/airlock?sslmode=verify-full&sslrootcert=/etc/airlock-trust/ca.crt' \
  --from-literal=AIRLOCK_REDIS_PASSWORD='…' \
  --from-literal=AIRLOCK_PLANS_KEY="$(openssl rand -base64 32)" \
  --from-literal=AIRLOCK_CONSOLE_SESSION_KEY="$(openssl rand -base64 32)"
```

```yaml
storage:
  mode: postgres
  postgres:
    dsn: "${AIRLOCK_PLANS_DSN}"
  redis:
    address: redis.example.internal:6379
    password: "${AIRLOCK_REDIS_PASSWORD}"
    tls: true
```

`airlock.yaml` 里明文写的 DSN 或密码会被拒绝加载，只能写 `${VAR}` 形式的环境变量引用。命名空间如果开了默认拒绝出站，要放行到数据库地址的出站流量。
