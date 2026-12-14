# Airlock 主机部署（集群外 + Caddy）

Airlock 跑在被管集群外的一台独立主机上，用 docker compose 启动。另外两种部署方式的对比见 [docs/deployment.md](../../docs/deployment.md)。

```
用户 / Agent ──HTTPS(Web 证书)──▶ Caddy :443 ──▶ Airlock 127.0.0.1:8080 (/mcp)
                                              ──▶ Airlock 127.0.0.1:8081 (控制台，限办公网)
Airlock ──mTLS(客户端证书 /etc/airlock/mcp)──▶ 被管集群 Gateway ──▶ MCP
```

| 文件 | 作用 |
|---|---|
| `compose.yaml` | Airlock 和 Caddy，都用主机网络；Airlock 只读运行，去掉了全部 capabilities |
| `Caddyfile` | 两个站点：Agent 入口开放 `/mcp`、OAuth 发现与授权（`/.well-known/oauth-*`、`/oauth/*`）及可选多协议路径（`/.well-known/agent.json`、`/a2a*`、`/v1/*`，未启用时由 Airlock 返回 404）；控制台只允许 `CONSOLE_ALLOWED_RANGES` 里的网段访问 |
| `airlock.yaml` | 只监听本机，使用 SQLite；`tls` 是访问 Gateway 的 mTLS 证书（`/etc/airlock/mcp`），所有上游共用 |
| `upstreams.yaml` | 通过 Gateway 访问 k8s 和 Grafana MCP，证书沿用 `airlock.yaml` 的 `tls` |
| `exports.yaml` | 和 [examples/kubernetes/exports.yaml](../../examples/kubernetes/exports.yaml) 完全一致，由测试保证 |
| `airlock.env.example`、`caddy.env.example` | 密钥和域名模板。复制后的 `.env` 文件已加入 git 忽略 |

主机上有两类证书，互不相关：

| 证书 | 用途 | 来源 |
|---|---|---|
| **Web 证书** | 用户和 Agent 访问 Airlock | 只在 Caddy 里，Caddy 自动申请和续期 |
| **mTLS 证书** | Airlock 访问 Gateway | 只在 `/etc/airlock/mcp`，由 `certs.sh` 签发，`airlock.yaml` 的 `tls` 引用 |

## 1. 被管集群：Gateway 和证书

在能访问被管集群的机器上，于仓库根目录执行（先把 `MCP_GATEWAY_HOST` 设为集群外访问 Gateway 用的域名）：

```bash
export MCP_GATEWAY_HOST=<Gateway 对外域名>
```

```bash
AIRLOCK_NAMESPACE=none deploy/mcp-servers/gateway/certs.sh all
```

```bash
deploy/mcp-servers/gateway/certs.sh export
```

- `all` 只在被管集群里创建 Gateway 的服务端证书和客户端 CA。
- `export` 把 Airlock 侧的 `ca.crt`、`tls.crt`、`tls.key` 写到 `/etc/airlock/certs/airlock-host/`（`$CERT_DIR/airlock-host/`）。

然后安装 Gateway、路由和 MCP（见 [MCP 部署指南](../mcp-servers/README.md#2-部署顺序)）。最后让 Gateway 能被这台主机访问：分配内网地址、只允许本机 IP 访问，具体见 [Gateway 对集群外暴露](../../docs/deployment.md#gateway-对集群外暴露)。

## 2. 主机：证书、配置、状态目录

1. 把 `export` 导出的三个文件拷到主机。容器以 UID 65532 运行，文件只允许它读取：

   ```bash
   sudo install -d -o 65532 -g 65532 -m 700 /etc/airlock/mcp /var/lib/airlock
   ```

   ```bash
   sudo install -o 65532 -g 65532 -m 600 airlock-host/ca.crt airlock-host/tls.crt airlock-host/tls.key /etc/airlock/mcp/
   ```

2. 让主机能解析 Gateway 域名：DNS 或 `/etc/hosts` 里把 `MCP_GATEWAY_HOST` 指向 Gateway 的对外地址。确认握手能通过：

   ```bash
   sudo curl --cacert /etc/airlock/mcp/ca.crt --cert /etc/airlock/mcp/tls.crt --key /etc/airlock/mcp/tls.key -so /dev/null -w '%{http_code}\n' "https://$MCP_GATEWAY_HOST/k8s/mcp"
   ```

   返回任意 HTTP 状态码（比如 405 或 406）就说明 mTLS 握手成功了。如果报 TLS 错误，检查域名解析、SAN 和客户端 CA。

3. 准备配置：
   - 在 `upstreams.yaml` 里把 `mcp.internal.example` 改成 `MCP_GATEWAY_HOST`。
   - 按模板写好 `airlock.env` 和 `caddy.env`：

   ```bash
   cp airlock.env.example airlock.env && chmod 600 airlock.env
   ```

   ```bash
   cp caddy.env.example caddy.env
   ```

   `airlock.env` 里的 `AIRLOCK_SECRET_KEY` 和 `AIRLOCK_RUNNER_TOKEN` 分别用 `openssl rand -base64 32` 生成。把 `stat -c %g /var/run/docker.sock` 的输出填入 `AIRLOCK_DOCKER_GID`。

   `GRAFANA_MCP_TOKEN` 不要自己生成，它必须等于集群里 Grafana MCP 的入口令牌：Chart 安装时自动生成在 Secret `mcp-system/grafana-mcp` 的 `server-token` 键里（见 [Grafana MCP 入口令牌](../mcp-servers/grafana/README.md#入口令牌grafana_mcp_token)）。在能访问集群的机器上取出后填进 `airlock.env`，不经过终端输出：

   ```bash
   printf 'GRAFANA_MCP_TOKEN=%s\n' "$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' | base64 -d)" > grafana.env.tmp
   ```

   把 `grafana.env.tmp` 的内容替换进 `airlock.env` 里的 `GRAFANA_MCP_TOKEN=` 那行，然后删除临时文件。这个变量留空时 Airlock 启动会报 `missing secret environment variable "GRAFANA_MCP_TOKEN"`；不接 Grafana MCP 的话，把 `upstreams.yaml` 里的 `grafana` 整段删掉即可。

## 3. 启动

镜像来自私有的 `ghcr.io/kochabx/airlock`。用运行 `docker compose` 的同一个用户，拿只勾选 `read:packages` 的 GitHub classic PAT 登录一次（凭据保存在该用户的 `~/.docker/config.json`，密码提示时粘贴 PAT）：

```bash
docker login ghcr.io -u kochabx
```

在 `airlock.env` 中设置 `AIRLOCK_IMAGE_TAG`，可用发布版本号或 `sha-<短 commit>`。

```bash
docker compose --env-file airlock.env up -d
```

```bash
docker compose --env-file airlock.env logs -f airlock
```

改过代码要自己构建时，用 `docker build -t ghcr.io/kochabx/airlock:<tag> ../..` 构建出同名镜像即可。

首次启动时，日志里会打印一次性 setup token。打开 `https://<AIRLOCK_CONSOLE_HOST>/ui/` 创建管理员并绑定 TOTP，然后到「工具」页审批导出。

通过 Compose 部署时，在 `airlock.env` 或启动 Compose 的 shell 中设置 `AIRLOCK_LISTEN` 和 `AIRLOCK_ADMIN_LISTEN` 即可修改监听地址。请使用环回地址，例如 `127.0.0.1:9080` 和 `127.0.0.1:9081`。Compose 将相同的值传给 Airlock、健康检查和 Caddy，并覆盖 `airlock.yaml` 中的监听地址。

主机上已经有 Caddy 的话，启动 `airlock` 和 `airlock-runner` 服务（`docker compose --env-file airlock.env up -d airlock airlock-runner`），再把 `Caddyfile` 里的两个站点合并进现有配置。使用自定义端口时，也要给现有 Caddy 进程传入相同的监听地址变量。

## 4. 运维

- **客户端证书续签**：证书默认 90 天到期（需要长期不更换时可在签发时传 `CLIENT_DAYS=3650`）。在仓库里运行 `deploy/mcp-servers/gateway/certs.sh client`，再运行 `certs.sh export`，然后替换 `/etc/airlock/mcp/` 下的文件。Airlock 在下一次握手时会自动读取新证书，不用重启。
- **备份**：`/var/lib/airlock/airlock.db` 里有账户、审批计划、工具审核记录和审计链，要定期备份。备份时先停 Airlock，或者用 `sqlite3 .backup`。
- **改配置**：修改 `exports.yaml` 或 `upstreams.yaml` 后，Airlock 会自动热加载。这台主机和这几个文件就是 Airlock 的权限边界，只给审批负责人登录权限。
- **扩容**：SQLite 只支持一个实例。需要多副本时，改用 PostgreSQL + Redis，并换成[方式 C](../../docs/deployment.md#c-独立管理集群)。
