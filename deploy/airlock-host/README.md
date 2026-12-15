# Linux 主机部署

Docker Compose 启动单实例 Airlock 和 Caddy。Airlock 用 SQLite 持久化账户、审批和审计状态，经 mTLS 访问被管集群中的只读 Kubernetes 和 Grafana MCP。默认 Airlock 只监听主机回环地址，Caddy 管理 Web HTTPS。

准备一台 Linux 主机，安装 Docker Engine、Compose 插件、OpenSSL、curl 并具备 sudo 权限。Airlock 镜像须匹配主机架构。Agent 与控制台使用不同域名，DNS 均需指向这台主机。Caddy 自动签发公网证书时，域名须能由公网解析，且 ACME 能访问主机的 TCP 80/443。先确认这两个端口可由 Caddy 使用。

## 1. 从部署机安装下游

在能访问被管集群的部署机上进入仓库根目录，确认目标集群，然后准备证书。

```bash
set -euo pipefail
umask 077
read -rp '被管集群 context: ' EXPECTED_CONTEXT
test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
read -rp 'Gateway 内网域名: ' MCP_GATEWAY_HOST
read -rp 'Grafana URL（MCP Pod 可访问）: ' GRAFANA_URL
export EXPECTED_CONTEXT MCP_GATEWAY_HOST GRAFANA_URL
export CERT_DIR="$PWD/.local/host/certs" AIRLOCK_NAMESPACE=none
test -n "$MCP_GATEWAY_HOST"
install -d -m 700 "$CERT_DIR"
```

执行以下命令安装 Gateway 和两个 MCP Server，并按提示输入 Grafana Viewer 令牌。安装后按 [Gateway 集群外暴露](../README.md#gateway-对集群外暴露) 配置内网入口、DNS 和来源限制。如果使用 NodePort，安装前设置 `GRAFANA_MCP_AUTHORITY` 为客户端访问的 `域名:NodePort`，让 Grafana MCP 接受带端口的 Host 头。

```bash
deploy/airlock-k8s/mcp-servers/install.sh
```

将客户端材料和 Grafana 入口令牌通过 SSH 复制到主机。

```bash
deploy/airlock-k8s/mcp-servers/gateway/certs.sh export
kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' \
  | base64 -d > "$CERT_DIR/airlock-host/grafana-token"
test -s "$CERT_DIR/airlock-host/grafana-token"
read -rp 'Airlock 主机 SSH 目标（用户@主机）: ' AIRLOCK_SSH
ssh "$AIRLOCK_SSH" 'umask 077; mkdir -p .airlock-transfer'
scp "$CERT_DIR"/airlock-host/{ca.crt,tls.crt,tls.key,grafana-token} "$AIRLOCK_SSH:.airlock-transfer/"
rm "$CERT_DIR/airlock-host/grafana-token"
```

只传以上四个文件。签发 CA 的私钥保存在部署机，用于续期。

## 2. 准备主机配置并启动

SSH 登录 Airlock 主机，在待部署版本的仓库根目录按顺序执行。私有 GHCR 镜像先用 `docker login ghcr.io` 登录，输入有 `read:packages` 的账号和 PAT。使用执行 Compose 的同一个用户登录。

```bash
set -euo pipefail
umask 077
read -rp 'Airlock 完整镜像名（包含固定 tag 或 digest）: ' AIRLOCK_IMAGE
read -rp 'Gateway 内网域名（如使用 NodePort 则带端口）: ' MCP_GATEWAY_ADDRESS
read -rp 'Agent HTTPS 域名: ' AIRLOCK_HOST
read -rp '管理控制台 HTTPS 域名: ' AIRLOCK_CONSOLE_HOST
read -rp 'ACME 邮箱: ' ACME_EMAIL
read -rp '允许访问控制台的办公网或 VPN CIDR（空格分隔）: ' CONSOLE_ALLOWED_RANGES
test -n "$AIRLOCK_IMAGE"
test -n "$CONSOLE_ALLOWED_RANGES"
test "$AIRLOCK_HOST" != "$AIRLOCK_CONSOLE_HOST"
SITE_DIR="$PWD/.local/host"
install -d -m 700 "$SITE_DIR"
sudo install -d -o 65532 -g 65532 -m 700 /etc/airlock/mcp /var/lib/airlock
sudo install -o 65532 -g 65532 -m 600 "$HOME"/.airlock-transfer/{ca.crt,tls.crt,tls.key} /etc/airlock/mcp/
sudo curl --cacert /etc/airlock/mcp/ca.crt --cert /etc/airlock/mcp/tls.crt \
  --key /etc/airlock/mcp/tls.key --max-time 15 --silent --show-error \
  -o /dev/null -w '%{http_code}\n' "https://$MCP_GATEWAY_ADDRESS/k8s/mcp"
install -m 644 examples/airlock-host/{compose.yaml,Caddyfile,airlock.yaml} "$SITE_DIR/"
install -m 644 examples/kubernetes/exports.yaml "$SITE_DIR/exports.yaml"
sed "s|mcp.internal.example|$MCP_GATEWAY_ADDRESS|g" examples/kubernetes/upstreams.yaml > "$SITE_DIR/upstreams.yaml"
chmod 644 "$SITE_DIR/upstreams.yaml"
if [[ -s "$SITE_DIR/airlock.env" ]]; then
  key=$(sed -n 's/^AIRLOCK_SECRET_KEY=//p' "$SITE_DIR/airlock.env")
  test -n "$key"
else
  key=$(openssl rand -hex 32)
fi
grafana_token=$(cat "$HOME/.airlock-transfer/grafana-token")
test -n "$grafana_token"
(
  printf 'AIRLOCK_IMAGE=%s\nAIRLOCK_SECRET_KEY=%s\nGRAFANA_MCP_TOKEN=%s\n' \
    "$AIRLOCK_IMAGE" "$key" "$grafana_token"
  if [[ -f "$SITE_DIR/airlock.env" ]]; then
    sed -n '/^AIRLOCK_RUNNER_/p; /^AIRLOCK_DOCKER_GID=/p' "$SITE_DIR/airlock.env"
  fi
) > "$SITE_DIR/airlock.env.new"
mv "$SITE_DIR/airlock.env.new" "$SITE_DIR/airlock.env"
printf 'ACME_EMAIL=%s\nAIRLOCK_HOST=%s\nAIRLOCK_CONSOLE_HOST=%s\nCONSOLE_ALLOWED_RANGES=%s\n' \
  "$ACME_EMAIL" "$AIRLOCK_HOST" "$AIRLOCK_CONSOLE_HOST" "$CONSOLE_ALLOWED_RANGES" > "$SITE_DIR/caddy.env"
unset key grafana_token
cd "$SITE_DIR"
docker compose --env-file airlock.env config --quiet
docker compose --env-file airlock.env up -d --wait
docker compose --env-file airlock.env ps
curl -fsS --retry 12 --retry-delay 5 --retry-all-errors "https://$AIRLOCK_HOST/healthz"
rm "$HOME"/.airlock-transfer/{ca.crt,tls.crt,tls.key,grafana-token}
```

## 3. 初始化和运维

```bash
docker compose --env-file airlock.env exec airlock airlock check -c /etc/airlock/airlock.yaml
docker compose --env-file airlock.env exec airlock airlock account setup-token -c /etc/airlock/airlock.yaml
printf '控制台地址 https://%s/ui/\n' "$AIRLOCK_CONSOLE_HOST"
```

从获准的网段打开控制台，创建管理员、绑定 TOTP，再审核工具和签发 Agent 凭据。Agent 使用 `https://` 下 Agent 域名的 `/mcp`，携带自身的 Bearer 令牌。

- 升级时备份 SQLite 和 `airlock.env`，在 `airlock.env` 更新镜像名，然后执行 `docker compose --env-file airlock.env up -d --wait`。备份 SQLite 请用 `sqlite3 .backup`，或停 Airlock 后备份整个状态目录。
- 证书续期时在部署机沿用相同的 `CERT_DIR`、上下文和域名执行 `certs.sh all` 和 `certs.sh export`，重新复制并安装客户端证书。
- Caddy 排错使用 `docker compose --env-file airlock.env logs --tail=100 caddy`。检查 DNS、80/443、ACME 和允许网段。

## 可选启用 Runner

在 `.local/host` 中执行。Runner 需要访问 Docker socket，启用前确认接受其宿主机权限。令牌只生成一次。

```bash
if ! grep -q '^AIRLOCK_RUNNER_TOKEN=' airlock.env; then
  printf 'AIRLOCK_RUNNER_ENDPOINT=http://127.0.0.1:8443\nAIRLOCK_RUNNER_TOKEN=%s\nAIRLOCK_DOCKER_GID=%s\n' \
    "$(openssl rand -hex 32)" "$(stat -c %g /var/run/docker.sock)" >> airlock.env
fi
docker compose --env-file airlock.env --profile runner up -d --wait
```

后续升级沿用 `--profile runner`。
