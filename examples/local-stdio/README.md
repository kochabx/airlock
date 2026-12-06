# 单机 stdio 部署

在一台受控主机上，由**一个固定身份**通过 stdio 使用 Airlock。Airlock 作为子进程被 MCP 客户端（或进程管理器）启动，不监听网络端口，也不提供共享服务。需要多用户、账号管理和审批时，用 [Kubernetes 部署](../kubernetes/README.md)。

```
MCP 客户端 ──stdio──▶ airlock serve ──stdio──▶ kubernetes-mcp-server ──kubeconfig──▶ Kubernetes API
```

| 文件 | 作用 |
|---|---|
| `airlock.yaml` | 固定身份（`stdio.principal`、`stdio.agent`），审计写到 stderr |
| `upstreams.yaml` | 以 stdio 方式启动 Kubernetes MCP |
| `exports.yaml` | 三个显式声明的读工具（Pod 列表、Pod 详情、事件），`namespace` 锁定为 `orders` |
| `kubernetes-mcp.toml` | Kubernetes MCP 自己的配置 |

## 安全边界

- **固定身份就是信任边界**：`stdio.principal` 和 `stdio.agent` 是写死的，不能把这个进程交给多个互不信任的调用者共用。身份名按实际情况修改。
- **kubeconfig 由平台提供**：`/etc/airlock/kubeconfig` 对应的身份只能读 `orders` 命名空间的 Pod 和事件，不能用管理员 kubeconfig。
- **凭据更新由平台负责**：证书或短期 Token 的轮换、exec 身份插件都由平台维护。用 exec 插件时要在 `passEnv` 里显式列出需要的环境变量，并写绝对路径；默认不会继承全部环境变量。
- **文件权限**：配置文件归管理员所有，运行进程的账号只读；凭据文件限制读取权限。
- **工具 Schema**：三个工具的 Schema 写在 `exports.yaml` 里。升级 Kubernetes MCP 后，要重新和实际版本比对。

## 安装和运行

1. 把审核过的 `kubernetes-mcp-server` 二进制放到 `upstreams.yaml` 里写的绝对路径（默认 `/opt/airlock/bin/kubernetes-mcp-server`）。
2. 把 `kubernetes-mcp.toml` 安装到 `/etc/airlock/kubernetes-mcp.toml`。
3. 把三个 YAML 安装到 `/etc/airlock/local-stdio/`，保持在同一目录，相对引用才能生效。
4. 检查并运行：

   ```bash
   airlock check -c /etc/airlock/local-stdio/airlock.yaml
   airlock serve -c /etc/airlock/local-stdio/airlock.yaml
   ```

5. 用进程管理器或 MCP 客户端管理进程生命周期：使用无特权账号，设置资源限额，并把 stderr 的审计日志接入平台的持久日志采集。

## 再加一个 stdio 上游：Grafana MCP

下面以 [Grafana 官方 v2.5.0](https://github.com/grafana/mcp-grafana/releases/tag/v2.5.0) 为例，在本机加一个只读的 Grafana 上游。

**第 1 步：安装二进制。** 在仓库根目录执行，版本和 SHA-256 一起固定，方便在其他主机复现：

```bash
set -euo pipefail
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl -fLsS https://github.com/grafana/mcp-grafana/releases/download/v2.5.0/mcp-grafana_Linux_x86_64.tar.gz -o "$archive"
echo "2bea698df95be43c5e2210db3f4d085e71a1a4446f3482cbe67e0bc5cc6b1af6  $archive" | sha256sum -c -
mkdir -p bin
tar --no-same-owner -xzf "$archive" -C bin mcp-grafana
bin/mcp-grafana --version
realpath bin/mcp-grafana
```

**第 2 步：加上游。** 把下面的条目合并进 `upstreams.yaml`，`command` 改成上一步 `realpath` 输出的绝对路径：

```yaml
upstreams:
  grafana:
    transport: stdio
    command: /opt/airlock/bin/mcp-grafana
    args:
      - "--transport"
      - "stdio"
      - "--disable-write"
      - "--enabled-tools"
      - "datasource"
    passEnv:
      - GRAFANA_URL
      - GRAFANA_SERVICE_ACCOUNT_TOKEN
```

在 Airlock 的运行环境里设置 `GRAFANA_URL` 和只读 Grafana 服务账户的 `GRAFANA_SERVICE_ACCOUNT_TOKEN`。Airlock 会按需启动这个子进程。

**第 3 步：导出工具。** 把下面的规则合并进 `exports.yaml` 的 `rules`：

```yaml
rules:
  - upstream: grafana
    match:
      - list_datasources
    access: read
    scope: upstream
    # No roles: the fixed stdio identity carries none, and roles would hide the tool.
    timeoutSeconds: 15
    retries: 1
    concurrency: 4
    ratePerSecond: 2
    maxBytes: 65536
    maxLines: 100
```

**第 4 步：审核和验证。** 规则匹配到的工具要先审核才会出现：

```bash
airlock exports sync -c /etc/airlock/local-stdio/airlock.yaml
airlock exports review -c /etc/airlock/local-stdio/airlock.yaml
# 逐项检查后运行：airlock exports approve -c /etc/airlock/local-stdio/airlock.yaml <工具ID>
```

然后调用 `grafana.list_datasources`，确认返回的是预期 Grafana 实例的数据源。

Airlock 跑在容器里时，二进制必须放在容器内对应的路径。
