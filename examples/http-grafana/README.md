# Grafana MCP 的生产接入

在 Kubernetes 上先按 [Grafana MCP Helm 安装步骤](../../deploy/mcp-servers/README.md#32-grafana-mcp) 安装服务，再连接网关。

与 [生产基线](../production/README.md) 使用相同的网关 TLS、PostgreSQL、Redis、共享加密密钥和管理面网络隔离。替换本目录的 Grafana MCP DNS 和 CA 路径为实际服务配置，将只读 Grafana MCP Token 作为 `GRAFANA_MCP_TOKEN` 写入网关 runtime Secret。

只安装网关 release，用 `--set-file` 挂载本目录三个配置的私有副本；不需要 Kubernetes Token 签发身份，也不需要 Kubernetes MCP release。将本目录的 `airlock-values.yaml` 复制为私有目录同名文件，已移除 issuer 身份与投射卷，保留 TLS、trust 和两个副本。

仅 `list_datasources` 进入描述审核，批准后可调用。若要增加查询工具，按实际 MCP 实现核对名称与参数，再增加单独规则和 PromQL 规范化，不把任何新工具自动归类为只读。Prometheus 数据访问权限由后端凭据和租户边界兜底。

## 直接安装网关

在准备好的私有目录中替换配置：

```bash
cp examples/http-grafana/{airlock,upstreams,exports,airlock-values}.yaml .local/production/
```

然后执行 [生产指南中的 airlock Helm 命令](../production/README.md#4-直接使用-helm-安装)，直接安装本项目 `charts`。不用安装 Kubernetes MCP，不用创建 TokenRequest RBAC；证书、Redis、数据库和 Grafana 凭据仍需提前准备。

## 本机安装官方 Grafana MCP

以下命令从 Airlock 仓库根目录执行，安装 [Grafana 官方 v2.5.0](https://github.com/grafana/mcp-grafana/releases/tag/v2.5.0) 的 Linux x86_64 二进制。将版本和 SHA-256 一起固定，便于在其他网关主机复现安装。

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

在同机运行 Airlock 时，把下列 `grafana` 条目合并到实际 `upstreams.yaml` 的 `upstreams` 下，将 `command` 改为上一步输出的绝对路径。在 Airlock 的运行环境设置 `GRAFANA_URL` 和只读 Grafana 服务账户的 `GRAFANA_SERVICE_ACCOUNT_TOKEN`。Airlock 会按需启动 stdio 子进程。

```yaml
upstreams:
  grafana:
    transport: stdio
    command: /root/workspace/airlock/bin/mcp-grafana
    args: ["--transport", "stdio", "--disable-write", "--enabled-tools", "datasource"]
    passEnv: [GRAFANA_URL, GRAFANA_SERVICE_ACCOUNT_TOKEN]
```

把本目录 [exports.yaml](exports.yaml) 中的规则合并到现有规则列表，重新加载网关配置。用有权限的账户审核并调用 `grafana.list_datasources`，确认返回预期实例的数据源。容器化网关采用 stdio 时，二进制必须位于网关容器内的对应路径。
