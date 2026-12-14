# 单机 stdio 客户端

Airlock 以固定身份接受 MCP 客户端的 stdin/stdout 请求。独立的 `airlock stdio-bridge` 将本机的 Kubernetes MCP 二进制接到回环 HTTP 上游。

```text
MCP 客户端 ──stdio──▶ Airlock ──HTTP（回环）──▶ stdio-bridge ──stdio──▶ Kubernetes MCP
```

这个示例用于受控主机。能访问回环端口的其他本地进程也能访问 bridge，因此让 bridge 和 Airlock 运行在同一受信任的主机或网络命名空间。共享服务请采用 [Kubernetes 部署示例](../kubernetes/README.md)。

1. 安装 Airlock 和经过审核的 `kubernetes-mcp-server` 二进制。TOML 字段见 [Kubernetes MCP 配置参考](https://github.com/containers/kubernetes-mcp-server/blob/main/docs/configuration.md)。把 [kubernetes-mcp.toml](kubernetes-mcp.toml) 放到 `/etc/airlock/kubernetes-mcp.toml`。为配置指定的 `/etc/airlock/kubeconfig` 提供仅能读取 `orders` 命名空间 Pod 和事件的账号。
2. 在同一主机上运行 bridge。若 8088 已被占用，同时修改命令和 [upstreams.yaml](upstreams.yaml)：

   ```bash
   airlock stdio-bridge --listen=127.0.0.1:8088 --      /opt/airlock/bin/kubernetes-mcp-server --config /etc/airlock/kubernetes-mcp.toml
   ```

3. 将三个 YAML 放到同一目录，在仓库根目录验证：

   ```bash
   airlock check -c examples/local-stdio/airlock.yaml
   ```

4. 让 MCP 客户端启动 `airlock serve -c /path/to/local-stdio/airlock.yaml`。客户端应使用配置的绝对路径。Airlock 的 stderr 供审计采集，stdout 专用于 MCP。

[exports.yaml](exports.yaml) 显式声明三个只读工具，并将命名空间参数锁定为 `orders`。升级 Kubernetes MCP 后重新核对工具名称和输入 Schema。部署容器镜像时，参见 [Runner 部署](../../docs/deployment.md#容器型-mcp-与-runner) 和 [容器执行器配置](../../docs/configuration.md#容器执行器)。
