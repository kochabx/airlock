# 已有 Grafana MCP 的生产接入

与 [生产基线](../production/README.md) 使用相同的网关 TLS、PostgreSQL、Redis、共享加密密钥和管理面网络隔离。替换本目录的 Grafana MCP DNS 和 CA 路径为实际服务配置，将只读 Grafana MCP Token 作为 `GRAFANA_MCP_TOKEN` 写入网关 runtime Secret。

只安装网关 release，用 `--set-file` 挂载本目录三个配置的私有副本；不需要 Kubernetes Token 签发身份，也不需要 Kubernetes/Prometheus MCP release。将本目录的 `airlock-values.yaml` 复制为私有目录同名文件，已移除 issuer 身份与投射卷，保留 TLS、trust 和两个副本。

仅 `list_datasources` 进入描述审核，批准后可调用。若要增加查询工具，按实际 MCP 实现核对名称与参数，再增加单独规则和 PromQL 规范化，不把任何新工具自动归类为只读。Prometheus 数据访问权限由后端凭据和租户边界兜底。

## 直接安装网关

在准备好的私有目录中替换配置：

```bash
cp examples/http-grafana/{airlock,upstreams,exports,airlock-values}.yaml .local/production/
```

然后执行 [生产指南中的 airlock Helm 命令](../production/README.md#4-直接使用-helm-安装)，直接安装本项目 `charts`。不用安装 Kubernetes / Prometheus MCP，不用创建 TokenRequest RBAC；证书、Redis、数据库和 Grafana 凭据仍需提前准备。
