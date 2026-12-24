# Kubernetes MCP

用上游 Chart `oci://ghcr.io/containers/charts/kubernetes-mcp-server` 安装，只读、无状态，以明文 HTTP 监听在 `mcp-system/kubernetes-mcp:8080`，经 Gateway 暴露为 `/k8s/mcp`。前提：[Gateway](../gateway/README.md) 已就绪。

| 文件 | 作用 |
|---|---|
| [rbac.yaml](rbac.yaml) | ServiceAccount `mcp-system/k8s-ro`：集群级只读 Pod、事件、`pods/log`、命名空间列表；不含 Secret、exec、写操作 |
| [kubeconfig.yaml](kubeconfig.yaml) | 连接配置：集群内 API Server + 自动轮换的 ServiceAccount Token（tokenFile），不含用户凭据 |
| [networkpolicy.yaml](networkpolicy.yaml) | 只允许 `mcp` Gateway 的代理 Pod 访问 8080 |
| [httproute.yaml](httproute.yaml) | `/k8s/mcp` → `kubernetes-mcp:8080/mcp`，请求超时 300 秒 |

## 安装

按 [MCP 部署入口](../README.md) 执行统一安装命令。

## 接入 Airlock

- upstream：`endpoint: https://$MCP_GATEWAY_HOST/k8s/mcp`，不需要 `secret`（这个 MCP 不校验入口令牌，靠 mTLS 和 NetworkPolicy）。模板见 [examples/kubernetes/seed.yaml](../../../../examples/kubernetes/seed.yaml)。
- 导出规则见 [examples/kubernetes/seed.yaml](../../../../examples/kubernetes/seed.yaml)：规则导出 `namespaces_list`、`pods_list`、`pods_list_in_namespace`、`pods_get`、`events_list`，另用显式 `tools:` 声明 `k8s.pods_log`。
- **命名空间**：RBAC 是集群级只读，规则不锁命名空间。`scope: namespace` 仍按账户授权过滤：授权为 `*`（或不设）可看全部；只授权部分命名空间的账户只能查那些，也不能调用不带命名空间的 `pods_list`、`namespaces_list`。要把某个工具固定在一个命名空间，在规则上加 `paramLocks: {namespace: <名称>}`，并把 RBAC 收窄为对应的 Role。

**让 Agent 选对日志工具。** 规则导出的工具沿用上游描述、不能改写，所以 `k8s.pods_log` 用显式声明，自带 `description` 和 `inputSchema`（与规则同名时显式声明优先）：

| 需求 | 工具 |
|---|---|
| 单个现存 Pod 容器的控制台输出（stdout/stderr、启动输出、崩溃标准错误） | `k8s.pods_log`（等同 `kubectl logs`） |
| 容器重启过，看上次退出前的控制台输出 | `k8s.pods_log`，`previous=true` |
| 容器内日志文件、历史/已销毁 Pod 或跨 Pod 业务日志检索 | 不适合 `k8s.pods_log`，应使用日志平台或专用日志查询工具 |

`aliases` 和 `keywords` 只在 `agent.discovery.mode: search` 时用于中英文召回。日志内容同样经过 Airlock 的出口治理（脱敏、注入检测、`maxLines` 截断）。
