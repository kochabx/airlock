# 受控单机 stdio 生产配置

供单个固定主体通过专用进程运行，不提供共享 HTTP 服务。使用已审核的 Kubernetes MCP 二进制，放在 `upstreams.yaml` 指定的绝对路径；将本目录 TOML 安装到 `/etc/airlock/kubernetes-mcp.toml`。

`/etc/airlock/kubeconfig` 必须由平台提供，身份通过 RBAC 仅允许 orders 命名空间 Pod/事件读取，不得使用管理员 kubeconfig。证书、短期 Token 的自动更新或 exec 身份插件由平台维护；若使用 exec 插件，需显式配置 `passEnv` 和绝对路径，默认不会继承全部环境变量。配置文件归管理员所有、进程账号只读，凭据文件限制读取权限。

三个工具有明确 Schema，namespace 锁定为 orders。固定的 `stdio.principal` 与 `stdio.agent` 是本地信任边界，不能把这个进程交给多个互不信任的调用者共享。配置中的身份名按实际修改，审核过的下游版本升级时重新比对工具 Schema。

```bash
# 在受控主机上执行，审计 stderr 接入平台的持久日志采集。
airlock check -c /etc/airlock/local-stdio/airlock.yaml
airlock serve -c /etc/airlock/local-stdio/airlock.yaml
```

先将三个 YAML 安装到 `/etc/airlock/local-stdio/`，保持相对引用完整。使用进程管理器或 MCP 客户端管理生命周期，进程使用无特权账号和资源限额。集中部署、账号管理与审批请使用 [生产 Helm 入口](../production/README.md)。
