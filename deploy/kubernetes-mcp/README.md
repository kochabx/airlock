# 单实例 kubernetes-mcp-server + 按调用签发的只读 / 写 Token

目标集群只部署 **1 个**第三方 [kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server)（已用 v0.1.3 验证配置项和工具清单），airlock 通过 Streamable HTTP 接入。该服务不持有任何凭据：

- Pod 设置 `automountServiceAccountToken: false`，使用的 ServiceAccount `k8s-mcp` 没有绑定任何 RBAC；
- kubeconfig 只包含 API Server 地址和集群 CA，没有用户、Token 或客户端证书；
- `cluster_auth_mode = "passthrough"`：用每个请求自带的 `Authorization` 头访问 API Server。

凭据来自集群里的两个最小权限 ServiceAccount：

| 身份 | 权限 | 何时签发 |
|---|---|---|
| `k8s-ro` | ClusterRole 只读（get/list/watch，不含 Secret） | 每次只读调用前签发，默认 10 分钟有效 |
| `k8s-rw` | 仅在 RoleBinding 指定的命名空间：Deployment/StatefulSet 伸缩与更新、Pod 创建与删除；另有 `ValidatingAdmissionPolicy` 兜底 | 仅在审批通过、计划执行时签发，默认 5 分钟有效；创建计划和 Dry-Run 都不使用它 |

airlock 按 `capabilities.yaml` 规则中的 `secretRef` 为每次调用申请对应的 Token，放进当次请求的 `Authorization` 头，调用结束即释放。签发方式二选一：

1. **TokenRequest API**（本目录的 `token-helper.sh`）：airlock 以 `airlock-token-issuer` 身份运行 `kubectl create token`。这个身份只能为 `k8s-ro` 和 `k8s-rw` 两个账号签发 Token。在 `secrets.exec` 中配置该脚本：

   ```yaml
   secrets:
     exec:
       k8s-ro: [/opt/airlock/bin/token-helper.sh, k8s-ro, 10m]
       k8s-rw: [/opt/airlock/bin/token-helper.sh, k8s-rw, 5m]
   ```

2. **Vault Kubernetes Secrets Engine**：在 Vault 中为两个账号各建一个角色，规则改用 `secretRef: vault:kubernetes/creds/k8s-ro#service_account_token`。Vault 签发的租约在调用结束后会被撤销。

部署：

```sh
kubectl apply -f deploy/kubernetes-mcp/
```

对应的 airlock 配置见 `config/gateway.k8s-mcp.example.yaml`、`servers.k8s-mcp.example.yaml`、`capabilities.k8s-mcp.example.yaml` 及其锁文件。镜像标签请固定到你审查过工具清单的版本；升级后先运行 `airlock capability sync --diff` 审查变化，确认后再 `--write`。

NetworkPolicy 只允许 airlock 访问这个服务。万一有人绕过 airlock 直接访问它，由于服务本身不带任何凭据，也无法访问集群。
