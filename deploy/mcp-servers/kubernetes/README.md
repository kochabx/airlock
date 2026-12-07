# Kubernetes MCP

用上游 Chart `oci://ghcr.io/containers/charts/kubernetes-mcp-server` 安装，只读、无状态，以明文 HTTP 监听在 `mcp-system/kubernetes-mcp:8080`，经 Gateway 暴露为 `/k8s/mcp`。前提：[Gateway](../gateway/README.md) 已就绪。

| 文件 | 作用 |
|---|---|
| [rbac.yaml](rbac.yaml) | ServiceAccount `mcp-system/k8s-ro`：集群级只读 Pod、事件、`pods/log`、命名空间列表；不含 Secret、exec、写操作 |
| [kubeconfig.yaml](kubeconfig.yaml) | 连接配置：集群内 API Server + 自动轮换的 ServiceAccount Token（tokenFile），不含用户凭据 |
| [networkpolicy.yaml](networkpolicy.yaml) | 只允许 `mcp` Gateway 的代理 Pod 访问 8080 |
| [httproute.yaml](httproute.yaml) | `/k8s/mcp` → `kubernetes-mcp:8080/mcp`，请求超时 300 秒 |
| [write-rbac.yaml](write-rbac.yaml)、[admission-policy.yaml](admission-policy.yaml) | 可选的写实例，见 [写操作](#写操作可选) |

## 安装

```bash
kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f deploy/mcp-servers/kubernetes/rbac.yaml
kubectl apply -f deploy/mcp-servers/kubernetes/networkpolicy.yaml
kubectl -n mcp-system create configmap kubernetes-mcp-connection \
  --from-file=kubeconfig=deploy/mcp-servers/kubernetes/kubeconfig.yaml \
  --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install kubernetes-mcp \
  oci://ghcr.io/containers/charts/kubernetes-mcp-server \
  --namespace mcp-system --create-namespace \
  --version "${K8S_CHART_VERSION:-0.1.3}" \
  --set-string fullnameOverride=kubernetes-mcp \
  --set-string image.version="${K8S_IMAGE_VERSION:-v0.1.3}" \
  --set replicaCount=2 \
  --set ingress.enabled=false \
  --set service.type=ClusterIP --set service.port=8080 \
  --set serviceAccount.create=false --set serviceAccount.automountToken=true --set-string serviceAccount.name=k8s-ro --set rbac.create=false \
  --set config.stateless=true --set config.read_only=true \
  --set-string config.cluster_auth_mode=kubeconfig \
  --set-string config.kubeconfig=/etc/mcp-connection/kubeconfig \
  --set-json 'config.denied_resources=[{"group":"","version":"v1","kind":"Secret"}]' \
  --set-json 'extraVolumes=[{"name":"connection","configMap":{"name":"kubernetes-mcp-connection"}},{"name":"api-ca","configMap":{"name":"kube-root-ca.crt"}}]' \
  --set-json 'extraVolumeMounts=[{"name":"connection","mountPath":"/etc/mcp-connection","readOnly":true},{"name":"api-ca","mountPath":"/etc/mcp-api-ca","readOnly":true}]' \
  --set resources.requests.cpu=100m --set resources.requests.memory=128Mi \
  --set resources.limits.cpu=500m --set resources.limits.memory=512Mi \
  --wait --timeout 5m

MCP_GATEWAY_HOST=${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local} envsubst '$MCP_GATEWAY_HOST' < deploy/mcp-servers/kubernetes/httproute.yaml | kubectl apply -f -
```

**检查点：** `kubectl -n mcp-system get pods -l app.kubernetes.io/instance=kubernetes-mcp` 全部 `Running`；`kubectl -n mcp-system get httproute kubernetes-mcp` 为 `Accepted`。

## 接入 Airlock

- upstream：`endpoint: https://$MCP_GATEWAY_HOST/k8s/mcp`，不需要 `secret`（这个 MCP 不校验入口令牌，靠 mTLS 和 NetworkPolicy）。模板见 [examples/kubernetes/upstreams.yaml](../../../examples/kubernetes/upstreams.yaml)。
- 导出规则见 [examples/kubernetes/exports.yaml](../../../examples/kubernetes/exports.yaml)：规则导出 `namespaces_list`、`pods_list`、`pods_list_in_namespace`、`pods_get`、`events_list`，另用显式 `tools:` 声明 `k8s.pods_log`。
- **命名空间**：RBAC 是集群级只读，规则不锁命名空间。`scope: namespace` 仍按账户授权过滤：授权为 `*`（或不设）可看全部；只授权部分命名空间的账户只能查那些，也不能调用不带命名空间的 `pods_list`、`namespaces_list`。要把某个工具固定在一个命名空间，在规则上加 `paramLocks: {namespace: <名称>}`，并把 RBAC 收窄为对应的 Role。

**让 Agent 选对日志工具。** 规则导出的工具沿用上游描述、不能改写，所以 `k8s.pods_log` 用显式声明，自带 `description` 和 `inputSchema`（与规则同名时显式声明优先）：

| 需求 | 工具 |
|---|---|
| 现存 Pod 的最新日志、报错、启动输出 | `k8s.pods_log`（等同 `kubectl logs`） |
| 容器重启过，看上次退出前的日志 | `k8s.pods_log`，`previous=true` |
| Pod 已删除、按时间或关键字查历史、跨节点 | `acorn.search_content`（[Acorn](../acorn/README.md)） |

`aliases` 和 `keywords` 只在 `agent.discovery.mode: search` 时用于中英文召回。日志内容同样经过 Airlock 的出口治理（脱敏、注入检测、`maxLines` 截断）。

## 写操作（可选）

**Airlock 仍是同一个**，写操作在它上面多配一个 upstream；要另装的是一个 **Kubernetes MCP Server 实例**（例如 Release `kubernetes-mcp-rw`）：

| | 只读实例（上面已装） | 写实例 |
|---|---|---|
| ServiceAccount | `mcp-system:k8s-ro`（集群级只读） | `mcp-system:k8s-rw`（[write-rbac.yaml](write-rbac.yaml) 的最小写权限） |
| MCP 配置 | `config.read_only=true` | `config.read_only=false` |
| Airlock upstream | `k8s` | `k8s-write`（单独的 Gateway 路径和 HTTPRoute） |
| 工具 | 规则导出，Agent 直接调用 | 显式声明，`approval: true`，要人工审批（[snippets/k8s-write.yaml](../../../examples/snippets/k8s-write.yaml)） |

不在只读实例上直接打开写权限，原因是 MCP Server 的身份是整个进程共用的：一旦它的 ServiceAccount 能写，经它调用的所有工具都带着写权限。分成两个实例后，读请求永远走只读身份；写请求只能走 `k8s-write`，并且每次都要经过 Airlock 的审批，最后还有准入策略兜底。

- [write-rbac.yaml](write-rbac.yaml)：伸缩用的最小 Role 和 RoleBinding，不允许创建 Pod。
- [admission-policy.yaml](admission-policy.yaml)：上游 Chart **不包含**它，由管理员单独安装，由 API Server 执行：

  ```bash
  # Kubernetes 1.30+，只在启用写权限前由管理员执行。
  kubectl apply -f deploy/mcp-servers/kubernetes/admission-policy.yaml
  ```

  - 只匹配 `system:serviceaccount:mcp-system:k8s-rw`。
  - 限制副本数，以及直接创建 Pod 时的部分安全字段；只是局部限制，不是完整的 Pod 安全策略。
  - 改身份、权限范围或命名空间时，要重新审查这些规则。日常使用的 MCP 身份无权修改准入策略。
