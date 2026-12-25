# 部署 Kubernetes MCP 和 Grafana MCP

安装会部署 Envoy Gateway、签发 mTLS 证书、安装两个 MCP Server 并检查路由。Airlock 本身随后按 [Kubernetes 部署](../README.md#4-写入凭据并安装-airlock) 或 [主机部署](../../host/README.md) 安装。

## 准备

- 在有 Bash、Helm 3.10+ 或 Helm 4、kubectl、OpenSSL、envsubst、curl、base64 的部署机上进入仓库根目录。
- 准备可访问的 Kubernetes 集群，CNI 需支持 NetworkPolicy，当前 kubeconfig 用户需能创建 CRD、RBAC、命名空间及工作负载。集群要能拉取 Docker Hub、GHCR 和 Quay.io 镜像。Envoy Gateway 1.10 的 Kubernetes 版本范围见 [上游兼容矩阵](https://gateway.envoyproxy.io/news/releases/matrix/)。
- 准备 Grafana 地址（MCP Pod 可访问）、已配置的 Prometheus 数据源，以及 Grafana Viewer 服务账户的令牌。
- 安装使用 `envoy-gateway-system/eg` 这个 Helm release。如目标集群已经使用其他名称或命名空间部署 Envoy Gateway，先由集群管理员确认应复用的控制器和 CRD。

## 安装

复制以下整段到同一个 Bash 会话。根据提示输入目标 context、Grafana URL 和 Viewer 令牌。已在 Airlock 部署指南设置过的参数会沿用。

```bash
if [[ -z ${EXPECTED_CONTEXT:-} ]]; then
  kubectl config get-contexts
  current_context=$(kubectl config current-context)
  read -rp "目标 Kubernetes context（NAME）[$current_context]，回车使用默认值: " EXPECTED_CONTEXT
  EXPECTED_CONTEXT=${EXPECTED_CONTEXT:-$current_context}
fi
export EXPECTED_CONTEXT
export CERT_DIR="${CERT_DIR:-$PWD/.local/mcp/$EXPECTED_CONTEXT/certs}"
export MCP_GATEWAY_HOST="${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}"
printf '部署目标：%s\n' "$EXPECTED_CONTEXT"
(
  DEPLOY_ROOT="$PWD/deploy" REPO_ROOT="$PWD"
  source deploy/lib/common.sh
  source deploy/mcp/registry.sh
  source deploy/kubernetes/gateway.sh
  mcp_load_all
  require_tools kubectl helm openssl envsubst
  select_context "$EXPECTED_CONTEXT"
  kubectl get nodes
  install_gateway
  mcp_call kubernetes prompt
  mcp_call grafana prompt
  mcp_call kubernetes k8s_install
  mcp_call grafana k8s_install
)
```

默认使用 Envoy Gateway `v1.10.0`、Kubernetes MCP Chart `0.1.3` 和 Grafana MCP Chart `0.41.0`。集群没有 Gateway API CRD 时一并安装。已有兼容 CRD 时保留它们的管理权，只应用 Envoy Gateway CRD。若提示已有 CRD 缺少字段，需要先按所属平台的流程升级。Gateway API CRD 的安装方式见 [Envoy Gateway Helm 文档](https://gateway.envoyproxy.io/v1.10/install/install-helm/#installing-crds-separately)。

重复执行时沿用原 `CERT_DIR`。它保存签发私钥，请和部署凭据一起持久保存。集群外主机沿用 [主机部署指南](../../host/README.md#1-从部署机安装下游) 提供的域名、证书目录和命名空间设置。

## 验收

安装结束时两条 HTTPRoute 的 `Accepted` 和 `ResolvedRefs` 均应为 `True`。再从部署机通过端口转发验证真实 MCP 握手。以下命令使用原 Gateway 主机名做 SNI 和证书校验，端口转发只绑定回环地址。

在另一个终端启动转发，确认它指向同一个 Kubernetes context：

```bash
kubectl -n envoy-gateway-system port-forward svc/mcp-gateway 18443:443
```

在安装使用的 Bash 会话中执行：

```bash
(
  set -euo pipefail
  test "$(kubectl config current-context)" = "$EXPECTED_CONTEXT"
  request='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"airlock-deploy-check","version":"1"}}}'
  opts=(--silent --show-error --max-time 15 --noproxy '*' --connect-to "$MCP_GATEWAY_HOST:443:127.0.0.1:18443"
        --cacert "$CERT_DIR/ca.crt" -H 'Accept: application/json, text/event-stream'
        -H 'Content-Type: application/json' --data "$request")
  client=(--cert "$CERT_DIR/airlock-client.crt" --key "$CERT_DIR/airlock-client.key")
  k8s_url="https://$MCP_GATEWAY_HOST/k8s/mcp"
  grafana_url="https://$MCP_GATEWAY_HOST/grafana/mcp"

  body=$(curl --fail "${opts[@]}" "${client[@]}" "$k8s_url")
  [[ "$body" == *'"protocolVersion"'* ]]
  token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}' | base64 -d)
  test -n "$token"
  body=$(printf 'Authorization: Bearer %s\n' "$token" |
    curl --fail "${opts[@]}" "${client[@]}" -H @- "$grafana_url")
  [[ "$body" == *'"protocolVersion"'* ]]
  unset token

  # Two successful requests above establish that the endpoint is reachable.
  rc=0
  status=$(curl "${opts[@]}" --output /dev/null --write-out '%{http_code}' "$k8s_url") || rc=$?
  if [[ "$status" != 000 || ! "$rc" =~ ^(35|52|56)$ ]]; then
    printf '未确认 Gateway 拒绝无证书请求（HTTP %s，curl %s）。\n' "$status" "$rc" >&2
    exit 1
  fi
  printf 'Kubernetes MCP 和 Grafana MCP 握手通过，未带客户端证书的连接被拒绝。\n'
)
```

验收完成后用 Ctrl+C 停止端口转发。Grafana MCP 的 `initialize` 验证入口令牌和 MCP 会话，后端数据源权限在 Airlock 上线验收时用实际 PromQL 查询验证。

## 接入 Airlock

继续执行对应 Airlock 部署指南。Kubernetes 部署会把 Grafana MCP 自动生成的入口令牌写入 `airlock-runtime`。主机部署会把它和 mTLS 客户端证书一起安全传输。Airlock 的运行时配置引用该令牌，Grafana 后端服务账户令牌留在 MCP 所在集群。

安装细节和排查入口见 [Gateway](gateway/README.md)、[Kubernetes MCP](kubernetes/README.md) 和 [Grafana MCP](grafana/README.md)。

### Bearer 令牌

已有 Kubernetes Airlock 实例在轮换 Grafana MCP 入口令牌时，用以下命令只更新对应键，再滚动重启。先确认当前 kubeconfig 指向该实例所在集群。

```bash
(
  set -euo pipefail
  token=$(kubectl -n mcp-system get secret grafana-mcp -o jsonpath='{.data.server-token}')
  test -n "$token"
  printf '{"data":{"GRAFANA_MCP_TOKEN":"%s"}}' "$token" |
    kubectl -n airlock patch secret airlock-runtime --type merge --patch-file=/dev/stdin
  kubectl -n airlock rollout restart deployment/airlock
  kubectl -n airlock rollout status deployment/airlock --timeout=5m
)
```
