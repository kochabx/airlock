# Airlock 部署

从仓库根目录执行对应指南里的命令。部署参数按提示输入，示例配置统一放在 [examples/](../examples/README.md)。

| 场景 | 部署指南 |
|---|---|
| 两个 Airlock 副本，带 PostgreSQL、Redis、mTLS 及只读 Kubernetes 和 Grafana MCP | [Kubernetes 生产部署](airlock-k8s/README.md) |
| 集群外 Linux 主机，Docker Compose + Caddy 自动签发 Web 证书 | [主机部署](airlock-host/README.md) |

[存储与备份](airlock-deps/README.md) · [MCP Server 与 Gateway 部署](airlock-k8s/mcp-servers/README.md) · [OIDC 控制台配置](../examples/README.md#oidc-控制台登录)

Kubernetes 整套安装可直接运行 [一键部署脚本](airlock-k8s/install.sh)。操作前先核对 [前置条件](airlock-k8s/README.md#一键安装)。

## HTTPS 入口

默认 Helm 安装通过 ClusterIP 服务提供集群内的 MCP，管理控制台通过端口转发访问。跨网络服务使用独立的 Agent 和控制台入口，代理在入口终止 Web TLS。证书由站点 PKI 或签发服务提供。以下命令适用于已经有 Ingress Controller、为 Agent 域名配置了 DNS，并已经部署 Airlock 的集群。它复用当前 Helm values。

```bash
read -rp 'IngressClass: ' INGRESS_CLASS
read -rp 'Ingress Controller 命名空间: ' INGRESS_NAMESPACE
read -rp '原 Agent 命名空间: ' AGENT_NAMESPACE
read -rp 'Agent HTTPS 域名: ' AGENT_HOST
read -rp 'Web TLS 证书链 PEM 路径: ' AGENT_TLS_CERT
read -rp 'Web TLS 私钥 PEM 路径: ' AGENT_TLS_KEY
kubectl get ingressclass "$INGRESS_CLASS"
kubectl get namespace "$INGRESS_NAMESPACE" "$AGENT_NAMESPACE"
kubectl -n airlock create secret tls airlock-tls --cert="$AGENT_TLS_CERT" --key="$AGENT_TLS_KEY" \
  --dry-run=client -o yaml | kubectl apply -f -
helm upgrade airlock ./charts -n airlock --reuse-values \
  --set ingress.enabled=true \
  --set-string ingress.className="$INGRESS_CLASS" \
  --set-string ingress.host="$AGENT_HOST" \
  --set-string ingress.tlsSecret=airlock-tls \
  --set-string "networkPolicy.ingressNamespaces={$AGENT_NAMESPACE,$INGRESS_NAMESPACE}" \
  --wait --timeout 5m
curl -sS -o /dev/null -w '%{http_code}\n' "https://$AGENT_HOST/mcp"
```

未携带凭据的请求应被拒绝。Chart Ingress 提供 `/mcp`、OAuth 发现与授权路径，以及可选协议路径。后续执行部署指南的 Helm 命令时，带上同样的 Ingress 和 NetworkPolicy 参数。控制台如需独立代理，只允许办公网或 VPN，放行 `/events` 的 SSE，关闭流式缓冲并使用大于 25 秒的读取超时。配置 [trustedProxies](../docs/configuration.md) 时只信任实际入口代理的来源网段，并按站点配置将更改带入后续 Helm 升级。

## Gateway 对集群外暴露

Gateway 代理 Service 为 `envoy-gateway-system/mcp-gateway`。按云平台配置 [EnvoyProxy 清单](airlock-k8s/mcp-servers/gateway/envoy-gateway.yaml)，使用内网 LoadBalancer 并通过 `loadBalancerSourceRanges` 或防火墙只允许 Airlock 的出口地址。部署或更新该清单后查询 Service 地址，将内部 DNS 指向它。若平台使用 NodePort，Airlock 上游 URL 还需带上对应端口。

```bash
kubectl -n envoy-gateway-system get svc mcp-gateway -o wide
```

## 容器型 MCP 与 Runner

Helm 部署时在安装命令追加 `--set runner.enabled=true`。Chart 自动创建 Runner 身份和 token，给网关注入 Runner 地址；GitOps 可通过 `runner.existingSecret` 引用已有且含 `token` 键的 Secret。主机部署的 Runner 启用命令见 [主机部署](airlock-host/README.md#可选启用-runner)。
