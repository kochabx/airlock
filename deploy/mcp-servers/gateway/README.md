# MCP Gateway（Envoy Gateway + mTLS）

所有 MCP 共用的入口：终止 TLS，只放行持有 Airlock 客户端证书的连接，再按路径转发到各 MCP。命令在仓库根目录执行，默认使用同集群配置（`ENVOY_GATEWAY_VERSION=v1.10.0`、`MCP_GATEWAY_CLASS=envoy-mcp`、`MCP_GATEWAY_HOST=mcp.mcp-gateway.svc.cluster.local`），可直接复制执行；Airlock 在集群外时先 `export MCP_GATEWAY_HOST=<对外域名>`。

| 文件 | 作用 |
|---|---|
| [envoy-gateway.yaml](envoy-gateway.yaml) | EnvoyProxy（2 副本、PDB、固定 Service 名 `mcp-gateway`）和专用 GatewayClass `envoy-mcp` |
| [certs.sh](certs.sh) | 签发、续期 Gateway 证书和 Airlock 客户端证书，创建对应 Secret/ConfigMap |
| [gateway.yaml](gateway.yaml) | `mcp-gateway` 命名空间、`mcp` Gateway（443、mTLS）、ExternalName Service `mcp` |

各 MCP 的 HTTPRoute 放在各自目录里。

## 1. 安装 Envoy Gateway

Envoy Gateway 的控制器（`envoy-gateway-system/envoy-gateway`）监听 Gateway 资源，为每个 Gateway 创建 Envoy 代理 Pod；真正终止 mTLS、转发流量的是这些代理 Pod。

k3s 自带的 Traefik 3.7 不支持 Gateway 的客户端证书校验（3.8 起才支持），不要用它。

**先看集群里有没有 Gateway API CRD**（k3s、部分托管集群会预装）：

```bash
kubectl get crd gateways.gateway.networking.k8s.io \
  -o go-template='{{ index .metadata.annotations "gateway.networking.k8s.io/bundle-version" }}{{ "\n" }}'
```

**没有（报 `NotFound`）**：Chart 一并安装 Gateway API 和 Envoy Gateway 的 CRD。

```bash
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm \
  --version "${ENVOY_GATEWAY_VERSION:-v1.10.0}" \
  --namespace envoy-gateway-system --create-namespace \
  --wait --timeout 5m
```

**已有（须 v1.6 及以上，例如 `v1.6.3`）**：它们归别的组件管理，只装 Envoy Gateway 自己的 CRD，主 Chart 关掉 `crds.enabled`（若漏加 `--set crds.enabled=false` 会报 `conflicts with "kubectl-client-side-apply"` 冲突）。先 `helm pull` 再渲染本地包：Helm v4 直接 `helm template oci://…` 会把 `Pulled:`/`Digest:` 打到标准输出，混进 YAML 导致 `apiVersion not set`：

```bash
EG_CRDS_DIR=$(mktemp -d)
helm pull oci://docker.io/envoyproxy/gateway-crds-helm \
  --version "${ENVOY_GATEWAY_VERSION:-v1.10.0}" -d "$EG_CRDS_DIR" >/dev/null
helm template eg-crds "$EG_CRDS_DIR"/gateway-crds-helm-*.tgz \
  --set crds.gatewayAPI.enabled=false \
  --set crds.envoyGateway.enabled=true \
  | kubectl apply --server-side -f -
rm -rf "$EG_CRDS_DIR"
```

```bash
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm \
  --version "${ENVOY_GATEWAY_VERSION:-v1.10.0}" \
  --namespace envoy-gateway-system --create-namespace \
  --set crds.enabled=false \
  --wait --timeout 5m
```

**已有但低于 v1.6**：`Gateway.spec.tls.frontend` 从 v1.6 起才支持，需要先强制覆盖升级 Gateway API CRD，再安装主 Chart：

```bash
EG_CRDS_DIR=$(mktemp -d)
helm pull oci://docker.io/envoyproxy/gateway-crds-helm \
  --version "${ENVOY_GATEWAY_VERSION:-v1.10.0}" -d "$EG_CRDS_DIR" >/dev/null
helm template eg-crds "$EG_CRDS_DIR"/gateway-crds-helm-*.tgz \
  --set crds.gatewayAPI.enabled=true \
  --set crds.envoyGateway.enabled=true \
  | kubectl apply --server-side --force-conflicts -f -
rm -rf "$EG_CRDS_DIR"
```

```bash
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm \
  --version "${ENVOY_GATEWAY_VERSION:-v1.10.0}" \
  --namespace envoy-gateway-system --create-namespace \
  --set crds.enabled=false \
  --wait --timeout 5m
```

**创建 MCP 专用的 GatewayClass**，不影响集群里其他 Gateway：

```bash
kubectl apply -f deploy/mcp-servers/gateway/envoy-gateway.yaml
kubectl wait gatewayclass/envoy-mcp --for=condition=Accepted --timeout=2m
```

代理 Service 默认是 `ClusterIP`，只在集群内可达。Airlock 在集群外（[部署方式](../../../docs/deployment.md) B、C）时，把 EnvoyProxy 的 `envoyService.type` 改成 `LoadBalancer`，加内网 LB 注解（EKS：`service.beta.kubernetes.io/aws-load-balancer-scheme: internal`），用 `loadBalancerSourceRanges` 只放行 Airlock 的出口 IP，见 [Gateway 对集群外暴露](../../../docs/deployment.md#gateway-对集群外暴露)。

**检查点：** `gatewayclass/envoy-mcp` 为 `Accepted`。若报 `InvalidParameters`（`no matches for kind "EnvoyProxy"`），说明控制器启动时 Envoy Gateway CRD 还没装上：补装 CRD 后 `kubectl -n envoy-gateway-system rollout restart deploy/envoy-gateway`。

## 2. 签发证书

| 证书 | 存放位置 | 用途 |
|---|---|---|
| Gateway 服务端证书 | Secret `mcp-gateway/mcp-gateway-tls` | SAN 为 `$MCP_GATEWAY_HOST`，Airlock 用 `ca.crt` 校验它 |
| Airlock 客户端 CA | ConfigMap `mcp-gateway/airlock-client-ca`（键 `ca.crt`） | Gateway 用它校验调用方 |
| Airlock 客户端证书 | Secret `airlock/airlock-mcp-client` | `CN=airlock`、用途 `clientAuth`，挂载到 `/etc/airlock-client/` |
| 信任包 | Secret `airlock/airlock-trust` | `ca.crt`，含签发 Gateway 证书的 CA，挂载到 `/etc/airlock-trust/` |

- `certs.sh` 在 `/etc/airlock/certs`（`CERT_DIR`）中工作，私钥只存在这里，不输出到终端。
- 运行前确保 `ca.crt` 里已有 Redis、PostgreSQL 等 CA；脚本只追加，不删除。
- 后两行的 `airlock` 命名空间用 `AIRLOCK_NAMESPACE` 改。Airlock 在另一个集群时用 `AIRLOCK_CONTEXT` 指定上下文；在集群外主机时设 `AIRLOCK_NAMESPACE=none`，再用 `certs.sh export` 导出（见 [部署方式](../../../docs/deployment.md)）。

**没有内部 CA**：一条命令完成。

```bash
deploy/mcp-servers/gateway/certs.sh all
```

如果想要长期不更换（直接签发 10 年有效期，已签发过也可重签覆盖）：

```bash
RENEW=1 CERT_DAYS=3650 CLIENT_DAYS=3650 deploy/mcp-servers/gateway/certs.sh all
```

依次执行：

1. `request`：生成 Gateway 私钥和 CSR，SAN 为 `$MCP_GATEWAY_HOST`。
2. `sign`：首次运行时创建本地 CA `mcp-ca`（10 年）并追加到 `ca.crt`，签发 Gateway 证书（默认 365 天，`CERT_DAYS`）。
3. `client`：创建专用客户端 CA `client-ca`，签发 Airlock 客户端证书（默认 90 天，`CLIENT_DAYS`；需要长期不更换时可传 `CERT_DAYS=3650 CLIENT_DAYS=3650`）。
4. `apply`：校验证书链、用途和 SAN，创建 Secret 和 ConfigMap。

**用内部 CA 签 Gateway 证书**：

1. `deploy/mcp-servers/gateway/certs.sh request`，把 `mcp-gateway.csr` 交给证书管理员申请 TLS 服务端证书。
2. 签回的 PEM 链存为 `mcp-gateway.crt`（服务端证书在前，后跟中间证书），签发 CA 的公共证书合并进 `ca.crt`。
3. 依次执行 `certs.sh client`、`certs.sh apply`。

> 客户端证书始终由脚本的专用 CA 签发。Gateway API 不能按证书 CN 过滤，所以这个 CA 必须只给 Airlock 签证书，不要用企业通用 CA 代替。

**检查点：** `deploy/mcp-servers/gateway/certs.sh status` 显示各证书的主题、SAN、到期时间符合预期。

## 3. 安装 Gateway

```bash
MCP_GATEWAY_CLASS=${MCP_GATEWAY_CLASS:-envoy-mcp} \
MCP_GATEWAY_HOST=${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local} \
envsubst '$MCP_GATEWAY_CLASS $MCP_GATEWAY_HOST' < deploy/mcp-servers/gateway/gateway.yaml | kubectl apply -f -
kubectl -n mcp-gateway wait gateway/mcp --for=condition=Programmed --timeout=5m
```

[gateway.yaml](gateway.yaml) 创建：

- 443 端口的 HTTPS listener，使用 `mcp-gateway-tls`。
- `spec.tls.frontend` 用 `airlock-client-ca` 校验客户端证书，模式 `AllowValidOnly`：没有合法证书的连接在握手阶段就被拒绝。
- 只接受 `mcp-system` 和 `acorn` 命名空间的 HTTPRoute。
- ExternalName Service `mcp` → 固定名字的代理 Service：同集群的 Airlock 直接用 `mcp.mcp-gateway.svc.cluster.local`，不用配 DNS。

`MCP_GATEWAY_HOST` 用其他域名时，查出 Gateway 地址，在内部 DNS（或 CoreDNS 自定义区域）里把域名解析过去：

```bash
kubectl -n mcp-gateway get gateway mcp -o jsonpath='{.status.addresses[*].value}'
```

**检查点：**

```bash
kubectl -n mcp-gateway describe gateway mcp
kubectl -n envoy-gateway-system get pods -l gateway.envoyproxy.io/owning-gateway-name=mcp
```

- Gateway `Programmed` 为 `True`，listener 的 `ResolvedRefs` 为 `True`。报 `InvalidCACertificateRef` 说明 `airlock-client-ca` 不存在，先执行 `certs.sh apply`。
- 有 2 个代理 Pod 在运行。

## 4. 证书维护

- **查看**：`certs.sh status`。
- **续期**：重新执行 `certs.sh all`。30 天内到期、或 SAN 与 `$MCP_GATEWAY_HOST` 不符的证书沿用原私钥重签，其余跳过；`RENEW=1` 强制重签。内部 CA 签发的 Gateway 证书：替换 `mcp-gateway.crt` 后执行 `certs.sh apply`。
- **生效**：Envoy Gateway 监听 Secret 变化自动加载新服务端证书；Airlock 每次新握手重新读取客户端证书，Secret 同步到挂载卷（约一分钟）后生效，都不用重启。
- **换客户端 CA**：先把新旧两个 CA 都放进 `airlock-client-ca`，换完 Airlock 证书后再删旧 CA。
