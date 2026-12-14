# 部署方式

Airlock 有三种部署位置。三种方式下，MCP Server 都留在被管集群里，统一放在 mTLS Gateway 后面（[deploy/mcp-servers](../deploy/mcp-servers/README.md)）。不同的只是 Airlock 本身跑在哪里、Web 入口由谁提供，以及 Airlock 那一侧的证书放在哪里。

```
                       ┌──────────── 被管集群 ────────────┐
用户 / Agent ──HTTPS──▶ 入口 ──▶ Airlock ──mTLS──▶ │ Gateway ──▶ k8s / grafana / acorn MCP │
                (Web 证书)          (客户端证书)  └──────────────────────────────────┘
```

| | A. 同集群、独立命名空间 | B. 集群外主机 + Caddy | C. 独立管理集群 |
|---|---|---|---|
| Airlock 在哪 | 被管集群的 `airlock` 命名空间（Helm） | 一台独立主机（[deploy/airlock-host](../deploy/airlock-host/README.md)，docker compose） | 另一个只跑 Airlock 的集群（Helm） |
| Web 入口和证书 | 集群的 Ingress / Gateway（如 Traefik） | Caddy 自动申请和续期 | 管理集群的 Ingress |
| 存储 | PostgreSQL + Redis，可多副本（外部，或 Chart 内置开关，见 [依赖](../deploy/airlock-deps/README.md)） | SQLite，单实例，无需额外依赖 | 同 A |
| 怎么访问 Gateway | 集群内地址 `mcp.mcp-gateway.svc.cluster.local` | Gateway 的对外地址（内网 LB / NodePort） | Gateway 的对外地址 |
| `certs.sh` 参数 | 默认（`AIRLOCK_NAMESPACE=airlock`） | `AIRLOCK_NAMESPACE=none`，再执行 `certs.sh export` | `AIRLOCK_CONTEXT=<管理集群上下文>` |
| 集群管理员能否绕过 Airlock | 能：可以读 Airlock 的 Secret、改 ConfigMap | 不能，除非同时有这台主机的权限 | 只有管理集群的管理员能 |
| 被管集群出故障时 | Airlock 跟着不可用 | 不受影响 | 不受影响 |
| 适合 | 验收、单集群、集群管理员就是审批人 | 单集群生产、集群管理员和审批人分离 | 多集群生产 |

## 三种方式都要做的

1. **签发证书**：运行 [certs.sh](../deploy/mcp-servers/gateway/certs.sh)，安装 Gateway 和路由（[Gateway README](../deploy/mcp-servers/gateway/README.md)）。Gateway 的服务端证书和 Airlock 的客户端证书都是内部 CA 签发的 mTLS 证书，**和给用户访问的 Web 证书没有关系**，不会放进 Ingress 或 Caddy。
2. **配置访问 MCP 的 TLS**：在 `airlock.yaml` 的 `tls` 里写上 `caFile`、`certFile`、`keyFile`，所有 `https://` 上游默认都用这套证书走 mTLS。个别上游自己写了证书文件时，以上游为准。Airlock 自己只监听明文 HTTP，`tls` 与 Web 的 HTTPS 无关。
3. **配置 `trustedProxies`**：填入入口代理的地址，登录限流才能按真实客户端 IP 计算。
4. **隔离控制台**：控制台（`adminListen`）只开放给办公网或 VPN；Agent 入口只开放 `/mcp`。
5. **让控制台的事件流直通**：控制台侧栏的待办徽标靠 `GET /events`（Server-Sent Events 长连接）实时更新，**没有轮询兜底**。控制台前面的代理不能缓冲 `text/event-stream` 响应，读超时要大于 25 秒（Airlock 每 25 秒发一次心跳）。Airlock 会带上 `X-Accel-Buffering: no`，ingress-nginx 默认设置（读超时 60 秒）即可；Caddy 见 [airlock-host 的 Caddyfile](../deploy/airlock-host/Caddyfile)。事件流被挡住时，徽标只在打开页面和切回标签页时更新，浏览器控制台会出现 `pending badge stream disconnected` 警告。

## A. 同集群、独立命名空间

按 [生产快速部署](../examples/kubernetes/README.md) 用 Helm 安装到 `airlock` 命名空间。不要和业务应用放在同一个命名空间：这个命名空间的 Secret 和 ConfigMap 就是 Airlock 的密钥和权限配置，RBAC 只授权给审批负责人。

- **入口**：在集群的 Ingress 或 Gateway 上终止 Web TLS，`/mcp` 指向 Service 的 8080 端口，控制台指向 8081 端口。`trustedProxies` 填入口控制器 Pod 的网段。没有 Ingress 时，集群内的 Agent 直接访问 Service 的 8080 端口（明文，由 NetworkPolicy 限制来源）。
- **存储**：用外部 PostgreSQL 和 Redis，或者打开 Chart 的 `postgresql.enabled` / `redis.enabled` 安装内置的一套（官方镜像，只允许 TLS 连接，只有 Airlock 能访问），见 [Airlock 依赖](../deploy/airlock-deps/README.md)。使用外部数据库时，给 Airlock 单独建库和账户，不和业务共用。

## B. 集群外主机 + Caddy

按 [deploy/airlock-host](../deploy/airlock-host/README.md) 部署。

- **Airlock**：只监听 `127.0.0.1`，由 Caddy 提供 Web 证书。
- **Gateway**：需要对这台主机暴露一个内网地址，并只允许这台主机的 IP 访问。
- **证书**：
  - `AIRLOCK_NAMESPACE=none certs.sh all`：只在被管集群里创建 Gateway 用的证书。
  - `certs.sh export`：导出 Airlock 用的客户端证书和信任包，再拷到主机上。

## C. 独立管理集群

在管理集群里按 A 的方式安装 Airlock，被管集群里只保留 MCP 和 Gateway。

- **证书**：

  ```bash
  EXPECTED_CONTEXT=<被管集群> AIRLOCK_CONTEXT=<管理集群> deploy/mcp-servers/gateway/certs.sh apply
  ```

  Gateway 的证书写入被管集群，Airlock 的客户端证书和信任包写入管理集群。
- **Gateway 地址**：
  - Gateway 对管理集群暴露内网地址。
  - `upstreams.yaml` 的 `endpoint` 用这个地址对应的域名 `MCP_GATEWAY_HOST`。
- **多个被管集群**：每个集群各自运行 `certs.sh`，用各自的 `CERT_DIR` 和 `MCP_GATEWAY_HOST`；在 `upstreams.yaml` 里每个集群一组上游，比如 `k8s-prod`、`k8s-staging`。

## 容器型 MCP 与 Runner

如果需要在控制台在线安装或运行 `transport: stdio` 容器型 MCP（无论单机还是多副本 HA），统一通过解耦的 `airlock runner` 执行面托管，Airlock Gateway 自身保持零宿主机 socket 挂载和零 K8s 权限：

- **K8s HA（Helm 一键启动）**：
  ```bash
  helm upgrade --install airlock ./charts -n airlock --create-namespace --set profile=ha,runner.enabled=true
  ```
  Chart 默认生成并持久化 `<release>-runner-auth` 密钥。GitOps 部署设置 `runner.existingSecret` 以引用含 `token` 键的 Secret。Chart 会部署 `airlock-runner`（`--driver=kubernetes`）与命名空间级最小 `Role`、`NetworkPolicy`，并自动向 Gateway 注入 `AIRLOCK_RUNNER_ENDPOINT` 与 `AIRLOCK_RUNNER_TOKEN`。原版社区 stdio 镜像由 `initContainer` 自动注入 `airlock stdio-bridge` 转为 Streamable HTTP，无需修改镜像。
- **非 K8s 主机（Docker Compose 一键启动）**：
  [deploy/airlock-host/compose.yaml](../deploy/airlock-host/compose.yaml) 已内置 `airlock-runner` 服务（`--driver=docker`，基于纯 Go HTTP 客户端直连 Docker/Podman socket），配置 `airlock.env` 后运行 `docker compose --env-file airlock.env up -d` 即可同时启动网关与容器执行面。

## Gateway 对集群外暴露

方式 B 和 C 都要让 Gateway 能从集群外访问：

1. **分配地址**：Gateway 的 Service 是 `envoy-gateway-system/mcp-gateway`，默认 `ClusterIP`。在 [envoy-gateway.yaml](../deploy/mcp-servers/gateway/envoy-gateway.yaml) 的 EnvoyProxy 里把 `envoyService.type` 改成 `LoadBalancer`（加云厂商的内网 LB 注解，EKS 为 `service.beta.kubernetes.io/aws-load-balancer-scheme: internal`）或 `NodePort`。在 k3s 上，如果 Traefik 已经占用了节点的 443 端口，ServiceLB 会一直显示 `<pending>`。这时可以换一个节点 IP，或者把 Gateway listener 改到其他端口（`endpoint` 里同时写上端口）。
2. **配置 DNS**：在 Airlock 所在的地方，把 `MCP_GATEWAY_HOST` 解析到这个地址。这个域名必须和 Gateway 证书的 SAN 一致。
3. **限制来源**：用 EnvoyProxy 的 `envoyService.loadBalancerSourceRanges`、防火墙、安全组，或 Gateway 数据面 Pod 的 NetworkPolicy（`ipBlock`）上，只允许 Airlock 的出口 IP 访问。即使不做这一步，mTLS 也能挡住没有客户端证书的连接；限制来源是再加一层防护。
