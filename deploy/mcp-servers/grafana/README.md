# Grafana MCP

通过 Grafana 只读查询 Prometheus 指标。用 [Grafana 项目推荐的 Chart](https://github.com/grafana/mcp-grafana#installation)（`grafana-community/grafana-mcp` 0.41.0，镜像 2.5.0）安装，以明文 HTTP 监听在 `mcp-system/grafana-mcp:8000`，经 Gateway 暴露为 `/grafana/mcp`。前提：[Gateway](../gateway/README.md) 已就绪。

| 文件 | 作用 |
|---|---|
| [values.yaml](values.yaml) | 开启入口 Bearer 认证（`serverAuth`），只启用只读的 datasource 和 prometheus 工具 |
| [networkpolicy.yaml](networkpolicy.yaml) | 只允许 `mcp` Gateway 的代理 Pod 访问 8000 |
| [httproute.yaml](httproute.yaml) | `/grafana/mcp` → `grafana-mcp:8000/mcp`，请求超时 300 秒 |

## 安装

先在 `mcp-system` 中准备 Secret `grafana-mcp-backend`，把 Grafana Viewer 服务账户的令牌放在 `token` 键下。在 Grafana「Administration → Users and access → Service accounts」新建角色为 **Viewer** 的服务账户（如 `mcp-viewer`），生成令牌后写入（令牌只在终端输入，不要写进文件或命令历史）：

```bash
kubectl create namespace mcp-system --dry-run=client -o yaml | kubectl apply -f -
read -rs GRAFANA_SA_TOKEN
kubectl -n mcp-system create secret generic grafana-mcp-backend \
  --from-literal=token="$GRAFANA_SA_TOKEN" --dry-run=client -o yaml | kubectl apply -f -
unset GRAFANA_SA_TOKEN
```

没有这个 Secret 时 Grafana MCP 仍能启动（`optional: true`），工具列表正常，但调用会因无权访问 Grafana 而失败。同集群的 kube-prometheus-stack 可用 `GRAFANA_URL=http://monitoring-grafana.monitoring.svc.cluster.local`。

```bash
kubectl apply -f deploy/mcp-servers/grafana/networkpolicy.yaml
helm upgrade --install grafana-mcp grafana-mcp \
  --repo https://grafana-community.github.io/helm-charts --version 0.41.0 \
  --namespace mcp-system --create-namespace \
  --values deploy/mcp-servers/grafana/values.yaml \
  --set-string grafana.url="${GRAFANA_URL:?设置 Grafana 实例地址}" \
  --set-string "allowedHosts.extra[0]=${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local}" \
  --wait --timeout 5m
MCP_GATEWAY_HOST=${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local} envsubst '$MCP_GATEWAY_HOST' < deploy/mcp-servers/grafana/httproute.yaml | kubectl apply -f -
```

Grafana MCP 只接受 `--allowed-hosts` 里的 `Host` 头。经 Gateway 转发的请求 `Host` 是 `$MCP_GATEWAY_HOST`，所以要加进 `allowedHosts.extra`，否则返回 `403`。values 键名对应 Chart 0.41.0：Pod 级用 `securityContext`、容器级用 `containerSecurityContext`（写成 `podSecurityContext` 会被 schema 拒绝）。

**检查点：** `kubectl -n mcp-system rollout status deployment/grafana-mcp` 成功；`kubectl -n mcp-system get httproute grafana-mcp` 为 `Accepted`；Secret `grafana-mcp` 里有 `server-token`。

## 入口令牌（`GRAFANA_MCP_TOKEN`）

Grafana MCP 的入口令牌**不用手工创建**。values 里 `serverAuth.token: ""`（留空）时，Chart 安装时随机生成一个 40 位令牌，写进 Secret `mcp-system/grafana-mcp` 的 `server-token` 键，并以 `MCP_GRAFANA_SERVER_TOKEN` 注入容器；之后 `helm upgrade` 会沿用已有值，不会变。Airlock 调用时带 `Authorization: Bearer <server-token>`，这个值就是 Airlock 侧的 `GRAFANA_MCP_TOKEN`。

确认令牌已生成（只列键名）：

```bash
kubectl -n mcp-system get secret grafana-mcp -o go-template='{{range $k, $v := .data}}{{$k}}{{"\n"}}{{end}}'
```

- 要用自己的令牌：先 `openssl rand -hex 32` 生成，放进自建 Secret，安装时加 `--set serverAuth.tokenSecret.name=<名字> --set serverAuth.tokenSecret.key=<键>`，Airlock 侧取这个值。此时 Chart 不再创建 `grafana-mcp` Secret，后续命令里的 Secret 名和键要相应替换。
- 轮换：`kubectl -n mcp-system delete secret grafana-mcp` 后重新执行上面的 `helm upgrade`，再按下文把新值同步给 Airlock 并重启 Airlock。
- 不要把 `serverAuth.token` 设成 `null`，也不要在 `env.GRAFANA_FORWARD_HEADERS` 里加 `Authorization`：两者都会关掉入口认证，Chart 也不会生成 `server-token`。
- 别和 `grafana-mcp-backend` 混淆：那是 MCP 访问 Grafana 用的服务账户令牌（方向相反），不是 `GRAFANA_MCP_TOKEN`。

## 接入 Airlock

- upstream：`endpoint: https://$MCP_GATEWAY_HOST/grafana/mcp`，`secretRef: "env:GRAFANA_MCP_TOKEN"`。模板见 [examples/kubernetes/upstreams.yaml](../../../examples/kubernetes/upstreams.yaml)。
- `GRAFANA_MCP_TOKEN` 取自 Chart 创建的 Secret `grafana-mcp` 的 `server-token`，用 `kubectl patch` 追加进 `airlock-runtime`（命令见 [Bearer 令牌](../README.md#bearer-令牌)）。主机部署时写进 `airlock.env`，见 [airlock-host](../../airlock-host/README.md)。
- 导出规则：`list_datasources`、`query_prometheus`（PromQL 规范化），见 [examples/kubernetes/exports.yaml](../../../examples/kubernetes/exports.yaml)。PromQL 校验不提供租户隔离，数据范围由 Grafana 服务账户和 Prometheus 后端保证。
- `grafana-mcp-backend` 是 MCP 访问 Grafana 用的，不要写进 Airlock。
