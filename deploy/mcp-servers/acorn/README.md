# Acorn（可选）

[Acorn](https://github.com/kochabx/acorn) 把各节点的日志文件归档到 S3，并通过 MCP 统一检索在线和已归档的文件。Agent 以 DaemonSet 扫描节点目录；Server 以 Deployment 提供 `/v1` 和 `/mcp`，明文 HTTP 监听在 `acorn/acorn-acorn:8080`，经 Gateway 暴露为 `/acorn/mcp`。前提：[Gateway](../gateway/README.md) 已就绪。

| 文件 | 作用 |
|---|---|
| [values.yaml](values.yaml) | 站点 values 模板，只覆盖与 Chart 默认值不同的键 |
| [networkpolicy.yaml](networkpolicy.yaml) | 只允许 `mcp` Gateway 的代理 Pod 访问 Server 的 8080 |
| [httproute.yaml](httproute.yaml) | `/acorn/mcp` → `acorn-acorn:8080/mcp`，请求超时 300 秒 |

**前置条件：**

- PostgreSQL 数据库和 S3 桶已创建。
- 已用与部署相同的数据库配置执行过 `acorn -c config.local.yaml admin migrate`，见 [Acorn Chart 说明](https://github.com/kochabx/acorn/tree/main/charts)。

## 安装

**1. 检出审核过的 Chart。** Chart 没有发布到 Helm 仓库：

```bash
git clone https://github.com/kochabx/acorn.git .local/acorn
git -C .local/acorn checkout "${ACORN_GIT_REF:?设置审核过的 Acorn 提交}"
```

**2. 创建凭据 Secret。** 从 [Secret 示例](https://github.com/kochabx/acorn/blob/main/examples/kubernetes/secret.example.yaml) 复制出 `.local/production/acorn-secret.yaml`，填写后应用：

```bash
kubectl create namespace acorn --dry-run=client -o yaml | kubectl apply -f -
kubectl -n acorn apply -f .local/production/acorn-secret.yaml
```

| 键 | 说明 |
|---|---|
| `DATABASE_PASSWORD` | PostgreSQL 密码 |
| `STORAGE_S3_BUCKET` | 归档桶 |
| `STORAGE_S3_ACCESSKEY` / `STORAGE_S3_SECRETKEY` | 都留空时用 AWS 默认凭证链（推荐配合工作负载身份） |
| `STORAGE_S3_KMS_KEY_ID` | 可选，SSE-KMS 密钥 ARN |
| `CLUSTER_INTERNALTOKEN` | Agent 与 Server 内网 RPC 共用，至少 32 字符 |
| `API_TOKEN_OPS` | 运维令牌，可访问 `/v1` 和 `/mcp`，**不要交给 Airlock** |
| `API_TOKEN_AI` | 只读 MCP 令牌（`scopes: [mcp]`，只读 `files` 来源），给 Airlock 用 |

**3. 准备站点 values。** 复制 [values.yaml](values.yaml) 为 `.local/production/acorn-values.yaml`，改数据库地址、S3 区域、节点日志目录 `agent.hostPath`。Helm 合并 map、替换 list；凭据都留在 Secret 里。Server 用明文 HTTP，不设 `server.tls.secretName`。可以先用 `helm template acorn .local/acorn/charts --values .local/production/acorn-values.yaml` 检查渲染结果。

**4. 安装，加上网络策略和路由。**

```bash
helm upgrade --install acorn "${ACORN_CHART_DIR:-.local/acorn/charts}" \
  --namespace acorn \
  --values "${SITE_DIR:-.local/production}/acorn-values.yaml" \
  --set-string image.tag="${ACORN_IMAGE_TAG:?设置 Acorn 镜像版本}" \
  --wait --timeout 10m
kubectl -n acorn rollout status deployment/acorn-acorn-server
kubectl -n acorn rollout status daemonset/acorn-acorn-agent

kubectl apply -f deploy/mcp-servers/acorn/networkpolicy.yaml
MCP_GATEWAY_HOST=${MCP_GATEWAY_HOST:-mcp.mcp-gateway.svc.cluster.local} envsubst '$MCP_GATEWAY_HOST' < deploy/mcp-servers/acorn/httproute.yaml | kubectl apply -f -
```

Release 名必须是 `acorn`：Service 名 `acorn-acorn`、HTTPRoute 的 `backendRefs`、NetworkPolicy 的 Pod 标签都依赖它，改名时三处一起改。

网络策略：本目录的策略管 Server 的 8080；Prometheus 要抓 `/metrics` 时把监控命名空间加进去；运维访问 `/v1` 用 `kubectl port-forward`。Chart 自带的策略负责 Agent 的 9090，只允许本次安装的 Server 访问。

**检查点：** 上面两个 `rollout status` 成功；`kubectl -n acorn get httproute acorn-mcp` 为 `Accepted`。

## 接入 Airlock

- upstream：`endpoint: https://$MCP_GATEWAY_HOST/acorn/mcp`，`secret: "${ACORN_MCP_TOKEN}"`（值为 `API_TOKEN_AI`，见 [Bearer 令牌](../README.md#bearer-令牌)）。`maxConcurrency` 等于副本数乘以 `server.mcp.concurrency`。

  ```yaml
  # 追加到 upstreams.yaml 的 upstreams: 下
    acorn:
      transport: http
      endpoint: https://mcp.internal.example/acorn/mcp
      secret: "${ACORN_MCP_TOKEN}"
      timeoutSeconds: 30
      maxConcurrency: 8
      maxResponseBytes: 2097152
      circuitBreaker:
        failureThreshold: 5
        openSeconds: 30
        halfOpenMaxCalls: 1
  ```

- 导出规则：`match` 以所部署版本 `tools/list` 实际返回的工具名为准。

  ```yaml
  # 追加到 exports.yaml 的 rules: 下
    - upstream: acorn
      match:
        - search_content
      access: read
      scope: upstream
      roles:
        - observer
      aliases:
        - "日志检索"
        - "历史日志"
        - "归档日志"
      keywords:
        - "log files"
        - "archive"
        - "按时间查日志"
        - "关键字搜索"
      timeoutSeconds: 20
      retries: 1
      concurrency: 4
      ratePerSecond: 2
      maxBytes: 262144
      maxLines: 300
  ```

- 来源范围由 `API_TOKEN_AI` 的 `allowedSources` 决定，脱敏由 Acorn 的 `query.redact` 完成。Acorn 的数据库和 S3 凭据不要写进 Airlock。
