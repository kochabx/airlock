# 审批与 JIT 操作示例

接口定义见 [`api/openapi.yaml`](../api/openapi.yaml)，规则见 [docs/configuration.md](../docs/configuration.md#审批)。

## Headless API

审批方用独立的审批人凭据调用：控制台签发的 API Token（`alk_…`），或带 `approver` 角色的 OIDC access token；浏览器里的控制台则使用会话 Cookie。服务账户只能调用 `/mcp`，不能审批。所有请求体都是严格 JSON，多出的字段会以 `invalid_request` 拒绝；错误统一为 `{"error","message"}`。

先按 [生产指南](kubernetes/README.md) 端口转发到管理端，准备可信 CA 和独立审批账号。令牌通过密码管理器注入 `REVIEWER_TOKEN`，TOTP 使用当前真实值：

```bash
export ADMIN_URL=https://localhost:8081
export CA_FILE=.local/production/ca.crt
# PLAN_ID、REVIEWER_TOKEN 和 TOTP_CODE 由真实计划、审批人凭据与验证器提供。
curl --fail-with-body --cacert "$CA_FILE" -H "Authorization: Bearer $REVIEWER_TOKEN" \
  "$ADMIN_URL/approvals/$PLAN_ID"
# 确认目标、参数、影响及可用的预演结果后，再由不同于请求者的审批人批准。
curl --fail-with-body --cacert "$CA_FILE" -X POST \
  -H "Authorization: Bearer $REVIEWER_TOKEN" -H 'Content-Type: application/json' \
  --data "{\"totp\":\"$TOTP_CODE\"}" "$ADMIN_URL/approvals/$PLAN_ID"
```

没有实际 Dry-Run 能力的工具不会凭空产生预演结果。默认 `autoExecute: false` 时，批准后由 Agent 调用 `gateway.execute_plan`。执行状态不明不能盲目重试，先核对实际资源再按运维流程解决。

其他动作（请求体见 OpenAPI）：

| 动作 | 接口 | 角色 |
|---|---|---|
| 拒绝 | `POST /approvals/{id}/reject`，可选 `{"reason"}` | approver |
| 紧急放行 | `POST /approvals/{id}/break-glass`，`{"reason","totp"}` | break-glass，非请求者 |
| 对账 | `POST /approvals/{id}/resolve`，`{"state":"succeeded"\|"failed","executionId"}` | approver，非请求者 |
| 工具审核 | `GET /exports?state=pending`，`POST /exports/{id}/approve`、`/reject`，批量 `POST /exports/approve` `{"ids","totp"}` | approver |

## CLI

```bash
export AIRLOCK_URL=https://localhost:8081
# 通过受控环境注入 AIRLOCK_REVIEWER_TOKEN，不在命令行参数中传令牌。
airlock approval list --state planned --ca-file "$CA_FILE"
airlock approval view "$PLAN_ID" --ca-file "$CA_FILE"
airlock approval approve "$PLAN_ID" --totp "$TOTP_CODE" --ca-file "$CA_FILE"
airlock approval reject "$PLAN_ID" --ca-file "$CA_FILE"
airlock approval break-glass "$PLAN_ID" --reason INC-42 --totp "$TOTP_CODE" --ca-file "$CA_FILE"
airlock approval resolve "$PLAN_ID" --state succeeded --execution-id "$EXEC_ID" --ca-file "$CA_FILE"
```

## 可选 JIT 窗口

基线只读权限不需要 JIT。启用写配置后，只有实际授予窗口所需权限的账号才能申请，另一个 `break-glass` / `jit-approver` 审批：

```bash
airlock approval grant request --env production --namespace orders --ttl 1h \
  --reason INC-42 --ca-file "$CA_FILE"
airlock approval grant approve "$GRANT_ID" --totp "$TOTP_CODE" --ca-file "$CA_FILE"
airlock approval grant revoke "$GRANT_ID" --ca-file "$CA_FILE"
```

## 通知签名校验

通用 `webhook` 渠道配置 `secret` 后附带：

```
X-Airlock-Timestamp: 1767225600
X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>
```

接收方重算签名，并拒绝过旧的时间戳。
