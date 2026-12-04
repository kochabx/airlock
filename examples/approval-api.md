# 审批与 JIT 操作示例

接口定义见 [`api/openapi.yaml`](../api/openapi.yaml)，规则见 [docs/configuration.md](../docs/configuration.md#审批)。

## Headless API

审批方用独立的审批人凭据（Bearer、mTLS 或带 `approver` 角色的 OIDC）调用：

```sh
curl -H "Authorization: Bearer $REVIEWER_TOKEN" https://airlock.example/approvals/$PLAN_ID          # 查看计划、影响和 Dry-Run 差异
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" https://airlock.example/approvals/$PLAN_ID  # 批准（计入会签）
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" -d '{"totp":"123456"}' https://airlock.example/approvals/$PLAN_ID  # 开启 TOTP 时
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" https://airlock.example/approvals/$PLAN_ID/reject
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" -d '{"reason":"SEV1"}' https://airlock.example/approvals/$PLAN_ID/break-glass
curl -X POST -H "Authorization: Bearer $REVIEWER_TOKEN" -d '{"state":"succeeded"}' https://airlock.example/approvals/$PLAN_ID/resolve
curl -H "Authorization: Bearer $REVIEWER_TOKEN" "https://airlock.example/approvals?state=planned&limit=50"
```

## CLI

令牌只从环境变量读取：

```sh
export AIRLOCK_URL=https://airlock.example AIRLOCK_REVIEWER_TOKEN=...
airlock approval list --state unknown
airlock approval view $PLAN_ID
airlock approval approve $PLAN_ID --totp 123456
airlock approval resolve $PLAN_ID --state succeeded
```

## 限时提权窗口（JIT）

```sh
airlock approval grant request --env production --namespace orders --ttl 1h --reason INC-42   # 为自己申请（OIDC Token）；Agent 用 MCP 工具 gateway.request_access
airlock approval grant approve $GRANT_ID --totp 123456   # 另一名 break-glass / jit-approver 审批人
airlock approval grant revoke $GRANT_ID
```

## 通知签名校验

通用 `webhook` 渠道配置 `secret` 后附带：

```
X-Airlock-Timestamp: 1767225600
X-Airlock-Signature: v1=<hex(HMAC-SHA256(secret, timestamp + "." + body))>
```

接收方重算签名，并拒绝过旧的时间戳。
