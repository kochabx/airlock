# Standalone：单副本快速落地

适合中小团队或单个集群：一个 Airlock 副本，状态（用户、审批计划、工具审核、审计索引）保存在 PVC 上的 SQLite 里。主密钥 `AIRLOCK_SECRET_KEY` 由 Chart 首次安装时生成，保存在 `<release>-keys` Secret 中，升级和卸载都会保留。不需要 PostgreSQL、Redis，也不需要 Envoy MCP Gateway。

需要多副本、高可用或到 MCP Server 的 mTLS 时，改用 [kubernetes](../kubernetes/README.md) 示例（`profile: ha`）。

## 安装

```bash
kubectl create namespace airlock
```

```bash
kubectl -n airlock create secret generic airlock-runtime --from-literal=GRAFANA_MCP_TOKEN='<token>'
```

```bash
helm upgrade --install airlock ./charts -n airlock -f examples/standalone/values.yaml
```

`airlock-runtime` 是可选的，只有上游需要凭据时才要创建。

## 首次登录

控制台在管理端口 8081 上，默认只允许 `ops` 命名空间访问。本地访问可以端口转发：

```bash
kubectl -n airlock port-forward deploy/airlock 8081:8081
```

从日志里找到一次性 setup token，然后打开 <http://127.0.0.1:8081/ui/> 创建管理员：

```bash
kubectl -n airlock logs deploy/airlock | grep setupToken
```

## 审核工具

规则匹配到的工具要先审核，Agent 才能看到。在控制台的「工具审核」页面批准，或者用命令行：

```bash
kubectl -n airlock exec deploy/airlock -- airlock exports review -c /etc/airlock/airlock.yaml
```

## 注意

- 固定单副本，`replicaCount` 不生效；开启 `autoscaling`、`postgresql` 或 `redis` 都会渲染失败。
- 更新使用 `Recreate` 策略（PVC 是 ReadWriteOnce），所以升级期间会短暂中断。
- 删除 release 不会删除 `<release>-data` PVC 和 `<release>-keys` Secret。只有确定不再需要数据时，才手动删除它们。
- `<release>-keys` 丢失后，库里加密的计划和 TOTP 密钥都无法解密。请和数据库一起备份。
