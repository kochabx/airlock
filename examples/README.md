# 部署配置示例

| 场景 | 配置 | 步骤 |
|---|---|---|
| Kubernetes | [Helm 和 MCP 配置](kubernetes/) | [Kubernetes 部署](../deploy/airlock-k8s/README.md) |
| Linux 主机 | [Compose 与 Caddy 配置](airlock-host/) | [主机部署](../deploy/airlock-host/README.md) |

## OIDC 控制台登录

需要控制台单点登录时，两种部署共用一份 [OIDC 配置](oidc-console.yaml)。将 `consoleUrl` 和 `oidc` 合并到现有 `airlock.yaml`，按实际 IdP 修改域名、客户端和组映射，并在 IdP 注册 `https://控制台域名/ui/auth/callback`。控制台通过 HTTPS 代理访问，仍使用部署时生成的加密密钥。
