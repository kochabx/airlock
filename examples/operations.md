# 运维命令示例

生产部署、数据库备份和升级顺序见 [生产指南](kubernetes/README.md)。管理 CLI 使用管理端 HTTPS URL，令牌从环境变量读取，不使用管理员 kubeconfig。下方带方括号或选择符的命令是语法说明，需要替换为实际参数。

命令语义见 [docs/configuration.md](../docs/configuration.md#运维命令)。

```sh
airlock dev --upstream k8s=http://127.0.0.1:8088/mcp [--stdio "fs=cmd args"] [--auto-approve-read]  # 本地开发网关 + 控制台 + Agent 令牌
airlock init --profile standalone|ha [--upstream name=url]... [--dir d] [--offline] [--force]  # 生成起步配置，再用 check 校验

airlock check -c airlock.yaml [--json]                                 # 上线前体检，有失败项时退出码非零
airlock status --url https://localhost:8081 --ca-file .local/production/ca.crt                           # 健康、熔断、漂移暂停、工具审核计数、stdio stderr 尾部（AIRLOCK_ADMIN_TOKEN）
airlock serve -c airlock.yaml --ui                                     # 开启内嵌管理控制台 /ui（仅 HTTP 模式）

airlock exports sync -c airlock.yaml [--check]                         # 发现下游工具，新增 / 变化的记为待审核（--check：有待审核时非零退出）
airlock exports review -c airlock.yaml [--all]                         # 列出待审核的工具描述
airlock exports show -c airlock.yaml <id>                              # 查看一条描述全文
airlock exports approve|reject -c airlock.yaml <id>... [--by name]     # 批准 / 拒绝（或撤回已批准的）
airlock exports snapshot export -c airlock.yaml -o reviews.json        # 导出已批准的描述（迁移 / 灾备）
airlock exports snapshot import -c airlock.yaml reviews.json [--pending | --approve]  # 先看变化，再导入
airlock exports pin -c airlock.yaml                                    # 查看下游描述指纹

airlock account reset-password|reset-totp -c airlock.yaml <user>       # 本地找回管理员（直接操作审批库）

airlock policy test internal/policy examples/kubernetes/policy        # Rego 测试（CI 门禁）
airlock policy build --dir policy --signing-key key.pem --out b.tar.gz # 签名 Bundle
airlock policy serve --dir policy --signing-key key.pem                # 签名 Bundle 服务
airlock policy shadow -c airlock.yaml --candidate next/ --input inputs.jsonl
airlock policy mldsa-keygen --out-dir /secure                          # ML-DSA-65 Bundle 签名密钥

airlock audit verify audit.jsonl                                       # 校验 Hash 链，定位被改动的行
airlock audit query audit.jsonl --trace $TRACE_ID                      # 一次调用的全部记录
airlock audit query audit.jsonl --subject sre-bot --outcome denied --since 2h [--json]
airlock audit keygen --out-dir /secure                                 # 取证密钥对（私钥离线保存）
airlock audit decrypt --private-key forensics.key forensics.jsonl [trace-id]

airlock plugin keygen --algorithm ed25519 --out-dir /secure            # 插件签名密钥（也可 ml-dsa-65）
airlock plugin sign --key /secure/plugin.ed25519.key ./my-plugin
airlock plugin install github:acme/grafana_ext@v1.4.0 -c airlock.yaml  # 远程安装（需验签公钥或 --sha256）
airlock plugin upgrade ./grafana_ext-1.5.0.tar.gz -c airlock.yaml      # 原子升级，失败自动回滚
airlock plugin uninstall grafana_ext -c airlock.yaml                   # 仍启用时需先移除配置或 --force

kill -HUP $(pidof airlock)                                             # 热加载（或改配置文件 / POST /admin/reload）
```
