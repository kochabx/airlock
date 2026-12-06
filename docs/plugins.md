# 网关插件 v1

插件在启动时加载。安装目录的每个插件使用 `<directory>/<name>/plugin.yaml`。名字使用小写字母、数字和下划线。以下配置显式启用插件并声明能力。凭据映射的值是网关环境变量名，清单只保存别名。

```yaml
plugins:
  directory: plugins
  enabled:
    - grafana_ext
    - hardening
    - observer
  grant:
    grafana_ext:
      capabilities:
        - upstream
        - "secret:GRAFANA_TOKEN"
      credentials:
        GRAFANA_TOKEN: GRAFANA_PLUGIN_TOKEN
    hardening:
      capabilities:
        - tools
        - policy
        - redact
    observer:
      capabilities:
        - "hook:post_call"
        - "hook:audit_sink"
```

Upstream 插件清单示例。

```yaml
apiVersion: airlock/v1
metadata:
  name: grafana_ext
  kind: Upstream
spec:
  upstream:
    transport: http
    endpoint: https://grafana.example.invalid/mcp
    credential: GRAFANA_TOKEN
  requires:
    - upstream
    - "secret:GRAFANA_TOKEN"
```

stdio Upstream 插件使用 `transport: stdio`、绝对路径 `command` 和可选 `args`。HTTP credential 以 Bearer Token 注入，要求 HTTPS。stdio 将获授别名作为环境变量注入。


## 安装本地插件

```sh
airlock plugin install ./my-plugin --config airlock.yaml
airlock plugin install ./my-plugin.tar.gz --config airlock.yaml
```

目录或归档的根层包含 `plugin.yaml`。可以用 `tar -czf my-plugin.tar.gz -C my-plugin .` 打包。包内运行文件使用清单中的 `command: ./bin/server` 形式，并在打包前设置可执行权限。远程 Upstream 插件可以只含清单。安装器校验清单和可选 Rego，把文件发布到 `plugins.directory/<metadata.name>`。已安装的同名插件会报错。

安装完成后，再按需配置 `plugins.enabled`、`grant` 和 `exports.yaml`，然后运行 `plugin status` 对账。安装期间无需提供凭据。凭据在插件启用并加载时由网关注入。`plugin list` 列出已启用项。`plugin list --installed` 显示插件目录中的已安装项及启用状态。

## 远程安装（HTTPS / GitHub Release）

```sh
airlock plugin install https://plugins.example.com/grafana_ext-1.4.0.tar.gz --sha256 <hex> -c airlock.yaml
airlock plugin install github:acme/grafana_ext@v1.4.0 -c airlock.yaml
```

- `github:<owner>/<repo>@<tag>` 下载该 Release 的资产 `<repo>.tar.gz`（`https://github.com/<owner>/<repo>/releases/download/<tag>/<repo>.tar.gz`）。必须写固定版本 tag；`latest`、`main`、`master` 等浮动引用以及不含数字的 tag 一律拒绝。
- 只接受 `https://` 的 `.tar.gz`，不允许 URL 中带凭据；TLS 1.2+，重定向只能指向 `https://`，最多 5 次；下载流式写入私有临时文件，超过 512MB 即中止，结束后删除。
- 完整性必须二选一：配置了 `plugins.publicKeyFile`（下载后照常验签），或传 `--sha256`。两者都没有时拒绝下载（Fail-Closed）。`--sha256` 也可用于本地归档。
- 下载后与本地归档走同一条路径：`os.OpenRoot` 安全解压、清单与签名校验、Rego 预编译。不会执行 `git clone`、构建脚本或包内任何程序。

## 升级与卸载

```sh
airlock plugin upgrade ./grafana_ext-1.5.0.tar.gz -c airlock.yaml
airlock plugin upgrade github:acme/grafana_ext@v1.5.0 -c airlock.yaml
airlock plugin uninstall grafana_ext -c airlock.yaml            # 仍在 plugins.enabled 中时拒绝
airlock plugin uninstall grafana_ext --force -c airlock.yaml
```

- `upgrade` 先把新版本解压到插件目录下的 staging 目录，完成验签（Ed25519 / ML-DSA-65）、清单校验和 Rego 预编译；任何一步失败，已安装版本都不会被改动。随后把旧版本改名为备份、把新版本原子改名到位，失败则自动改回旧版本；成功后删除备份。新版本需要重载或重启网关后生效。
- `upgrade` 只替换同名的已安装插件；`install` 遇到同名插件会提示改用 `upgrade`。
- `uninstall` 默认拒绝删除仍在 `plugins.enabled` 中的插件，先从配置移除或传 `--force`。删除时先在锁保护下把目录改名移走再清理，不会留下半删除的插件。
- `install`、`upgrade`、`uninstall` 共用每个插件的文件锁（`plugins.directory/.install-<name>.lock`），并发操作同一插件时后来者直接报错。

## 工具暴露与策略

在全局 `exports.yaml` 显式声明工具，例如 `name: grafana_ext.list_datasources`、`upstream: grafana_ext`、`tool: list_datasources`、`access: read` 及本地输入 Schema。Upstream 插件的工具还需提供 `schemaSha256`，它是下游工具完整描述（`name`、`description`、`annotations`、`inputSchema`、`outputSchema`）确定性 JSON 编码的 SHA-256，可以发现借描述或注解实施的工具投毒。首次对账可填 64 位零运行 `plugin status`，从 stderr 查看实际哈希，审核 Schema 后再固定哈希。未声明 `access` 或 `access: deny` 的工具不注册。启动对账失败时整个网关退出；运行时发现变化会暂停工具并写告警和审计，审核后更新哈希并重启。

Pack 清单示例。

```yaml
apiVersion: airlock/v1
metadata:
  name: hardening
  kind: Pack
spec:
  tools:
    - name: hardening.query
      inputSchema:
        properties:
          namespace:
            const: orders
  policy: policy.rego
  redact:
    hardening.query:
      - customer_id
  requires:
    - tools
    - policy
    - redact
```

Pack 中声明的名字必须已出现在全局工具目录，且使用 Pack 自己的命名空间。Rego 文件在插件目录内，包名必须为 `airlock.plugin.hardening`，提供布尔 `allow`。基线始终先判定，插件只可拒绝基线准许或要求审批的请求。Pack 的输入 Schema 用 allOf 叠加到全局工具 Schema，额外脱敏字段也与基线规则合并。

Hook 清单示例。

```yaml
apiVersion: airlock/v1
metadata:
  name: observer
  kind: Hook
spec:
  hooks:
    command: /opt/plugins/observer
    points:
      - post_call
      - audit_sink
  requires:
    - "hook:post_call"
    - "hook:audit_sink"
```

网关启动 Hook 进程，并通过 `AIRLOCK_HOOK_SOCKET` 告知私有 Unix socket 的路径。Hook 实现 [v1 proto](../api/hooks.proto)，先响应 Describe。post_call 接收已脱敏和截断的查询结果，可放行或扣留结果。audit_sink 接收结构化审计事件，沿用网关的审计故障处理。两种调用均有超时。无需继承宿主环境，Hook 只收到协议变量和明确授予的凭据。进程仍以网关的 OS 身份启动。部署者若运行不受信任的可执行文件，须通过受限的执行环境隔离宿主文件、网络和进程访问。

```sh
airlock plugin validate --config airlock.yaml
airlock plugin list --config airlock.yaml
airlock plugin list --installed --config airlock.yaml
airlock plugin status --config airlock.yaml
```

validate 校验清单、授权、策略和签名。list 列出启用项。status 启动一次配置图并对账后关闭，适用于启动前联调。它读取当前配置并做主动检查。

## 签名

插件可以带一个分离签名文件 `plugin.sig`，支持 Ed25519 和 ML-DSA-65：

```sh
airlock plugin keygen --algorithm ed25519 --out-dir /secure   # 或 --algorithm ml-dsa-65
airlock plugin sign --key /secure/plugin.ed25519.key ./my-plugin
tar -czf my-plugin.tar.gz -C my-plugin .
```

签名覆盖插件目录里除 `plugin.sig` 外的每个文件：路径、是否可执行和内容的 SHA-256，并绑定 `metadata.name`。改动 `plugin.yaml`、Rego、二进制，增删文件或改可执行位，都会使验签失败。符号链接等特殊文件不允许出现。

```yaml
plugins:
  publicKeyFile: /etc/airlock/plugin.ed25519.pub   # Ed25519 PEM 或 ML-DSA-65 base64 公钥
  requireSignature: true
```

配置公钥后，`plugin install`、`plugin validate`、`plugin status` 和网关启动都会验签。`requireSignature: true` 时拒绝未签名的插件；为 `false` 时允许未签名插件，但带了签名就必须有效。`requireSignature` 需要同时配置 `publicKeyFile`。
