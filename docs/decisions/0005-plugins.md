# ADR 0005 插件边界

Server 插件（原名 Backend）使用既有 MCP SDK，Pack 使用现有配置和嵌入式 OPA，Hook 使用已有 grpc-go 和 Protobuf 运行时。评估了 HashiCorp go-plugin。当前由网关负责拉起进程，Hook 只有两个调用点，私有 Unix socket 与版本化 Describe 足以处理握手，先复用已有 gRPC 依赖。协议可供其他语言实现。未来需要远程重连或更完整的协议协商时重新评估。

插件启动与现有网关启动事务共用生命周期。对账、策略编译或 Hook 握手失败时，网关逆序清理已经启动的进程和会话。下游 Schema 以工具目录固定哈希，进程启动和工具调用前检查。插件策略作为基线决定后的否决条件。
