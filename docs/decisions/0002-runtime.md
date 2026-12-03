# ADR 0002 查询治理和远程传输

复用 MCP SDK 的 Streamable HTTP transport 和 handler，保留 stdio；远程认证通过环境凭据提供。使用 golang.org/x/time v0.16.0（BSD-3-Clause）提供 token bucket，使用 context 和通道限制作用域及并发。退避由小型有界计时器处理。进程关闭、等待和回收沿用 SDK。下游结果转换成限定大小的数据包，剥离元数据及非文本内容。
