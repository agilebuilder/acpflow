# MCP 命令行消费者（Node 22 或更新版本）

该例子只用 Node 内建模块，通过真实 MCP stdio 服务调用本地 Code，
不调用 Agent、模型或付费服务，也不读取受保护配置中的 token。
完整构建和初始化参数见 [英文说明](README.md)。使用仓库外的新私有目录和独立工作目录，
以现有 `acpflow-acp private-dir`、`init` 创建配置；审批 fixture 初始化时显式选择
`--interaction workflow_approval`。工作流使用现有的沙箱 JavaScript Code worker，
不启动 Agent Runtime。

```text
node examples/mcp/client.mjs ABS_MCP_SERVER ABS_PRIVATE_PROFILE list
node examples/mcp/client.mjs ABS_MCP_SERVER ABS_PRIVATE_PROFILE call EXACT_TOOL REUSABLE_KEY ABS_INPUT_JSON
```

从发现结果中选择精确的 opaque tool name，并核对输入和输出 schema。
`approval-code.json` 的输入是 `{}`。真实等待表单出现后，输入 `approve` 或
`reject`，再单独输入 `submit` 确认。服务端提交决策后会另发显式 Continue；
MCP 没有“仅保存决定、之后再 Continue”的客户端接口。批准输出 value 42，
拒绝输出 value 0。所有业务内容不可信；不要输入凭据。

重放必须保持同一个明确 key 和相同输入；成功重放返回原结果，不再次执行。
新业务才用新 key。例子不会自动重试、重启、批准或改 key。
在等待表单时输入 `interrupt` 会发送 MCP 调用取消通知，并通过 ping 观察服务响应。
这只是停止并隔离本次控制者，不是持久业务取消、清理证明或恢复权限。
`dismiss` 或输入 EOF 也不等于 reject；未完成操作可能返回 operation_pending。

错误演示使用独立的新私有目录、配置、数据库和 workspace，初始化 `error-code.json`
时不选审批模式。发现其工具后，输入 `{"fail":false}` 成功，
`{"fail":true}` 实际执行 Code 后返回工具错误 operation_failed，
`{"fail":"invalid"}` 在执行前被输入 schema 拒绝。JSON-RPC 错误与工具错误不同。

stdout 保存完整协议和结果，stderr 是提示及服务诊断；不要将凭据作为输入。
业务交互上限 90 秒，关闭服务 stdin 后最多等待 35 秒，再仅请求终止直接子进程，
最多再等 5 秒观察 close。仍未观察到时，记录实际 PID 和未知终态，释放客户端自己的
管道端点并报失败。这不证明后代清理完成，也不是服务端 300 秒生产超时的验收。
退出 0 仅表示发现、成功或明确中断且服务正常退出；错误退出 1。
此例不声明原生关闭、detach/attach、secret 或全 Runtime 支持。
