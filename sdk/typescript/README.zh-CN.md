# ACPFlow TypeScript SDK

未发布的 Node22+ 本地 sidecar 客户端。英文 README 是完整使用说明。

操作员通过 `acpflow-sidecar pair` 把 256 位凭据写入新建的受保护文件，
数据库仅存带盐校验值。客户端只通过 `Client.fromCredentialFile(绝对路径)`
读取凭据，再放入 Authorization 请求头。不要把 token 放入参数、环境、URL
或日志。凭据采用显式撤销政策，不隐含时间过期，也不提供 Vault 解锁权限。

支持启动、状态、事件回放、决定、回答和显式继续。决定本身不执行流程；
观察连接关闭也不取消服务持有的流程。丢失启动响应时使用原幂等键和原输入。

本检查点仅覆盖受限 catalog profile。完整 profile、原生关闭证据与
detach/attach 恢复仍是 M3 必需项。候选实现只接入显式 guard2、全族仅含
Approval/Gate 的恢复，真实 HTTP/SDK/平台资格仍在验收；其他 profile 继续拒绝。
同一服务保留已认证 Caller，显式 Attach 创建新 Controller epoch，安装后暂停；
决定本身不执行，必须再发当前 epoch 的 Continue。详见英文 README 的候选说明。

公共可运行例子使用 `examples/approval-code.json`，仅包含 Approval→Code，
无 Agent、模型或 Vault。按英文 README 中的完整命令使用
`acpflow-acp init --interaction workflow_approval` 初始化，配对后启动 sidecar。

```text
node examples/approval.mjs <受保护凭据文件绝对路径> sdk-approval-example <revision> my-approval-001
node examples/cancel.mjs <受保护凭据文件绝对路径> sdk-approval-example <revision> my-cancel-001
```

第一个例子要求你输入 `approve` 或 `reject`，之后另行输入 `continue` 才执行
Code；输入 `leave` 或 EOF 不作新的决定/继续。已记录决定后离开，可显式继续原操作：

```text
node examples/approval.mjs <受保护凭据文件绝对路径> sdk-approval-example <revision> my-approval-001 continue
```

取消例子只用于提供的 fixture：等待真正的 pending approval，输入 `cancel` 后
再次核对并在 Code 启动前取消；`leave` 或 EOF 保持等待。其他工作流可能早已做过工作。
空 pending 不等于成功或获得继续权限，服务仍核验当前 owner/epoch 与已提交决定。

所有例子（含 `run.mjs`）现在都要求调用者提供非秘密的可复用幂等键：1–128 个
不含空格的可打印 ASCII 字符。输入固定为 `{}`；响应丢失后须使用相同 principal、
workflow、revision、键和输入，不换键重启。例子不自动重试、决定、继续或取消；
交互例子在 SDK 调用之间检查 30 秒观察截止，每次请求另有 SDK 的 30 秒超时；
未结束的请求可能延后退出，并非实时保证。观察超时不取消服务持有的操作。已取消或完成的同键操作
只展示结果。此用法不代表 detach/原生恢复、MCP 或完整 profile 已完成。
