# ACPFlow TypeScript SDK

未发布的 Node22+ 本地 sidecar 客户端。英文 README 是完整使用说明。

操作员通过 `acpflow-sidecar pair` 把 256 位凭据写入新建的受保护文件，
数据库仅存带盐校验值。客户端只通过 `Client.fromCredentialFile(绝对路径)`
读取凭据，再放入 Authorization 请求头。不要把 token 放入参数、环境、URL
或日志。凭据采用显式撤销政策，不隐含时间过期，也不提供 Vault 解锁权限。

支持启动、状态、事件回放、决定、回答和显式继续。决定本身不执行流程；
观察连接关闭也不取消服务持有的流程。丢失启动响应时使用原幂等键和原输入。

本检查点仅覆盖受限 catalog profile。完整 profile、原生关闭证据与
detach/attach 恢复仍是 M3 必需项；当前恢复操作明确拒绝，不能视为已交付。
