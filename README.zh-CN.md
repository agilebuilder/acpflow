# acpflow

面向会话级 ACP Agent 的 Rust 流程引擎：图负责确定性控制，节点负责 Agent 推理。Apache-2.0。

[English — primary documentation](README.md)

Windows 本地 MCP 新增显式受保护宿主配置入口，仍待独立运行验收后用于部署。
该入口仅支持单个非密钥 Agent 及可选审批／条件节点，不启用跨平台或冷恢复。
用法与责任保留语义见 [MCP 指南](docs/integration-mcp.md#explicit-windows-plain-agent-host)。

## 当前状态

M2 已按独立验收确认的配置矩阵关闭，当前仍是开发者预览；原生资格与限制见[验证范围](docs/verification.md)。外层画布、执行面板、管理台、调度器和企业审计独立于本 crate。候选验收不代表所有 Actions 运行或外部 Runtime 均已获资格，包发布仍保持关闭。

M3 正在开发。可选的 `integration` feature 提供调用人隔离的 Rust 接口及 ACP Runtime、不可变目录、受保护启动和受控存储。声明式问题须显式启用 schema11，普通受控配置仍使用 schema10；审批、权限和问题回答本身不执行流程，执行须另行显式续接。准确边界见[集成指南](docs/integration.md)、[配置指南](docs/integration-profile.md)和[Runtime 问题指南](docs/integration-runtime-questions.md)。

Rust/TypeScript SDK、sidecar、MCP 和浏览器宿主组件已有各自限定验收。受信任 Windows 同进程 family 宿主支持已验收的 Plain fan_out → Secret Agent → Code 形状，以及原保留 Engine 上唯一合格的物理子实例问题续接；多个竞争问题会拒绝处理，不新增传输配置或冷恢复授权。跨平台原生恢复、loop 宿主接入及最终 M3 集成验收仍未关闭。默认传输配置不会解锁 Vault 或自动启用这些 Agent 宿主。

已支持 DAG、Agent/gate/approval/code、冻结输入、SQLite 事件与恢复、权限、独立 outbox、JS 沙箱、有界 fan_out/loop_region、on_failure、outputs 与本地密钥库核心。未知 YAML 字段会拒绝。

本页与英文主文档对应，详细指南以英文维护：[审批/权限/outbox](docs/m2-1.1.md)、[code](docs/m2-1.2.md)、[迭代](docs/m2-1.3.md)、[密钥与平台](docs/secrets.md)、[验收范围](docs/verification.md)。

## 构建与运行

最低 Rust **1.89**，平台原生 C 工具链；SQLite 已 bundled。Windows 使用 MSVC Build Tools 或完整 MinGW。测试需可通过 `python` 调用的 Python 3.10+，仅依赖标准库。ACP Agent 安装和认证由用户负责。

```sh
cargo build --locked --release --bins
cargo fmt --check
cargo build --locked --all-features --bins
```

CLI/helper 需匹配同次构建；code 需要 `acpflow-code-worker`，密钥 Agent 另需密钥指南规定的 launcher 和平台条件。Windows 生命周期测试需指定配对 worker，自定义 target 时同步改路径：

```powershell
$env:ACPFLOW_VERIFY_ACTIVE_WORKER = (Resolve-Path target/debug/acpflow-code-worker.exe).Path
```

`scripts/check.ps1` 未指定时会选该 worker 并恢复原设置。测试串行或隔离 target：

```sh
cargo test --locked -- --test-threads=1
cargo test --locked --all-features -- --test-threads=1
cargo clippy --locked --all-features --all-targets -- -D warnings
python -m unittest discover -s scripts -p 'test_*.py'
```

确定性 peer 不调用模型；test-hooks 提供测试注入，普通构建无暂停 hook。ignored 不算通过，能力/时序资格需对应环境。

runtime 注册表使用 command、args、idle_ttl（默认5m），可内联或用 runtimes_file 引用；相对路径按流程文件解析，不经 shell 拼接。

```yaml
runtimes:
  checker: { command: node, args: ["/path/to/adapter.js"], idle_ttl: 5m }
  developer: { command: node, args: ["/path/to/adapter.js"], idle_ttl: 5m }
```

替换实际 adapter 路径，Windows 优先真实可执行文件加脚本，不用 .cmd 包装器。Agent 自行处理模型和认证；密钥 Agent 的环境白名单另行约束。配置、凭证、transcript、数据库和执行输出放在 Git 外。

不启动 Agent 的校验：

```sh
cargo run --locked --bin acpflow -- validate examples/scenario-a/flow.yaml --input examples/scenario-a/input-ready.json
```

复制完整样例到新的执行目录，配置注册表；场景 A 还需将样例 workspace/README.md 放入专用 workspace。构建后使用 target/release/acpflow（Windows 加.exe）：

```text
acpflow run <flow.yaml> --input <input.json> --db <state.db> --id <instance-id> --workspace <instance-dir> [--events <events.jsonl>] [--output <envelope.json>]
acpflow resume --db <state.db> [--id <instance-id>]
acpflow status --db <state.db> [--id <instance-id>]
acpflow events --db <state.db> [--id <instance-id>] [--after <seq>]
acpflow cancel --db <state.db> --id <instance-id>
acpflow approvals --db <state.db> --id <instance-id>
acpflow decide --db <state.db> --node <node-instance-id> --approve --comment "Reviewed"
```

批准/驳回二选一，权限决定还需 request ID。决定先持久化，resume 推进；幂等、冲突和取消见审批指南。密钥值/口令只用隐藏终端输入，不放入参数或环境。退出码成功0、流程失败/取消2、参数/配置/存储错误1。output 是业务信封而非脱敏日志；取消先持久化后传播，库调用方应等待 Engine::shutdown()。

## 语义与边界

- 只有显式有界循环，无隐式环/subflow。条件按序首个匹配；抽取失败走 fallback，不重跑成功 Agent。模板不二次展开，缺值失败；json_final 只抽取 Agent 消息最后 JSON 围栏。
- 定义、runtime、schema、input 按实例冻结。恢复保留成功节点，瞬态重试增 attempt；副作用 at-least-once，任务自行幂等。
- on_failure 的 route/default_output 互斥；取消/存储/控制完整性错误不被业务降级吞掉。Code 补偿保留原封口，带 code_error/permanent/degraded。fan_out 先 failure_policy 再父失败处理；loop 耗尽与节点失败分开。
- flow.outputs 按 `{name, from}` 数组在终态事务中求值校验，缺字段/schema不符即失败。旧信封缺 error_class 读 null，旧字节不变。
- SQLite schema v9；同实例文件锁互斥，写事务串行且等待有界。不支持网络文件系统数据库或跨流程/数据库共享会话；loop 角色在本流程显式转交 owner。完整数据库丢失/全部链与锚点被重写不在事件链保证内。
- 用 Store::flow_metering 取真实 turn 和完整度；fan_out 展示聚合不能另加。缺用量/成本保留未知。告警/面板留下一阶段，limits.budget 拒绝，无财务熔断。
- outbox 是事件之上的投递追踪层，不是第二日志；按 event_id 去重，投递 at-least-once。stdout/events 观察不等于 ACK。
- 新事件识别已知密钥和部分凭据模式，不保证识别编码/变换秘密；新冻结密钥 Agent 的业务指纹脱敏后计算，普通/旧流程沿原口径，机器引用只精确路径豁免，历史不重写。数据库整体未加密，输入/信封/恢复状态需文件权限保护。
- workdir_policy 只管协议文件请求，不是 Agent 原生工具的 OS 沙箱；未声明 terminal 拒绝。Linux 密钥 Agent 需管理员委派 cgroup；arm64 Mac 需显式合格固定 VM profile，无密钥 Agent/code 保持本机路径，密钥 Agent 不静默退回宿主。

## 验收与发布

真实场景/100实例/强杀恢复命令见[英文主文档](README.md#acceptance-and-ci)。使用全新目录、配对二进制和哈希；探针只采 PID/创建身份，不采 argv/env，unknown 不算成功。Python 优化模式拒绝，count正、timeout有限正；recovery 需 test-hooks。这不承诺覆盖所有 Runtime/任意崩溃窗口。

CI-AF-01：push/PR 检查三平台 default、fmt、Python、default Clippy/package 和边界；完整 AF 在 nightly 每日17:00 UTC，失败保持红灯。2026-11-23观察旧2c55396曾有44418535570成功，最近45076319759的 Windows AF test失败；旧任务元数据不代签当前候选，也未据此诊断根因。原八项时序资格及 T-14 保留声明，ignored 不算通过。

CI-Q-MAC-01：Mac 重复控制帧调度资格在普通发现中标为 ignored，原测试体及额度保留。本机原生签名已通过；共享 runner 实际投递时已超过200ms租约。ignored 不算通过，其余授权、过期、协议及硬资源检查仍必过。default 测试编译与执行分设有界 CI 步骤，不修改节点额度。

CI-Q-WIN-01/02：Windows 大输入成功与连续取得完整额度是单列的原生进展资格，保留原断言下的本机通过签名及完整测试体，以 Windows 条件标为 ignored。共享 runner 可能在总额度未用尽前失租；传输/调度与授权连续性两种原因尚未裁定。账本精确、有界在途授权、单 worker、真实退出及 owner/尾片完整退役仍必过，另有不忽略的原生超时守恒测试。不得把未用时间追记为已用。

CI-Q-WIN-03：900KB 冻结 schema 的单轮成功正控亦列为 Windows 原生调度资格，保留完整原测试体及本机、定向远端、全量远端通过签名。其他远端执行在余额未耗尽时失租，唯一原因未定。schema 强制校验、资源上限、授权账本及真实退出仍必过。密钥隐私测试只允许合法重算继续解析同一冻结修订，全部持久化与泄漏断言仍执行。

仓库仍 Private、publish=false；阶段关闭、Public、保护、tag、Release、crate 发布分别有门禁。见[贡献规范](CONTRIBUTING.md)、[安全说明](SECURITY.md)。英文为公开维护主文档，中文为配套入口；Unicode测试和用户内容保留多语言，历史/冻结数据/生产提示不作为普通文案覆盖翻译。
