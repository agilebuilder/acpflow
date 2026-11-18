# acpflow

以一次 ACP 会话作为一个 Agent 节点的 Rust 流程引擎。结构在 graph，智慧在 node。Apache-2.0。

早期开发者版本，支持本机DAG/CLI、冻结输入、审计链与恢复、approval/权限/outbox、JS code、fan_out和loop_region。用法见[审批](docs/m2-1.1.md)、[code](docs/m2-1.2.md)、[迭代](docs/m2-1.3.md)与[验证范围](docs/verification.md)。画布、on_failure、outputs和完整密钥库尚未交付。未知YAML字段直接报错。

凭据模式脱敏覆盖新事件中的Bearer、敏感赋值、PEM私钥块和常见令牌模式；不改写历史日志，不保证识别所有编码或派生秘密。

## 构建与质量门

需要 Rust stable（最低 1.88）及平台 C 工具链，SQLite 已 bundled。Windows 使用 MSVC Build Tools 或完整 MinGW；macOS/Linux 使用原生编译工具。Python 3.10+ 仅供验收脚本使用，脚本没有第三方依赖。ACP Agent 需自行安装并完成认证。

```sh
cargo build --locked --release --bins
cargo fmt --check
cargo build --locked --all-features --bins
```

Windows 的原生生命周期验证须显式指定上一步构建的 worker，防止误用旧产物。默认 target 目录使用下列 PowerShell 配置；自定义 `CARGO_TARGET_DIR` 时指定对应文件。缺少配置会明确失败，不跳过用例。CI 已设置同一作业的配套路径；此变量仅供宿主测试，沙箱 worker 仍清空环境。

```powershell
$env:ACPFLOW_VERIFY_ACTIVE_WORKER = (Resolve-Path target/debug/acpflow-code-worker.exe).Path
```

`scripts/check.ps1`会在未显式配置时选择当前target的配对worker，尊重并恢复已有配置；本机和CI默认串行运行测试。手工检查可执行：

```sh
cargo test --locked -- --test-threads=1
cargo test --locked --all-features -- --test-threads=1
cargo clippy --locked --all-features --all-targets -- -D warnings
python -m unittest discover -s scripts -p 'test_*.py'
```

`test-hooks` 启用测试 peer 与故障注入；普通构建没有暂停 hook。测试使用官方 SDK 的确定性 peer，不调用模型。

### CI-AF-01

push/PR 必过项为 default 三平台测试、fmt、Python、default Clippy/default package，以及公开边界门和聚合门。push 中的 all-features bins 构建仅是配对测试 worker/fixture 前置，不代表执行了 AF 矩阵，也不会移走默认测试中的失败。

完整 AF 三平台测试、AF Clippy 与 AF package 在 [nightly-all-features](.github/workflows/nightly-all-features.yml) 每日 17:00 UTC（次日 02:00 Asia/Tokyo）运行。夜间失败保持红灯，不使用 continue-on-error；push 绿灯不等于 AF 或所有平台资格均已通过。夜间首次 scheduled 结果尚待实际运行。

共享 runner 的资源和调度会限制原生租期/receipt 资格；已观察到的 Mac Store::open 活性问题仍未定因，不能统归资源问题。维护者以已独立核验的 Windows 原生本机记录背书：公开源码基线 `423572b`，default 295 通过/8 ignored、AF 383 通过/17 ignored。本次分类不改 Rust 源码、测试、迁移或 lock；该源级本机签名不代表新 CI 二进制或三平台 AF 已全绿。相关构建/测试记录由维护者保留，未执行的 ignored 不计通过；上述未决事项继续按 **CI-AF-01** 跟踪，参见[验证范围](docs/verification.md)。

发布配置会同时生成`acpflow`与`acpflow-code-worker`，运行code节点时须并排部署。常规门禁按[Windows时序资格政策](docs/m2-1.2.md)明确ignored八项实时资格，保留原体和断言，不计为通过。生产契约冻结v0.4.6；最新完整三平台CI和100继续M2总体验收，见[验证范围](docs/verification.md)。

## 配置真实 runtime

注册表仅含 `command`、`args`、`idle_ttl`（默认 5m），不通过 shell 拼接命令。`runtimes` 可内联，或由 `runtimes_file` 引用；相对路径以流程文件为基准。环境变量继承启动引擎的进程，认证和模型配置由 Agent 管理。引擎只实现官方 Rust SDK 的 ACP v1 stdio 客户端。

以下是 Windows PowerShell 示例。所有本机配置与执行数据放在源码仓库外；已有适配器时可跳过 npm 安装，直接设置 `$adapter` 为其 `dist/index.js`。

```powershell
$local = Join-Path (Split-Path $PWD -Parent) 'acpflow-local'
if (Test-Path -LiteralPath $local) { throw 'Choose a new local directory' }
New-Item -ItemType Directory -Path $local | Out-Null
$runtime = Join-Path $local 'runtime'
npm install --prefix $runtime @agentclientprotocol/claude-agent-acp@0.106.0
$adapter = Join-Path $runtime 'node_modules/@agentclientprotocol/claude-agent-acp/dist/index.js'
$node = (Get-Command node.exe).Source
$env:CLAUDE_CODE_EXECUTABLE = (Get-Command claude.exe).Source
$env:CLAUDE_AGENT_ACP_PROTOCOL = 'v1'
$r = @{ command = $node; args = @($adapter); idle_ttl = '5m' }
@{ runtimes = @{ checker = $r; developer = $r } } |
  ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $local 'runtimes.yaml')
$bin = (Resolve-Path target/release/acpflow.exe).Path
```

若原生 Agent 没有加入 PATH，直接将 `CLAUDE_CODE_EXECUTABLE` 设为其实际路径。使用其他 Agent 时，把注册项改为该 Agent 的 ACP 可执行程序及参数。Windows 的 `.cmd` 包装器宜改用真实可执行文件，例如 `node` 加适配器 JS 路径。macOS/Linux 的二进制名为 `target/release/acpflow`；同样可手工创建 YAML 注册表：

```yaml
runtimes:
  checker: { command: node, args: ["/path/to/adapter/dist/index.js"], idle_ttl: 5m }
  developer: { command: node, args: ["/path/to/adapter/dist/index.js"], idle_ttl: 5m }
```

不要把本机注册表、凭证、transcript、数据库或验收输出提交进源码仓库。

## 演示与验收

验收脚本要求普通 Python 模式；`-O`、`-OO` 或 `PYTHONOPTIMIZE` 会关闭断言，因此执行会被明确拒绝。`--count` 必须为正整数，`--timeout` 必须是有限正数；非法值在创建输出目录或启动进程之前报错。

不启动 Agent 的校验：

```sh
cargo run --locked --bin acpflow -- validate examples/scenario-a/flow.yaml --input examples/scenario-a/input-ready.json
```

真实场景 A：检查 Agent 只读 README，gate 按 verdict、conditions_met、stop_reason 选边；通过时开发 Agent 写入精确的 `greeting.txt` 和 `dev.done`，驳回不启动开发会话。两个角色必须使用不同 ACP 会话。

```powershell
python scripts/acceptance.py scenario --binary $bin --runtimes "$local/runtimes.yaml" --out "$local/scenario"
python scripts/acceptance.py stability --binary $bin --runtimes "$local/runtimes.yaml" --out "$local/stability" --count 100
```

脚本要求全新输出目录，会复制样例、注册表和固定二进制，记录 SHA-256。稳定性演示依次运行 100 个实例，明确/驳回输入交替；允许按定义进行瞬态重试。稳定性按实际信封验证 gate：抽取失败走 fallback，合法信封按 verdict/conditions_met/stop_reason 选边，不假定 Agent 每次都遵从输出约定。严格的两路径业务演示由 scenario 单独验证。每例检查路由、开发产物、usage、NodeStart/Complete 数目和进程树。采样记录 PID 与创建身份，检查 Adapter 和观察到的后代进程均退出；不会读取进程命令行或环境。Windows 遇到受保护候选进程时，用系统 PowerShell 的本机 CIM 只查询 CreationDate，排除早于父进程的旧进程；无法证明身份时仍报错。`summary.json` 仅在整轮成功后标记 `complete=true`；中断后的部分结果不会冒充 100 实例完成。

强杀恢复需测试 hook 构建（不改变正常驱动逻辑）：

```powershell
cargo build --locked --features test-hooks --bins
$faultBin = (Resolve-Path target/debug/acpflow.exe).Path
python scripts/acceptance.py recovery --binary $faultBin --runtimes "$local/runtimes.yaml" --out "$local/recovery"
```

脚本分别在开发节点已收到真实更新、gate 已完成但未推进时强杀引擎：Unix 为 SIGKILL，Windows 为 TerminateProcess，不运行析构。随后修改流程/runtime/schema 副本，再通过数据库恢复；成功节点的 Start/Complete 各只出现一次。恢复维持原 attempt，优先 resume，不可恢复时重建并重发冻结输入；已有副作用进度时附加有界摘要。测试还覆盖原始更新已提交、派生进度尚未生成的崩溃窗口。

## CLI

```text
acpflow validate <flow.yaml> [--input <input.json>]
acpflow run <flow.yaml> --input <input.json> --db <state.db> --id <instance-id> --workspace <instance-dir> [--events <events.jsonl>] [--output <envelope.json>]
acpflow resume --db <state.db> [--id <instance-id>] [--events <events.jsonl>] [--output <envelope.json>]
acpflow status --db <state.db> [--id <instance-id>]
acpflow events --db <state.db> [--id <instance-id>] [--after <seq>]
acpflow cancel --db <state.db> --id <instance-id>
```

`--workspace` 是该实例专用目录；手工运行场景 A 时先复制 `examples/scenario-a/workspace/README.md`。恢复不重新读取源定义或 schema。`--output` 保存完整终态信封，属于业务数据，不是脱敏日志；stdout 和 `--events` 输出脱敏事件。成功退出码 0，流程 failed/cancelled 为 2，参数/配置/存储错误为 1。Ctrl-C 或独立 `cancel` 命令先持久化取消，再传播到会话或 code worker。

SQLite 是事实源。stdout/`--events` 是便捷观察出口，不代表投递确认；独立 outbox 提供按消费者的租约/确认/死信追踪，消费者仍按 event_id 去重。`events --after` 可查阅事件。库使用者结束运行后应调用 `Engine::shutdown().await` 等待资源回收。

多进程语义限同机本地 SQLite：同一数据库中的同一流程实例由文件锁保护，跨进程重复驱动返回 Busy；不同根流程实例可由不同进程并发驱动，但 `BEGIN IMMEDIATE` 写事务串行化。SQLite 锁争用等待配置为 5 秒，首次启用 WAL 的 Busy/Locked 另做总计约 5 秒的有界重试；这不是单次流程的总超时，也不保证高争用时全部操作成功。M1 不支持多设备通过网络文件系统共享该数据库；大规模并发和分布式存储需另行设计。

ACP 会话协调锁是进程内锁；同流程的跨进程驱动由上述文件锁保护，但它不提供跨流程实例、跨数据库共享同一 Agent 会话的全局互斥；这种共享不受支持，也不保证adapter会拒绝重复resume。loop_region仅在同一流程内按角色显式LoopSessionTransfer转交节点owner，仍受文件锁和唯一owner校验约束。

## 定义与输出规则

- 接受 agent/gate/approval/code，agent可声明fan_out、顶层可声明有界loop_region，无隐式环；保留 start/end。条件仅在 `edges[].when`，相对 gate.input.source 解析，按顺序首个命中；唯一无条件出边必须是 default_edge。
- `fallback_edge` 属于 gate，与 default_edge 并列，只引用其出边。JSON 抽取失败产生 structured=null，Agent 仍成功；缺 fallback 则流程失败，绝不为抽取失败重跑 Agent。
- 插值支持 `{{flow.input.*}}` 与 `{{nodes.<id>.output.*}}`。缺失输入报错，对象转 JSON，不二次展开注入值中的模板。
- json_final 取累积 agent_message_chunk 文本的最后一个 JSON 代码块，按本地 draft-07 schema 校验。合法 JSON null 与抽取失败可区分。thought/tool 文本不混入最终文本。
- DSL 支持比较、and/or/not、in 字面量列表、exists、括号；缺失/null 比较为未知，not 不把未知变成通过。无函数调用、赋值或外部 IO。
- 实例冻结定义、runtime、schema 和输入。瞬态错误才 attempt+1，input_snapshot 不变；终态不可变，迟到事件只追加审计。当前未完成请求在恢复时可能重发，Agent 侧是 at-least-once；副作用幂等由节点任务约定承担，`dev.done` 只是演示约定。
- M1 的 `limits` 只支持 timeout 和 retry；采集 token usage 不等于预算控制。口径已按F-2定稿，token/成本告警与面板留2.2，M2不实现引擎财务熔断；显式 `limits.budget` 在校验期报错。实际turn聚合读取flow_metering，未知分量保留完整度，父子不双计。

## 事件与计量

M1 三表 flow_instances、node_instances、event_log 保留，M2 增加数据库身份、审批请求、两张投递追踪表及 code_runs，自动迁移至 schema v4，旧事件与快照摘要不改写。事务内先追加事件再更新状态及投递引用，commit 后驱动；event_id 去重，SHA-256 prev_hash 链及实例锚点在打开/恢复时验证。整库丢失或攻击者重写整条链和全部锚点不在恢复承诺内。

`usage_update` 使用标准 prompt response 的 input/output/cache-read/cache-write，标准值优先，不叠加 `_meta` 重复计数。缺失保持 null，特别是强杀前未返回的 turn；不得将未知当成 0。下面的 SQL 查询已报告的节点/attempt 消耗，未知报告数单列：

```sql
SELECT flow_instance_id, node_instance_id,
       json_extract(payload, '$.attempt') AS attempt,
       SUM(json_extract(payload, '$.usage.input_tokens')) AS known_input,
       SUM(json_extract(payload, '$.usage.output_tokens')) AS known_output,
       SUM(json_extract(payload, '$.usage.cache_read_tokens')) AS known_cache_read,
       SUM(json_extract(payload, '$.usage.cache_write_tokens')) AS known_cache_write,
       COUNT(*) - COUNT(json_extract(payload, '$.usage.input_tokens')) AS unknown_reports
FROM event_log
WHERE kind = 'usage_update'
  AND json_extract(payload, '$.source') != 'pending_turn'
GROUP BY flow_instance_id, node_instance_id, attempt;
```

Agent 计量语义依其报告；跨恢复的未返回 turn 不能凭空重建 token 拆分。完整工具更新保留在 session_update 事件，文本及 rawInput/rawOutput 日志脱敏；完整输入、信封、恢复凭证及摘要在 SQLite 状态中为明文，须保护数据库访问。

F-8 保留已有敏感键与已知秘密保护，只在新增事件入库时增强模式识别；指纹始终取脱敏前原文。引擎生成的控制摘要/路由字段按准确路径保留，任意 Agent 元数据的同名字段或 schema 自由文本没有通用豁免。模式可能遮蔽文档占位值等非秘密；编码或拆分的凭据、破损 PEM 和未匹配的格式不保证识别。既有事件为保持审计链不重新脱敏，旧历史中的未知凭据仍可能经 events/outbox 导出，不能把此增强当作历史清洗或数据库访问控制。

## 工作区能力边界与发布

`workdir_policy` 是工作区约束（协议层）：fs 请求立即做目录白名单、deny 和链接校验，默认拒绝写；开发节点可显式 auto_approve。未声明 terminal 能力，其请求拒绝。该约束不能限制 Agent 自带 shell/内置工具，也不消除外部进程替换链接的竞争窗口。OS 级加固不在当前 PoC 范围。

源代码可独立构建；发布前仍需实际运行目标平台 CI，设置真实仓库和保密安全报告渠道，再审查发布内容。当前没有发布到 registry，`publish=false`。维护说明见 [CONTRIBUTING.md](CONTRIBUTING.md)、[CHANGELOG.md](CHANGELOG.md)、[SECURITY.md](SECURITY.md)。
