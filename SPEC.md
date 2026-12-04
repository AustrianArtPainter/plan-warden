# Plan Warden v2.0 (Rust) — Hermetic Evidence Engine 零起点开发规范

你是一名顶级系统与基础架构工程师（对标 Bazel / Jujutsu / SQLite / Cargo 工程标准）。你的任务是在当前**全新空白仓库**中，使用 **Rust** 从零构建 **Plan Warden v2.0（内容寻址的密封证据引擎，Content-Addressed Hermetic Evidence Engine）**。

> 若仓库存在 `reference/` 目录，它仅提供宿主（Codex / Claude）Hook 事件 JSON 格式与端到端业务测试样例（如马里奥 World 1-1 示例）作为只读参考；**严禁照搬任何 v1.1 的旧架构设计与实现方式**。

---

## 0. 最高工程铁律（严禁违背）

1. **严禁伪造实现（No Stubs / No Fake Green）**：不得使用 `todo!()`、空实现、假成功或跳过安全断言来糊弄测试。若当前宿主 OS 缺少某项内核隔离能力（如旧版内核无 Landlock），必须通过清晰的 `SandboxDriver` trait 显式降级，并在运行时状态与签收证明中如实记录 `isolation_level`（`kernel_strict` / `os_profile` / `worktree_diff_only`），绝不允许静默伪装。
2. **严禁引入已淘汰的 v1.1 反模式**：
   - 严禁使用 JSON 文件锁、原子替换、状态热合并来管理并发状态；
   - 严禁在可变的主工作区直接运行验真命令，严禁使用“双短锁 CAS + 脏工作区拒签”；
   - 严禁引入手工任务权重（`weight`）、关键路径推荐、强制人工逐节点激活仪式、繁琐的 `round close / round new` 仪式；
   - 严禁“命中历史契约时允许声明更新降级为 `WARN` 放行”的后门；
   - 严禁在验真主路径中同步调用外部大模型侧车（L2 仅作为完全解耦的异步建议接口）。
3. **跨平台编译纪律**：所有平台相关系统调用（Linux `landlock`/`unshare`、POSIX `setpgid`/`killpg`、macOS `sandbox-exec`/`clonefile`、Windows Job Object / Named Pipe）必须严格通过 `#[cfg(target_os = "...")]` 与 `#[cfg(unix)]` / `#[cfg(windows)]` 隔离，保证 `cargo check` 与 `cargo test` 在当前宿主平台零告警通过。
4. **分阶段硬门禁推进**：严格按 **Phase 1 → Phase 2 → Phase 3** 执行。每完成一个 Phase，必须执行 `cargo clippy --all-targets` 和 `cargo test --workspace` 全绿，并输出本阶段验证报告后，再进入下一 Phase。

---

## 1. 技术栈与 Cargo Workspace 结构

### 核心选型（单静态二进制多入口 + 零重型系统依赖）
- **Rust Edition**：2021 或 2024（Stable 工具链，不使用 Nightly 特性）。
- **单二进制多入口 `warden`**：一个编译产物承载全部角色，极速启动（Hook 探针冷启动目标 < 3ms）：
  - `warden daemon`：单一常驻核心守护进程（客户端调用时若未运行则自动拉起 `ensure_daemon`）；
  - `warden cli` / 顶层命令（`status`、`verify`、`lease`、`proposal approve/reject`、`tag`、`web`）；
  - `warden mcp`：无状态 `stdio <-> IPC` 透明代理（供 Codex / Claude Code 调用）；
  - `warden hook`：极速零配置遥测探针，将宿主事件以非阻塞方式发往守护进程 IPC。
- **推荐核心 Crate（保持极简、无 OpenSSL / libgit2 C 依赖坑）**：
  - 异步运行时与 IPC：`tokio`（full）、`tokio-util`（CancellationToken）、`interprocess`（跨平台 Unix Domain Socket / Windows Named Pipe）；
  - 持久化：`rusqlite`（启用 `bundled` 特性，零外部 SQLite 依赖，强制开启 WAL）；
  - 序列化与配置：`serde`、`serde_json`、`serde_yaml_ng`（或兼容 YAML crate）、`clap`（derive）；
  - 密码学哈希与快照：`blake3`（高性能内容寻址与目录 Merkle 树）、`ignore`（遵循 `.gitignore` 遍历）、`reflink-copy`（APFS `clonefile` / Linux `FICLONE` 瞬间 CoW 克隆）；
  - Web 看板：`axum`（HTTP + SSE/WebSocket）；
  - AST 符号影响分析：`tree-sitter` + `tree-sitter-javascript` + `tree-sitter-typescript`（封装在 `SymbolAnalyzer` trait 后，易于扩展 Rust/Python）；
  - OS 沙箱与进程管理：`libc`（POSIX 进程组强杀）、Linux 下 `landlock`（纯 Rust syscall 绑定，零 C 依赖）。

### Cargo Workspace 目录规划
```text
plan-warden-v2/
├── Cargo.toml                  # Workspace 定义
├── crates/
│   ├── warden-core/            # 领域模型、Plan Schema、Unified DAG、Attestation、契约账本、IPC 协议类型
│   ├── warden-store/           # SQLite WAL 存储引擎、事件日志、租约表、CAS Action Cache、契约提案表
│   ├── warden-sandbox/         # CoW/Worktree 不可变快照驱动、OS 写/网络沙箱驱动、进程组强回收、动态读集加载器
│   ├── warden-analyzer/        # tree-sitter AST 符号提取与跨轮契约影响分析器、熵减空转熔断器
│   ├── warden-runner/          # 并行门禁 DAG 调度器、Fail-Fast、CAS 缓存读写、预热 Chromium CDP 池
│   ├── warden-daemon/          # 常驻守护进程（IPC RPC Server、Axum Web/SSE Server、自动租约调度、异步 L2 建议钩子）
│   └── warden-cli/             # 最终单二进制 `warden`（聚合 CLI / daemon / mcp / hook 入口）
├── tests/                      # 12 项强制对抗性端到端集成测试套件
└── reference/                  # （可选）宿主 Hook 格式说明与马里奥等真实测试夹具

2. 核心数据模型与接口契约
2.1 极简蓝图 .warden/plan.yaml（零规格税：无权重、无手工 verify_inputs）
version: 2
targets:
  - id: N1
    title: "修复暂停与失焦音频"
    scope:
      write: ["engine/pulse.mjs", "player/play.js"]
    require_human: false
    gates:
      - id: audio-unit
        cmd: "node --test qa/pulse.test.mjs qa/pause-audio.test.mjs"
        network: false
        deterministic: true

  - id: N2
    title: "打包交付单文件"
    depends_on: [N1]
    scope:
      write: ["World-1-1.html"]
    gates:
      - id: pack
        cmd: "node player/pack.mjs"
        outputs: ["World-1-1.html"]
        network: false
        deterministic: true
      - id: unit-all
        cmd: "node --test qa/*.test.mjs"
        network: false
        deterministic: true
      - id: pcm-silence
        depends_on: [pack]
        inputs_from: [pack]
        cmd: "node qa/release-silence.mjs"
        runtime: "chromium-pool"
        network: false
        deterministic: true
      - id: route-ground
        depends_on: [pack]
        inputs_from: [pack]
        cmd: "node qa/cartridge/offline.mjs --route=ground"
        runtime: "chromium-pool"
        network: false
        deterministic: true
      - id: route-bonus
        depends_on: [pack]
        inputs_from: [pack]
        cmd: "node qa/cartridge/offline.mjs --route=bonus"
        runtime: "chromium-pool"
        network: false
        deterministic: true

2.2 SQLite WAL 表结构（唯一真理源）
连接初始化时强制执行：
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

必须建立以下 5 张核心表：
events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, event_type TEXT NOT NULL, target_id TEXT, actor TEXT NOT NULL, payload_json TEXT NOT NULL) — 单调递增不可变审计日志。
leases (lease_id TEXT PRIMARY KEY, target_id TEXT NOT NULL UNIQUE, holder TEXT NOT NULL, worktree_path TEXT NOT NULL, scope_write_json TEXT NOT NULL, base_tree_hash TEXT NOT NULL, status TEXT NOT NULL, spin_fingerprint TEXT, spin_count INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL) — 支持无路径交集的多任务并行签发租约；存在写范围交集时自动互斥排队。
action_cache (cache_key TEXT PRIMARY KEY, gate_id TEXT NOT NULL, exit_code INTEGER NOT NULL, stdout_hash TEXT NOT NULL, artifact_hashes_json TEXT NOT NULL, read_set_json TEXT NOT NULL, duration_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL) — 内容寻址门禁缓存。
attestations (attestation_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, source_tree_hash TEXT NOT NULL, artifact_hashes_json TEXT NOT NULL, gate_proofs_json TEXT NOT NULL, contract_lock_hash TEXT NOT NULL, isolation_level TEXT NOT NULL, valid INTEGER NOT NULL DEFAULT 1, created_at_ms INTEGER NOT NULL) — SLSA 风格密码学签收证明链。
contract_proposals (proposal_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, lease_id TEXT NOT NULL, impacted_contracts_json TEXT NOT NULL, symbol_diff_json TEXT NOT NULL, required_regressions_json TEXT NOT NULL, status TEXT NOT NULL, approved_by TEXT, approved_at_ms INTEGER, created_at_ms INTEGER NOT NULL) — 状态枚举：pending_human | approved | rejected。
2.3 活体契约账本 .warden/contracts.lock
随项目代码存入 Git，按 contract_id 确定性字典序序列化为 JSON。
字段：id、source_target、protected_files、protected_symbols（AST 导出签名列表）、regression_gates（强制回归命令列表）、version、active: bool（支持显式版本升级与废止，防止规则无限膨胀）。
取消强制开轮/封存仪式，提供轻量可选命令 warden tag <name> 将当前全绿状态与 .warden/contracts.lock 摘要绑定至 Git Tag。
3. 五条不可破坏的工程不变量与原生 Rust 实现规范
不变量 1：不可变 CoW 快照与零 TOCTOU / ABA
自动租约与隔离施工：前置任务全部签收后，Agent 经 MCP 调用 acquire_lease(target_id) 自动获取一个独立临时 Git Worktree（位于 .warden/worktrees/<lease_id>）。若新任务与已活跃租约的 scope.write 路径存在重叠，返回 LeaseConflict 并排队；若无交集，允许真并行施工。
提交瞬间冻结快照：Agent 调用 submit_verify(lease_id) 时，立即从 Worktree 创建只读不可变快照目录 SnapshotDir：
优先使用 reflink-copy（macOS APFS clonefile / Linux Btrfs/XFS FICLONE）在毫秒级完成 O(1) CoW 克隆；不支持 CoW 的文件系统优雅回退为硬链接/独立隔离复制（排除 .git 与 node_modules 避免性能雪崩，对 node_modules 使用只读符号链接或挂载）。
计算 SourceTreeHash（BLAKE3 Merkle Tree）：覆盖全部受追踪文件、未忽略修改文件，并显式包含所有在 gates[].outputs 中声明的产物路径（即使该路径位于 .gitignore 中）。
产物严格绑定：门禁执行时工作目录严格限定在快照派生的隔离沙箱内；每个产出型门禁（outputs 非空）完成后立即对产物文件计算 BLAKE3(Artifact) 并锁定为只读，下游声明 inputs_from 的门禁直接绑定该精确哈希。绝不在签收时回读主工作区文件，从物理上消灭 TOCTOU、ABA 与 .gitignore 产物掉包攻击。
不变量 2：动态读集追踪与 CAS 内容寻址缓存（百倍性能 + 堵死 Reward Hacking）
零配置动态读集追踪器：
Node/JS 门禁（内嵌零外部依赖加载器）：在 warden-sandbox 中用 include_str! 内嵌极简 readset-loader.mjs，执行 node 类门禁时自动通过 NODE_OPTIONS="--import=<temp_loader_path>" 注入，Hook Module._resolveFilename、module.register 与 fs 读取 API，将门禁进程实际读取的全部仓库内直接与传递依赖文件（如间接 import 的 qa/helpers/mock.mjs、JSON 夹具、package.json）写入专属临时文件 WARDEN_READSET_OUT。
非 Node 通用命令：Linux 下优先探测 strace -e trace=file 捕获读集，不可用时回退为范围文件 + 显式声明输入，并在证明中记录 readset_mode: "dynamic" | "static_fallback"。
传递依赖防作弊：
任何对范围外测试脚本或公共测试 helper 的修改，在 Worktree Diff 检查阶段即被直接拒签；
即便在允许范围内，只要 ReadSet 中任一直接或传递依赖文件内容改变，Merkle(ReadSet) 必然变化，自动击穿旧缓存并使受影响签收失效。
CAS 缓存键公式：
CacheKey = BLAKE3(normalized_cmd || runtime_version || env_fingerprint || Merkle(ReadSet) || upstream_artifact_hashes)
防假绿灯铁律：
沙箱强制注入 TZ=UTC、LC_ALL=C 等确定性环境变量；
仅当 gate.deterministic == true && gate.network == false 时允许读写 action_cache；
对 deterministic == false 或 network == true 的门禁，强制旁路缓存，绝不缓存非确定性结果。
不变量 3：并行门禁 DAG + Fail-Fast + 进程组清零 + 预热 Chromium 池
并行调度：在 warden-runner 中构建统一门禁 DAG，所有无未满足前置依赖的门禁通过 tokio::spawn 并行执行（例如马里奥 N2 中 pack 与 unit-all 并行，pack 绿灯瞬间立即扇出并行启动 pcm-silence、route-ground、route-bonus）。
Fail-Fast：共享 CancellationToken，任一必要门禁失败或超时，立即取消所有同级与下游门禁。
零僵尸进程强回收：
Unix (#[cfg(unix)])：子进程启动前调用 setsid() / setpgid(0, 0) 独立成组；取消、超时或守护进程退出时调用 libc::kill(-pgid, libc::SIGKILL) 彻底消灭子进程及孙进程（含无头浏览器）。
Windows (#[cfg(windows)])：绑定带 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的 Job Object。
预热 Chromium CDP 池：
warden-runner 维护按需懒启动、空闲自动回收的常驻无头 Chromium 实例（--headless=new --remote-debugging-port=0）；
当门禁声明 runtime: "chromium-pool" 时，将常驻浏览器的 CDP WebSocket URL（WARDEN_CDP_WS_URL）与隔离上下文参数注入门禁环境，免去每次测试冷启动浏览器的 1~2 秒开销；若宿主未安装浏览器则优雅回退为门禁自启模式。
不变量 4：AST 符号影响分析与跨轮契约硬阻断
warden-analyzer 使用 tree-sitter 解析改动前后的源码导出声明（export function/class/const/type 及参数签名结构，不依赖脆弱正则），提取精确的 SymbolDiff。
验真时自动将本次改动的文件与 SymbolDiff 对照 .warden/contracts.lock 中所有 active == true 的契约：
一旦命中：无论 Agent 是否传递任何“更新声明”参数，一律硬阻断签收；自动在 SQLite 写入 contract_proposals（状态 pending_human）并通过 Web SSE / CLI 提示人类审批。
两段式人工签字：人类审核后执行 warden proposal approve <proposal_id>（或通过 Web 看板点击批准），引擎自动将该契约关联的全部 regression_gates 注入本次验真 DAG 并强制全部跑绿；全绿后方才生成 Attestation、更新 .warden/contracts.lock 并将 SourceTreeHash 原子快进合入主工作区。
不变量 5：原生 OS 沙箱隔离与熵减空转熔断
分级 OS 沙箱驱动（SandboxDriver trait）：
Linux (#[cfg(target_os = "linux")])：优先应用 landlock 限制写路径严格为 scope.write + 临时目录，其余仓库路径内核级只读（返回 EACCES）；对 network: false 门禁优先尝试 unshare -rn 网络命名空间隔离（无权限时优雅降级并如实标注 isolation_level）。
macOS (#[cfg(target_os = "macos")])：生成临时 Seatbelt profile 通过 sandbox-exec 限制写范围与断网（deny network*），不可用时显式降级。
通用兜底：即使内核级沙箱不可用，Worktree 隔离 + 提交时严格 scope.write 全量树 Diff 校验 + 不可变只读快照验真依然 100% 强制生效，杜绝越界文件被签收。
熵减空转熔断器：不再简单统计 Hook 次数，而是基于 BLAKE3(ast_diff_summary || normalized_last_error) 维护连续滑动窗口；当同一租约连续 3 次提交或构建报错呈现相同语义指纹（零实质收敛），立即将租约置为 suspended_spin_loop 并推送上下文告警给人类。
4. 无状态薄接口层规范
IPC 协议（守护进程 ↔ 所有客户端）：
使用长度前缀或 NDJSON 格式的轻量 JSON-RPC over Unix Domain Socket（.warden/wardend.sock）/ Windows Named Pipe。
任何客户端命令执行前调用 ensure_daemon()，若守护进程未运行则在后台静默拉起并等待 Socket 就绪（超时 2s）。
CLI（warden）：
warden init / warden status / warden lease <target_id> / warden verify <lease_id> / warden rollback <target_id> / warden proposal list|approve|reject / warden tag <name> / warden web --port 3456。
MCP 代理（warden mcp）：
标准 JSON-RPC 2.0 over stdio，暴露工具：warden_plan_overview、warden_acquire_lease、warden_submit_verify、warden_report_conflict、warden_check_status。全部请求透传至 wardend IPC，零本地状态。
极速遥测探针（warden hook）：
从 stdin 读取宿主事件 JSON，直接经 IPC 异步发送给 wardend 记录至 events 表并更新空转状态，零 YAML 解析、零文件锁，单次进程从启动到退出目标耗时 < 5ms。
Web 看板（内置 axum）：
提供轻量 REST API + /api/events SSE 实时推送 + 单页内嵌 HTML 状态面板（展示统一目标/门禁 DAG 状态、活跃租约、契约审批按钮与签收证明详情）。
L2 异步建议插件接口（非阻塞）：
仅保留解耦的 AdvisoryHook trait，在验真阻断或人工查看详情时按配置异步触发外部模型分析，绝不阻塞 submit_verify 主路径，绝不参与签收裁决。
5. 分阶段实施路线图（严格按序推进）
Phase 1：守护进程内核 + SQLite WAL + 全薄客户端
搭建 Cargo Workspace，warden-core、warden-store、warden-daemon、warden-cli。
实现 wardend IPC Server、ensure_daemon()、SQLite WAL 5 张核心表与事件日志。
实现 CLI、MCP stdio 代理、warden hook 极速探针与 axum Web/SSE 基础端点。
阶段门禁：100 并发请求风暴压测零 SQLite BUSY / 零死锁；warden hook 端到端往返 < 5ms；cargo test --workspace 全绿。
Phase 2：不可变 CoW 快照 + Worktree 自动租约 + OS 沙箱 + AST 活体契约
实现 warden-sandbox（CoW/Worktree 快照、BLAKE3 Merkle 树含 .gitignore 显式产物、跨平台 SandboxDriver、Node --import 动态读集加载器）。
实现 warden-analyzer（tree-sitter AST 符号影响分析、熵减空转熔断器）。
实现自动租约（范围无交集真并行、有交集互斥）、SLSA 风格 Attestation 签收、.warden/contracts.lock 活体账本与两段式人类审批流。
阶段门禁：TOCTOU、产物掉包、传递依赖篡改、跨轮契约硬阻断、上游回退零脏残留测试全绿。
Phase 3：并行门禁 DAG + CAS 缓存 + 预热 Chromium 池 + 性能基准
实现 warden-runner（并行门禁 DAG、Fail-Fast、进程组/Job Object 零僵尸回收、BLAKE3 action_cache、确定性旁路、预热 Chromium CDP 池）。
接入异步解耦的 AdvisoryHook 接口与内置 Web 看板页面。
补齐全部 12 项对抗性自动化测试 与端到端基准测试（含双节点 + 3 路并行扇出验收模拟）。
阶段门禁：cargo clippy --all-targets -- -D warnings 与 12 项对抗测试 100% 通过。
6. 12 项强制对抗性集成测试套件（tests/ 下 100% 自动化通过）
adversarial_01_concurrency_storm：并发拉起 50 个 warden hook 子进程 + CLI 查询 + Web SSE 订阅 + MCP 写入，验证零死锁、零 SQLite BUSY、事件 ID 严格单调无丢帧。
adversarial_02_toctou_aba_immunity：门禁运行期间，外部线程把主工作区源码从 A -> B -> A 篡改并还原，验证密封快照内门禁始终只读取冻结的 A，绝不产生脏签收。
adversarial_03_gitignored_artifact_swap：将构建产物路径加入 .gitignore，在 pack 完成后、签收前篡改主工作区同名文件，验证 Attestation 严格绑定快照内产物哈希，拒绝对被掉包文件签收。
adversarial_04_transitive_reward_hacking：a.test.mjs 间接 import helpers/assert.mjs。篡改 helpers/assert.mjs 弱化断言，验证动态读集自动捕获该传递依赖，触发范围拒绝或击穿 CAS 缓存强制重跑。
adversarial_05_contract_self_approval_block：Agent 修改受 .warden/contracts.lock 保护的导出函数并附带任意“更新声明”标志，验证系统坚决硬阻断并生成 pending_human 提案；仅当调用人类批准接口并跑通全部绑定回归门禁后才允许签收。
adversarial_06_parallel_vs_conflicting_leases：同时申请两个 scope.write 无交集任务的租约 → 双并行成功；申请与活跃租约路径重叠的任务 → 自动阻塞/互斥拒绝。
adversarial_07_rollback_zero_pollution：N1 签收后 N2 在独立 Worktree 写到一半，此时回退并重做 N1，验证 N2 半成品绝对不会污染 N1 的 Diff 与验真结果。
adversarial_08_fail_fast_zero_zombies：并行扇出 3 个长耗时子进程（含派生孙进程），令其中 1 个在 200ms 失败，验证其余 2 个进程树在 500ms 内被进程组强杀，系统中无任何残留子孙 PID。
adversarial_09_cas_cache_and_nondeterminism：无改动连续重验两次，第二次命中 CAS 缓存耗时 < 20ms；对 deterministic: false 门禁验证强制绕过缓存重新执行。
adversarial_10_daemon_sigkill_recovery：验真执行中途对 wardend 发送 SIGKILL，重启守护进程后验证 SQLite 无损坏、中断租约正确回收/标记、绝不产生虚假 verified 状态。
adversarial_11_entropy_spin_circuit_breaker：模拟 Agent 连续 3 次在无效注释改动间反复横跳且产生相同报错，验证熵减熔断器准确挂起租约。
adversarial_12_e2e_benchmark：模拟马里奥风格 N1 -> N2 (pack + unit-all 并行, pack -> 3 路扇出并行)，实测并打印：Hook 往返延迟(ms)、CoW 快照耗时(ms)、并行冷验真耗时(ms)、局部增量重验耗时(ms)、空 Diff 缓存重验耗时(ms)。
7. 最终交付报告要求
完成全部编码与测试后，输出精炼的工程交付报告：
Workspace 模块结构与最终单二进制大小；
当前宿主平台实际激活的 isolation_level 与 readset_mode；
12 项对抗性测试的逐项通过结果摘要；
adversarial_12_e2e_benchmark 的真实实测性能数据表。
现在立即开始 Phase 1：初始化 Cargo Workspace 与 warden-core / warden-store / warden-daemon / warden-cli，完成后跑通 Phase 1 全部测试并汇报，再进入 Phase 2。