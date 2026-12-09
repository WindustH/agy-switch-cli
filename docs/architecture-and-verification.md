# `agy-switch-cli` 技术架构、安全机制与验收台账

> 返回首页：[README.md](../README.md) ｜ 完整使用与部署手册：[user-guide.md](user-guide.md) ｜ 重构溯源声明：[PROVENANCE.md](../PROVENANCE.md)

本文档面向希望深入了解 `agy-switch-cli` 内部工作原理、并发安全机制、崩溃恢复协议及质量验证边界的用户与维护者，系统说明本项目的工程架构与实测验收数据。

---

## 目录

1. [设计目标与核心架构边界（做什么 / 不做什么）](#1-设计目标与核心架构边界做什么--不做什么)
2. [代码模块分层全景与职责导览](#2-代码模块分层全景与职责导览)
3. [三域存储拓扑、磁盘状态文件与安全 I/O 防护](#3-三域存储拓扑磁盘状态文件与安全-io-防护)
4. [并发控制、崩溃对账与防令牌回退协议](#4-并发控制崩溃对账与防令牌回退协议)
5. [官方 CLI 委托配额观测、四态评估与受管启动器](#5-官方-cli-委托配额观测四态评估与受管启动器)
6. [秘密零回显防护与终端信号安全](#6-秘密零回显防护与终端信号安全)
7. [跨平台构建矩阵、性能基准与诚实验收边界台账](#7-跨平台构建矩阵性能基准与诚实验收边界台账)

---

## 1. 设计目标与核心架构边界（做什么 / 不做什么）

`agy-switch-cli` 源自混合桌面项目 `agy-switch` 的领域规则提炼，但在工程架构上针对 **Linux 无头环境（远程 SSH 服务器、Docker 容器、WSL2 与自动化流水线）** 进行了从零重构。

### 1.1 核心架构取舍

| 维度 | 传统桌面端方案 | `agy-switch-cli` 无头架构设计 |
| :--- | :--- | :--- |
| **运行形态与系统依赖** | 依赖 Tauri / GTK / WebKitGTK / X11 / Wayland 及系统动态库 | **零 GUI 动态库依赖**，预编译 `musl` 二进制为纯静态单文件 ELF（`NEEDED = 0`，默认特性静态内嵌 SQLite） |
| **目标客户端范围** | 同时尝试操作桌面 App、VS Code / IDE 的 `state.vscdb` SQLite 数据库与网页注入 | **专注纯本地凭据槽位管理**：覆盖官方 `agy` CLI 槽位（`cli`）与 Antigravity App 2.x 独立/WSL 后端槽位（`app`，`~/.gemini/jetski-standalone-oauth-token`），不修改 IDE `state.vscdb`，不注入脚本，不强杀桌面窗口；`stats` 仅以纯只读方式汇总本地 `conversations/*.db` 用量 |
| **切号生效方式** | 通过强杀并重启桌面客户端进程来切换会话 | **非侵入式原子替换凭据槽位**：`cli` 槽位对切换完成后新启动的 `agy` 进程生效，`app` 槽位在关闭并重开 Antigravity App 后生效，不向正在运行中的官方进程注入信号 |
| **桌面钥匙串兼容** | 绑定系统 `libsecret` 动态库 | 统一单包内置纯 Rust `zbus` 协议栈，支持 `auto`（默认：先只读检查 D-Bus `ListNames` 防止唤醒休眠钥匙串，无活跃钥匙串或空壳 WSL2 D-Bus 自动走 `file` 且不误报，活跃桌面钥匙串自动走 `dual` 事务性双写；`app` 槽位始终纯走 `file`）、`dual`、`file`、`keyring` 四种后端模式 |

### 1.2 切号生效语义与进程边界

- **凭据生效机制**：
  - `cli` 槽位：官方 `agy` 在启动阶段读取登录凭据（存在活跃桌面 D-Bus Secret Service 的图形会话中优先查询系统钥匙串，否则读取 `~/.gemini/antigravity-cli/antigravity-oauth-token`）。
  - `app` 槽位：Antigravity App 2.x 在 WSL2 / 独立模式下直接读取 `~/.gemini/jetski-standalone-oauth-token`（`0600` 原子双 `fsync`，序列化补全 `token.expires_in` 与 43 位随机 Base64URL `writer_id`；`~/.gemini/antigravity/antigravity_state.pbtxt` 不含账号绑定，无需修改）。
  - `switch` 提交成功代表目标账号凭据已完成原子写入并在 `L3` 事务中同步更新 `index.json` 与清理日志。
- **运行中会话保护与故障关闭边界**：
  - 已经启动并正在运行的 `agy`（以及通过 `agy acp` 绑定的对话 Worker）与 Antigravity App 后端（`~/.antigravity-server/bin/<ver>/language_server`）均在内存中持有启动时加载的会话，本工具不会向其注入信号或篡改其内存状态。
  - 执行手动 `switch` 或在 `tui` 中按 `Enter`/`s` 切号时，若 `/proc` 已核验到与目标槽位对应的活跃进程正在运行（`cli` 槽位检测 `agy`，`app` 槽位通过 `/proc/<pid>/cmdline` 只读扫描同 UID 且含 `--override_ide_name antigravity` 与 `--subclient_type hub` 的 `language_server`），默认会立即更新凭据槽位并输出对应生效提示（如自动化脚本需要严格空闲才能切号，可传 `--require-idle` 返回退出码 `8`）。
  - 若受限环境无法打开或枚举 `/proc` 根目录（`RuntimeState::Unverified`），未显式传入 `--allow-running` 的手动切号与可选包装器 `run -- agy`（含检测到未受管运行中 `agy` 进程时）均按故障关闭拒绝改写并返回退出码 `8`；单个进程项因瞬时退出或权限不可读时跳过该进程，不计为不可核验。

---

## 2. 代码模块分层全景与职责导览

全工程为单一 Rust 包（无前端工程与 GUI 胶水层；启用默认 `stats` 特性时通过 `rusqlite` `bundled` 静态内嵌 SQLite3 C 源码），内部遵循单向依赖分层：

```mermaid
flowchart TD
    CLI["交互入口层<br/>src/main.rs · src/cli/* · src/tui/mod.rs"]
    APP["应用编排与只读分析层<br/>src/switching/* · src/quota/* · src/oauth/* · src/stats/*"]
    INFRA["存储、会话与传输基础设施层<br/>src/store/* · src/session/* · src/transport/*"]
    DOMAIN["纯函数领域模型层<br/>src/domain/* · src/paths.rs · src/error.rs"]

    CLI --> APP
    CLI --> INFRA
    APP --> INFRA
    APP --> DOMAIN
    INFRA --> DOMAIN
```

### 2.1 `src/` 目录模块速查表

| 模块路径 | 核心职责说明 |
| :--- | :--- |
| `main.rs` / `lib.rs` / `paths.rs` | 原始 `args_os` 非 UTF-8 安全入口、目录与槽位解析（支持 `--data-dir`、XDG 规范、`--slot auto\|cli\|app` 口径 3A 与按目标槽位路径求 SHA-256 的独立 `L1` 锁）及顶层信号退出码映射 |
| `error.rs` | 统一错误类型 `CliError`、稳定退出码枚举 `ExitCode`（`0..=8`）以及基于入口 `Command` 静态借用白名单的 `clap` 参数与 JSON 解析错误脱敏器 |
| `domain/account.rs` | 账号记录 `AccountRecord`（含本地切入/切出时间戳 `last_switched_in_at` / `last_switched_out_at` 与内联最近 512 条 `previous_refresh_token_digests` FIFO）、暂存授权记录 `PendingAuthRecord` 与跨机备份包 `TransferBundle` 结构 |
| `domain/token.rs` | OAuth 令牌模型 `TokenRecord`（自定义 `Debug` 隐藏所有令牌字段）与 SHA-256 刷新令牌摘要计算 |
| `domain/quota.rs` | 配额池分类（`Gemini` / `ThirdParty` / `Argon`）、`OfficialCli` 纯 `quota_groups` 池级双窗口直接评估（按实际返回的 `Weekly` / `5h` 桶评估，缺省池归入 `"unknown_pool"`）、满额未消耗桶 Epoch 0 重置时间归一化与四态配额评估纯函数 `evaluate_account_quota`（默认 `3600s` 保鲜期） |
| `domain/config.rs` / `clock.rs` | `config.json` 配置解析（`Debug` 自动脱敏密钥与代理口令；静默忽略老版本残留 `"notifications"` / `"targets"` 等未知字段）、基于纯 Rust `jiff` 的严格 RFC 3339 / 本地时区 / `YYYY-MM-DD` 自然日工具与测试时钟 |
| `store/locks.rs` | 基于 Rust 1.89 稳定 `std::fs::File::try_lock()` / `unlock()` 的双层文件锁实现（`L1` `ActiveSlotLock` 含全局 `keyring.lock`，与 `L3` 同步闭包 `StoreWriteLock`） |
| `store/fs_atomic.rs` | 纯 `std::fs` 安全文件原语：受管目录 `0700`（保留既有属主只读位）、叶子节点软链/非普通文件拦截、8 MiB 有界读取与 `0600` 临时文件 + 双 `fsync` 原子替换/`hard_link` 不覆盖创建（无 `unsafe`、无故障注入钩子） |
| `store/repository.rs` / `transfer.rs` | 账号库事务读写、`switch` 同一 `L3` 事务原子更新切出/切入时间戳、内联最近 `512` 条轮换指纹 FIFO 谱系（静默忽略历史溢出目录与 `auth_sequence.json`）、同步备份包导入导出与旧桌面端只读迁移 |
| `session/backend.rs` / `payload.rs` | 官方凭据 JSON 序列化与提取（兼容 `agy 1.5+` 紧凑 `id_token_email` 与 Antigravity App 2.x `jetski-standalone-oauth-token` 的 `token.expires_in` + 43 位随机 Base64URL `writer_id`、空 `access_token` 传输包离线切槽）、`auto` 只读 `ListNames` 防唤醒零解锁探测、单一超时收敛（只读返 `8`、写删返 `7`）、`SO_PEERCRED` 同 UID 校验（经 `/proc/self` 读取，零 `unsafe`）、空壳 WSL2 D-Bus 告警消误报与 `file` / `dual` / `keyring` 后端边界 |
| `session/journal.rs` / `process.rs` | 按槽分文件单阶段崩溃恢复日志（`switch_journal.json` / `switch_journal_app.json`）与故障关闭对账机、`/proc` 根目录不可读返 `Unverified` / 单 PID 不可读跳过扫描（覆盖 `cli` 槽位 `agy` 与 `app` 槽位 `.antigravity-server/.../language_server` hub 后端）与轻量双因子（`pid + starttime`）进程租约（普通 `0600` 写入、损坏跳过） |
| `transport/client.rs` / `proxy.rs` / `user_agent.rs` | 基于单一 `reqwest` + `rustls` 客户端的 HTTP 传输抽象（标准 OAuth 请求不附加自定义 `User-Agent`）、系统代理环境变量自动规范化与异常项容错隔离（支持 `socks5h`/`socks`、裸 `host:port` 与精确 `url::Host` 本地回环直连分流）、官方 `agy` 可执行路径解析（WSL2 自动跳过 `/mnt/<盘符>/` DrvFs 包装路径）及隔离临时目录下的本机 `agy` / 桌面端 `app.asar` 与 WSL2 `language_server` 版本只读探测 |
| `oauth/registry.rs` / `flow.rs` / `refresh.rs` | 内置与自定义 OAuth 客户端注册表、PKCE（`S256`）授权流、单用户 `exchange -> L3 0600 pending/<uuid>.json -> userinfo -> L3 upsert 并清理 pending` 闭环（未落盘返退出码 `7`；`--resume` 按 `(created_at, id)` 升序后写胜出） |
| `quota/official_cli.rs` | 官方 CLI 委托查额适配器：仅对当前官方活跃槽位按需执行 `agy -p "/usage" --output-format json < /dev/null`（`Stdio::null()`、512 KiB 有界输出、`kill_on_drop` + 30 秒超时 `child.kill()`、未认证交互登录提示即时中止与显式 `--backend file` D-Bus 隔离），同步回采最新令牌并自动维护 `validation_blocked` 状态 |
| `switching/executor.rs` / `runner.rs` | 纯本地离线切槽执行器（`L1` 锁内单路径有效槽位切出前回采、单阶段日志写入、事务性 `--clear-active-slot` 删号与 `L3` 切出/切入时间戳记账），以及纯本地离线 `run -- agy` 受管包装启动器（仅转发 `SIGTERM`、显式 `file` 后端自动隔离 D-Bus） |
| `stats/{mod,watch}.rs` | 纯离线零写入的混合只读 SQLite 会话库扫描器（`--source all\|cli\|app`；无伴生文件直开 `immutable=1`，活跃库私有 `0700` 副本 + 源指纹 4 次重试，零 `unsafe`）、单轨有效归档优先去重、逐片段 Protobuf 帧校验、反秘密/路径/邮箱/URL 模型名过滤、自然日与 `--recent <N>` 有界最小堆（`O(500)`）聚合与明细渲染，以及复用 `crossterm` 按键读取的 `--watch [SECS]` 实时终端看板 |
| `cli/*` / `tui/mod.rs` | 规范化长选项参数定义（无短参数、无隐藏兼容别名、严格 `<ID\|EMAIL>` 选择器）、单槽 `quota --refresh` 与 `refresh` 契约校验、只读 `status` 巡检、无回显私密令牌读取器、物理白名单 DTO 渲染器，以及最小尺寸 `80×24`（低于时显示单行 `Terminal too small (need >= 80x24; q to quit)` 并禁用明文导出确认）的 SSH 交互式终端看板 |

---

## 3. 三域存储拓扑、磁盘状态文件与安全 I/O 防护

### 3.1 三域物理隔离设计

为保持官方 `agy` 目录干净，并允许同一台机器上的不同 `--data-dir` 实例安全协调对同一个官方凭据文件的访问，磁盘路径划分为三个职责分明的域：

| 存储域 | 默认路径 | 权限要求 | 存放内容与设计目的 |
| :--- | :--- | :---: | :--- |
| **1. 独立账号仓库域 (`data_dir`)** | `$XDG_DATA_HOME/agy-switch-cli`<br>（回退 `~/.local/share/agy-switch-cli`） | 目录 `0700`<br>文件 `0600` | 存放账号库、可选配置及所有内部事务状态与中下层文件锁 |
| **2. 全局锁与缓存域 (`cache_dir`)** | `$XDG_CACHE_HOME/agy-switch-cli`<br>（回退 `~/.cache/agy-switch-cli`） | 目录 `0700`<br>文件 `0600` | 存放跨 `--data-dir` 共享互斥的顶层槽位锁 `locks/slot-<sha256>.lock` 与钥匙串锁 `locks/keyring.lock` |
| **3. 官方凭据生效位 (`active_slot`)** | `cli`：`~/.gemini/antigravity-cli/antigravity-oauth-token`<br>`app`：`~/.gemini/jetski-standalone-oauth-token` | 文件 `0600` | 官方 `agy` CLI 或 Antigravity App 2.x 独立/WSL 后端实际消费的凭据文件。本工具不在 `~/.gemini/` 内创建 `.lock` 文件，且两槽位的 `L1` 锁按规范路径分别哈希隔离 |

`data_dir` 内部文件布局如下（从旧版本升级残留的 `policy.json`、`state/daemon_state.json`、`state/auth_sequence.json`、`state/token_lineage/` 与 `state/pending_lineage/` 会被静默忽略，不会触发报错）：

```text
~/.local/share/agy-switch-cli/          (0700)
├── index.json                          (0600) 账号排列顺序、当前选中账号 ID 与单调版本号 revision
├── config.json                         (0600, 可选) 固定网络代理、凭据后端与自定义 OAuth 客户端配置
├── accounts/                           (0700)
│   └── <account_id>.json               (0600) 单账号令牌、配额缓存、切入/切出时间戳与内联近 512 条已淘汰令牌摘要 FIFO
├── locks/                              (0700)
│   └── store.lock                      (0600) L3 仓库同步写锁
└── state/                              (0700)
    ├── switch_journal.json             (0600, 仅 cli 切号瞬态存在) cli 槽位单阶段崩溃恢复日志
    ├── switch_journal_app.json         (0600, 仅 app 切号瞬态存在) app 槽位单阶段崩溃恢复日志
    ├── pending_auth/<id>.json          (0600) 已从 Google 换出令牌但尚未完成 userinfo 入库的暂存记录
    └── leases/<pid>.json               (0600) 受管 `run -- agy` 子进程的轻量双因子（pid + starttime）租约
```

### 3.2 安全文件 I/O 机制（`store/fs_atomic.rs`）

所有受管配置文件、账号文件与导入读取路径均基于纯 Rust `std::fs`（零 `unsafe`、无运行时故障注入钩子）实现：
- **私有目录权限收敛**：受管目录创建为 `0700`；对已存在目录仅剥离 group/other 权限位（`mode & 0o700`），保留属主既有只读位（如 `0500`）不静默抬权；合法符号链接形式的 `HOME`、`~/.gemini` 与 XDG 基础目录均可正常使用。
- **叶子节点类型校验与有界读取**：通过 `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` 与 `symlink_metadata` 拒绝叶子符号链接与非普通文件，并对单文件施加 8 MiB 读取上限（`MAX_STORE_FILE_BYTES`）防止异常超大文件耗尽内存。
- **双 `fsync` 原子替换与不覆盖创建**：受管状态更新先在同一父目录下创建 `0600` 临时文件（配 RAII 清理守卫），写入后调用 `sync_all()`，再经 POSIX 原子 `rename`（或安全 `hard_link` 不覆盖提交，遇到 `EOPNOTSUPP`/`ENOSYS` 回退 `OpenOptions::create_new`）落盘，最后对父目录执行 `fsync`。

### 3.3 官方客户端双层凭据存储与事务性双写机制（`session/backend.rs`）

官方 `agy` CLI（及新版独立桌面端 Antigravity App）内部共用同一套双层凭据存储（`composite_token_storage.go`）与同一组 OAuth `client_id`，按以下固定优先级定位当前登录凭据：

- **第一优先级：Linux 桌面系统钥匙串（D-Bus Secret Service）**
  - 当会话中存在已校验的本机 Unix D-Bus 套接字且运行着 GNOME Keyring 或 KDE Wallet（`org.freedesktop.secrets`）时，官方 `agy` 与桌面端 Antigravity App 均优先读写钥匙串 `login` / `default` 集合中属性为 `service="gemini", username="antigravity"`（显示名 `Password for 'antigravity' on 'gemini'`）的加密条目。
  - 只要钥匙串已解锁且存在该条目，官方客户端在启动阶段直接采用钥匙串中的凭据，不再读取磁盘文件；即便手动清理磁盘上的旧凭据文件，官方客户端与本工具的钥匙串后端均能正常按第一优先级读取当前身份。
- **第二优先级：磁盘凭据文件回退层**
  - 当环境不存在桌面钥匙串（如纯无头 SSH 服务器、Docker 容器、无桌面 WSL2）、钥匙串中无对应条目，或显式指定 `file` 后端并通过可选的 `run` 自动将子进程 `DBUS_SESSION_BUS_ADDRESS` 定向至 `/dev/null` 时，`agy` CLI 回退读写 `~/.gemini/antigravity-cli/antigravity-oauth-token`（桌面端 Antigravity App 与 VS Code 中的 Antigravity 扩展插件则回退读写 `~/.gemini/jetski-standalone-oauth-token`；而常见的 `~/.gemini/oauth_creds.json` 并非官方 Antigravity App 或 `agy` CLI 读写的槽位）。
- **统一全特性发行包与四种清晰后端模式（`auto` / `dual` / `file` / `keyring`）**
  - 默认编译特性统一为 `default = ["tui", "stats", "secret-service-backend"]`，使每个目标架构仅提供单一完整的预编译纯静态二进制（`x86_64` `musl` 约 `10.5 MiB`、`aarch64` `musl` 约 `9.3 MiB`，零外部 `.so` 共享库依赖），免去服务器版与桌面版的选包负担；从源码编译时仍可通过 `--no-default-features` 构建纯 Rust 最小无头核，或按需单独组合 `tui`、`stats`、`secret-service-backend` 特性。
  - 全局 `--backend`（以及 `AGY_SWITCH_CLI_BACKEND` 与 `config.json` `"backend"`）与 `--slot`（以及 `AGY_SWITCH_CLI_SLOT` 与 `config.json` `"slot"`）协同提供边界明确的运行模式：
    - `auto`（默认）：在 `app` 槽位下直接落入纯文件模式；在 `cli` 槽位下先校验本机真实 Unix 域套接字路径（拒绝 `tcp:`、`unixexec:`、抽象套接字、`/dev/null` 与非套接字叶子，并在连接后核对内核 `SO_PEERCRED` 对端 UID 与 `/proc/self` 有效 UID 一致），在 `1500ms` 墙钟上限内**先调用只读 D-Bus `ListNames` 核验 `org.freedesktop.secrets` 当前是否已在运行**（不触发 D-Bus 按需激活唤醒休眠的 `gnome-keyring`），确认已运行后再以只读不解锁方式探测持久化集合——检测到活跃桌面钥匙串时自动启用 `dual`，无活跃钥匙串（含空壳 WSL2 D-Bus）自动回退至 `file`；对于已运行但处于锁定态的钥匙串，只读诊断（`status` / `current`）保持零解锁并如实报告锁定态（退出码 `0`），而尝试导入或切槽写路径则维持零解锁故障关闭（退出码 `8 / keyring_locked`）。
    - 空壳 D-Bus 告警消误报：`status` 的 `D-Bus note` 探测对已校验的本机 D-Bus 会话套接字先以只读方式检查 `ListNames`，未检测到已运行服务时再查询 `ListActivatableNames`，仅当两者均明确确认不存在 `org.freedesktop.secrets`（如默认空壳 Ubuntu WSL2 `active=0, activatable=0`）或当前位于 `app` 槽位时静默消警；若总线查询本身不确定或失败，仍按保守原则保留提示。
    - `dual`：显式执行钥匙串与本地 `~/.gemini/antigravity-cli/antigravity-oauth-token` 双写（仅适用 `cli` 槽位）。
    - `file`：仅读写当前解析目标槽位文件（`cli` 或 `app`），全程不连接 D-Bus 系统钥匙串。
    - `keyring`：仅读写 D-Bus Secret Service 系统钥匙串（仅适用 `cli` 槽位），不创建、修改、读取或要求本地文件存在。
  - 当通过 `--backend file`、`AGY_SWITCH_CLI_BACKEND=file` 或 `config.json` `"backend": "file"` **显式指定** `file` 后端且宿主存在桌面会话总线（`DBUS_SESSION_BUS_ADDRESS` 或 `$XDG_RUNTIME_DIR/bus`）时，可选包装器 `run` 会自动将拉起的 `agy` 子进程 `DBUS_SESSION_BUS_ADDRESS` 设为 `unix:path=/dev/null`；而默认 `--backend auto` 在无钥匙串服务器上回退至 `file` 时不会修改子进程的 `DBUS_SESSION_BUS_ADDRESS`，确保子进程内的 `systemctl --user` 不受影响。
  - 执行切号或清槽写入时，`SecretServiceSessionBackend` 在持有全局 `L1` 槽位锁与 `keyring.lock` 的前提下，采用单一超时收敛封装（只读操作超时返回退出码 `8`，写/删操作超时返回退出码 `7` 并保留日志）：写前先检查全部集合锁定状态（`auto` 遇锁即在零修改前返回 `8 / keyring_locked`）；若任一集合在首写前遇到确定性错误且所有副本仍匹配前置摘要则清理日志并如实报错，若已修改部分集合或遇到不确定传输异常/超时或 `dual` 本地文件写入失败，则立即按故障关闭返回退出码 `7` 并保留 `switch_journal.json`。

### 3.4 本地会话 SQLite 零写入混合只读统计（`stats/{mod,watch}.rs`）

`agy-switch-cli stats summary` 与 `stats list`（受默认特性 `stats` 控制，静态内嵌 `rusqlite` `bundled` SQLite3 源码，零 `unsafe`）提供完全离线、源目录零写入副作用的本地 Token 聚合统计与最近调用明细查询：

- **混合只读打开策略（方案 C）**：
  - 拒绝相对 `HOME` 输入，所有数据库路径基于规范化后的 `HeadlessPaths.home_dir`（支持合法符号链接的 `HOME` 与 `~/.gemini` 基础目录）定位 `~/.gemini/antigravity-cli/conversations/*.db`、`~/.gemini/antigravity/conversations/*.db` 与 `token_usage_archive.db`；错误消息采用固定路径类别，JSON 不导出本机绝对路径。
  - 对**无伴生文件**（无 `-wal` / `-journal` / `-shm`）的已关闭数据库，直接以零拷贝只读不可变 URI（`file://...?mode=ro&immutable=1`）叠加 `SQLITE_OPEN_READ_ONLY`、`PRAGMA query_only = true` 与 `PRAGMA temp_store = MEMORY` 打开。
  - 对**存在伴生文件**的活跃数据库，将主库与 `-wal` / `-journal`（绝不复制源 `-shm`）以 `0600` 权限复制到私有 `0700` 临时目录中读取，并在复制前后核对源文件的 `(dev, ino, size, mtime)` 指纹；若读取窗口内源文件发生变化则短暂退避重试（最多 4 次），仍变化则降级计入 `unreadable_databases`，扫描结束由 RAII 守卫自动清理临时目录。
  - 上述路径全程不对官方会话目录创建或修改任何伴生文件，也不依赖自定义 C VFS 或 `unsafe` 代码。
- **锁步流式关联、索引归档点查、有界最小堆（`O(500)`）与异常无索引预算保护**：
  - 在标准带索引的官方库与归档库上，通过 `steps` / `gen_metadata` 双游标锁步扫描、索引归档点查（同时打开的数据库句柄恒定 `<= 2`，即 `O(1)` 描述符占用）与容量上限 `500` 的有界最小堆完成聚合与最近明细筛选，无需将全量步骤或归档事件驻留内存；遇到缺少索引的异常表结构时，先仅按 `(rowid, idx)` 在显式行数预算（默认 `50,000` 行）内排序再逐行按 `rowid` 读取（避免将大 BLOB 投入 SQLite 内存排序器），超出预算时明确降级计入 `unreadable_databases`，并将目录迭代错误、损坏文件与权限/I/O 异常统一计入 `unreadable_databases`。
  - 在 SQL 层通过 `typeof(...)` 与 `octet_length(...)` 严格校验列类型与字节上限（过滤 `> 64 MiB` 的异常 `gen_metadata.data` 并区分显式 `NULL` 与超限/非 BLOB 的 `step_payload`）。
- **逐片段 Protobuf 帧校验、有效归档优先去重、统一性能采样与十列响应式明细**：
  - 零外部生成代码的内联 Protobuf 解码器施加 29 位字段号上限（`1..=536,870,911`），区分“字段缺失”与“帧/编码损坏”，在重复子消息拼接前对每个独立片段先行完成帧完整性校验，并对标量字段遵循标准 `Last-One-Wins` 语义。
  - `--source` 默认设为 `all`（无桌面服务器自动等效扫描 `cli`，桌面环境合并汇总 `cli + app`；亦支持显式指定 `cli` 或 `app`）。扫描 `all` 或 `app` 时，按 `(source_key, generation_idx)` 执行有效归档优先去重（若归档行无效则自动回退采用同键有效实时记录，且归档总额仅由三项 Token 明细重算而不依赖可空的冗余 `total_tokens` 列），并按 `antigravity/*` 与 `antigravity-cli/*` 前缀严格隔离归档记录。
  - **统一性能采样与响应式渲染（`stats summary` 与 `stats list` 共用谓词）**：
    - 两者共用同一条记录解码、事件时间与实测 `TPS`（`= live_output_tokens / live_streaming_duration`）过滤谓词：接受已完成步骤 `steps.status == 3`（`DONE`）与经压缩/清理的历史步骤 `steps.status == 5`（`CLEARED`），排除 `6`（`CANCELED`）、`12`（`INTERRUPTED`）与报错/进行中步骤，同时要求 `gen_metadata` 解码有效且无非空白的错误字符串、无非法或超限 `step_payload`、`retries == 0`、实时输出 `live_output_tokens > 0`、`ttft > 0` 且 `live_streaming_duration >= 1.0s`（兼容含工具调用与常规流式回复），状态简码覆盖 `ok` / `clr` / `err` / `canc` / `intr` / `run` / `unk` / `arch`。
    - `stats summary` 线性插值输出 `TTFT` 与 `TPS` 的 `P10 / P50 / P90` 分位值，并在 `Models` 七列表中统一展示 `Input`（总输入）、`Cached` 与一位小数 `Hit%`（存在未缓存输入时封顶 `99.9%`）。
    - `stats list` 输出十列紧凑明细表，在 `80..94` 列下自动收紧时间与模型列宽；`--watch` 实时看板在终端低于 `80×24` 时统一显示单行过小提示。
  - 四组互斥窗口参数统一校验：`--recent <N>`（`1..=500`，`stats list` 默认 `10`）、`--range <today|yesterday|<N>d|all>`（`stats summary` 默认 `today`）、`--date <YYYY-MM-DD>` 与 `--from <YYYY-MM-DD> [--to <YYYY-MM-DD>]`。

---

## 4. 并发控制、崩溃对账与防令牌回退协议

### 4.1 双层单向锁顺序（`store/locks.rs`）

当受管启动器 `run`、交互式看板 `tui` 与命令行手动 `refresh`/`switch`/`accounts` 同时运行时，系统通过标准库 `std::fs::File::try_lock()` / `unlock()`（Rust 1.89 稳定 API，零 `unsafe`）维护简洁的双层单向锁顺序（`L1 -> L3`）：

```mermaid
flowchart LR
    L1["L1: ActiveSlotLock<br/>跨目录槽位锁 slot-<sha256>.lock（含可选 keyring.lock）"] --> L3["L3: StoreWriteLock<br/>本地账号库同步事务写锁 store.lock"]
```

- **单向获取与职责解耦**：切号与清槽按 `L1 -> L3` 顺序加锁；非槽位写操作（如 `accounts enable`、排序、备注）仅获取 `L3` 写锁，避免与进行中的 `L1` 槽位操作产生反向依赖死锁。
- **L3 纯同步闭包约束**：`with_store_write_lock` 在 Rust 类型签名上仅接受同步闭包 `FnOnce(&StoreWriteTx<'_>)`，不接受 `async` Future，从编译器层面约束持有仓库写锁期间不跨越网络 `.await` 等待。
- **锁文件持久化不删除**：所有 `.lock` 文件在释放锁时仅关闭文件描述符而不执行 `unlink`，避免并发进程锁在不同 inode 上导致互斥失效。

### 4.2 按槽分文件单阶段切号日志与崩溃恢复（`session/journal.rs`）

切换账号需要同时更新“外部官方凭据槽位（及可选系统钥匙串）”和“内部 `index.json` 与账号切入/切出时间戳记录”，这两处位于不同目录，无法用单次文件系统 `rename` 原子完成。系统按槽位分别维护单阶段预写日志（`cli` 槽位为 `state/switch_journal.json`，`app` 槽位为 `state/switch_journal_app.json`，双槽位互不阻塞）：

1. **写前单次落盘**：在持有目标槽位 `L1` 锁的前提下完成有效槽位回采，并在 `L3` 写锁内通过 `create_new` 原子写入一次 `SwitchJournal`（记录 `backend`、`target_account_id`、`outgoing_owner`、`prev_digest`、`prev_keyring_digest`、`target_digest` 与 `clear_slot` 标志，不含明文令牌，启用 `deny_unknown_fields`）。
2. **更新外部槽位**：将目标凭据写入生效后端（`file` / `dual` / `keyring`）。若写前或首写失败且全部应有副本仍匹配前置摘要（非不确定传输异常），则清理日志并如实报错；若已部分写入、超时或结果不确定，则保留日志并返回退出码 `7`。
3. **提交内部索引并清志**：在单个 `L3` 写锁事务内原子更新切出账号的 `last_switched_out_at` / `last_used`（仅当 `outgoing_owner` 确为已存账号时记录，遇到外部漂移不伪造）、切入账号的 `last_switched_in_at` / `last_used` 与 `index.json` 的 `selected_account_id`（清槽删号时执行幂等删除），最后删除对应日志文件。

**故障关闭崩溃对账规则（方案 A）**：
- **匹配目标摘要（`CommittedIndexPending`）**：全部应有副本均匹配 `target_digest`（或清槽时均干净缺失）时，`status` 返回退出码 `7`，下次写命令在 `L3` 内补提交 `index.json`（或完成删号）并清理日志。
- **匹配前置摘要（`AbortedUncommitted`）**：全部应有副本均匹配 `prev_digest` / `prev_keyring_digest` 时，下次写命令直接清理未提交日志完成回滚，不修改 `index.json`。
- **其余一切情形（`RecoveryIncomplete`）**：包括日志损坏或旧版遗留格式、`--backend` 范围不足、双写副本不一致、钥匙串锁定/不可核验，以及崩溃后用户在外部新登录了第三方账号——对账机**不静默自动修复、不覆盖外部新登录凭据**，而是保留现场并返回退出码 `7` 与明确恢复指引。
- **单路径有效槽位切出前回采（Pre-Switch Sync-Back）**：日常 `switch` 与 `run` 均为纯本地离线写槽。每次在 `L1` 锁内切出前，执行器仅读取当前**单一有效槽位**（`dual` 下取一致的钥匙串副本，钥匙串缺失时回退本地文件），若按 `refresh_token` 指纹或 `selected_account_id` + `id_token` / `id_token_email` 邮箱匹配确认为已存账号（且未命中内联 `512` 条已淘汰摘要 FIFO），则先在 `L3` 内合并更新鲜的 `access_token` 或已轮换的 `refresh_token`，再写入目标账号。

### 4.3 零丢码暂存与内联 512 条防回退谱系

若上游 OAuth 服务端在刷新或重新授权时轮换 `refresh_token`（注：日常刷新是否实际轮换尚未实测确认，详见风险契约第 7 节），在拿到新令牌后、`userinfo` 完成前发生网络中断或 `Ctrl+C` 时，仅驻留内存的实现会丢失新令牌。为此本工具保持简洁的单用户闭环：

- **签发后即时 `0600` 落盘**：`auth login`、`auth reauthorize` 与裸 `refresh_token` 的 `accounts add` 在 `/token` 响应返回后，第一时间在 `L3` 内将新令牌以 `0600` 权限写入 `state/pending_auth/<uuid>.json`，随后才请求 `userinfo`，完成后在 `L3` 内 upsert 账号并删除暂存文件；若兑换后落盘失败则显式返回退出码 `7`（`issued_token_unpersisted`）。`userinfo` 阶段中断后可运行 `auth pending --resume` 按 `(created_at, id)` 升序无损续接（遇退出码 `7` 立即短路，并发暂存按后写胜出；为保持 `schema_version: 1` `--json` 向后兼容，`auth pending --json` 保留 `auth_seq: 0` 占位字段，`status --json` 保留 `token_lineage_ok: true`、`token_lineage_error: null`、`pending_auth_ok` 与 `pending_auth_warnings: []`）。`reauthorize` 误登异号邮箱时仍标记 `email_mismatch = true` 隔离保护。
- **内联 512 条轮换指纹谱系 FIFO**：每个账号文件内联保留最近 `512` 条已淘汰刷新令牌的 SHA-256 摘要（`previous_refresh_token_digests`），在 `accounts import --from-file <路径> --overwrite` 与切出前回采时拦截近期淘汰的历史令牌覆盖现役账号；不再维护 `state/token_lineage/` / `state/pending_lineage/` 溢出归档与 `state/auth_sequence.json`（旧版残留目录与文件静默忽略）。

---

## 5. 官方 CLI 委托配额观测、四态评估与受管启动器

### 5.1 官方 CLI 委托查额协议（`quota/official_cli.rs`）

为规避直接调用 Google 内部接口与伪造请求头的风控风险，本工具已移除内部配额 HTTP 客户端与远程版本拉取逻辑，配额查询仅在用户按需触发时委托本机官方 `agy` 二进制执行：

- **仅查当前官方活跃槽位**：调用 `agy -p "/usage" --output-format json < /dev/null`（复用 `resolve_agy_executable()` 定位本机官方 `agy`，并支持自动化测试通过环境变量覆写合成替身）。该官方内置斜杠命令由本机官方 Go 客户端发出，按实测响应返回 `"conversation_id": ""`，未观测到对话落盘与 token 消耗。
- **子进程隔离与防卡死边界**：
  - 子进程以 `Stdio::null()` 接管标准输入并启用 `kill_on_drop(true)`，标准输出与标准错误均施加 `512 KiB` 有界读取上限，并设 `30` 秒硬超时（超时后调用 `child.kill()` 并回收子进程）；
  - 若活跃槽位未认证或授权失效导致官方 `agy` 在 `stderr` 打印交互式登录引导链接，适配器会立即终止子进程中止等待，在毫秒级返回结构化 `official_cli_auth_required` 错误（退出码 `6`）；
  - 当通过 `--backend file`、`AGY_SWITCH_CLI_BACKEND=file` 或 `config.json` `"backend": "file"` 显式指定纯文件后端且宿主存在桌面 D-Bus 总线时，按与 `run` 相同的隔离规则为 `agy` 子进程注入 `DBUS_SESSION_BUS_ADDRESS=unix:path=/dev/null`；
  - 执行结束后先核验并发切槽守卫（若期间外部手动切换或删除了活跃账号则直接丢弃过期观测不写回），随后纯本地回采槽位中由官方 `agy` 刷新或轮换的最新令牌，按响应自动标记或清除 `validation_blocked`。

### 5.2 四态配额评估模型与纯 `quota_groups` 直接评估（`domain/quota.rs`）

评估函数 `evaluate_account_quota` 纯函数化输出四种确定性状态，同时支持 `QuotaSourceEnv::OfficialCli`（无 `models` 列表、纯 `quota_groups` 池级评估）与旧版带 `models` 缓存向后兼容：
- **直接按 `/usage` 实际返回桶评估（移除 `subscription_tier` 推断）**：官方 `agy` `/usage` 返回不含套餐层级字段；评估器不再依赖 `subscription_tier` 推断 Free 层级，而是直接读取每个配额池实际返回的 `Weekly` 与可选 `5h` 桶（存在 `5h` 桶时取 `min(Weekly, 5h)`，仅有 `Weekly` 桶时直接按 `Weekly` 评估）。
- **满额未使用桶 Epoch 0 归一化**：官方 `agy -p "/usage"` 对尚未消耗的满额桶（`remaining_fraction >= 1.0`）会返回 `"1970-01-01T00:00:00Z"`（Unix `<= 0`）。适配器与评估器统一将其规范为空重置时间 `""`，既不误判为 `Stale("reset_deadline_passed")`，在 CLI 与 TUI 中亦清晰展示为 `—`。
- **`Known { remaining_percentage }`**：缓存在保鲜期内（默认 `<= 3600` 秒）、所有已消耗相关配额桶的 `reset_time > 当前时间`，且数据完整有效。有效剩余百分比默认在全部配额池（`all`）内取 `min(周额度, 5h 额度)` 的短板值（`Argon` 为独立周池；带 `-disabled` 后缀的模型保持未知态不借用共享池）。
- **`Stale { reason }`**：缓存距今已超过保鲜期（`stale_quota`），或任一已消耗配额桶已跨过重置时间点（`reset_deadline_passed`，在重新实测确认前不假定远端已恢复满额）。
- **`Unknown { reason }`**：尚未拉取过配额、历史升级遗留的空配额占位（`last_updated == 0`）、缺失周桶或存在冲突桶数据。
- **`Unavailable { reason }`**：账号已被禁用、处于网页安全验证阻断期，或配额访问被拒（HTTP 403）。

### 5.3 纯本地离线受管启动器 `run` 与 `Last Used (dur)` 记账

- **纯本地离线启动与轻量双因子防 PID 复用租约（`switching/runner.rs`、`session/process.rs`）**：`run -- agy` 全程纯本地离线，不再触发 OAuth `/token` 续期（由官方 `agy` 启动时按需自行刷新），仅转发 `SIGTERM`（前台终端 `SIGINT` 由内核直接送达子进程）；启动子进程后读取 `/proc/<pid>/stat`（反向定位最后一个 `)`）提取第 22 字段内核启动时钟滴答 `starttime`，将 `(pid, proc_starttime_ticks, account_id)` 以 `0600` 普通写入 `state/leases/<pid>.json`（读取时损坏租约直接跳过，不误报 `Unverified`）。即使子进程异常崩溃且 Linux 内核稍后复用该 PID，旧租约也会因 `starttime` 不匹配自动失效；仅当 `/proc` 根目录本身不可打开/枚举时按**故障关闭（Fail-Closed）**拒绝盲目切号并返回退出码 `8`。
- **单次停留时长记账与展示边界（`AccountRecord`、`tui/mod.rs`）**：`switch` 提交同一 `L3` 事务原子记录切出账号的 `last_switched_out_at` 与切入账号的 `last_switched_in_at`（`accounts add --from-local` 同步记入 `last_switched_in_at`；外部漂移切出不伪造 `last_switched_out_at`）。`tui` 主表 `Last Used (dur)` 列在休眠账号距今 `<= 24h` 且单次停留 `<= 12h` 时附带括号时长，超过上限自动省略括号避免挂机/休眠误导；`i` 详情卡片在 `last_switched_out_at > quota.last_updated + 60s` 时诚实追加 `(used after snapshot · out Xm ago)` 提示。

---

## 6. 秘密零回显防护与终端信号安全

- **命令行与错误通道精确白名单脱敏**：
  - `accounts add` 物理上不设明文 Token 位置参数；程序入口使用 `std::env::args_os()`，遇到非法非 UTF-8 字节参数时直接返回脱敏用法错误（退出码 `2`）而不会触发 panic 或回显原始字节。
  - 自定义 `clap` 错误格式化器直接借用入口已构建的 `Command` 静态元数据派生已注册的子命令词、选项旗标、枚举值与占位符白名单（错误路径不再重建命令树或额外读取环境变量），任何未知参数、未注册选项或 `--flag=secret` 内联值一律固定替换为 `[REDACTED]`；所有含环境变量绑定的参数均启用 `hide_env_values = true`，防止 `--help` 把当前环境变量中的值打印到终端。
  - JSON 反序列化错误仅提取行号、列号与分类描述，D-Bus 未分类异常映射为固定错误类别，避免直接透传外部错误正文。
- **DTO 字段白名单与模型名反敏感特征过滤**：
  - 所有对外展示与 `--json` 序列化均通过独立的只读视图结构体（`AccountViewDto`、`QuotaViewDto`、`SelectedAccountBriefDto`、`StatsViewDto`、`StatsListViewDto`）转换，结构体字段白名单不包含 `access_token`、`refresh_token`、`id_token`、`client_secret`、`validation_url` 或本机文件路径。对于源自本地数据库的 `StatsViewDto.models[].model` 与 `StatsListViewDto.items[].model`，采用反秘密、路径、邮箱、URL、控制字符与非 ASCII 特征过滤（不设硬编码模型名词典白名单，避免误杀上游新模型），命中异常特征或超长者回退为 `"Unknown"`。
- **终端 `ECHO` 与备用屏幕信号级恢复**：
  - 无回显密码输入（`secret_input.rs`）部署 RAII `Drop` 守卫与 POSIX `sigaction` 同步信号处理器（覆盖 `SIGINT`、`SIGTERM`、`SIGHUP`、`SIGQUIT`）以在退出前恢复 `termios` 回显属性；全屏交互看板（`tui/mod.rs`）与实时统计看板（`stats/watch.rs`）部署 RAII `Drop` 守卫、异步信号退出（`SIGINT`、`SIGTERM`、`SIGHUP`）及 `SIGQUIT` 同步恢复重抛处理器，在退出前恢复 `termios` 与退出备用屏幕。

---

## 7. 跨平台构建矩阵、性能基准与诚实验收边界台账

### 7.1 四目标 × 三特性档 Release 产物实测矩阵

**基准测量环境**：Linux `x86_64`（EndeavourOS，`rustc 1.100.0` 主工具链 + 精确最低支持版本 `rustc 1.89.0` MSRV 工具链，`cargo-deny 0.22.0`，`zig 0.17.1` + `cargo-zigbuild`，`qemu-aarch64-static`；Release 编译配置为 `lto = "thin"`、`codegen-units = 1`、`strip = "symbols"`）。

| 目标三元组 (`--target`) | 精简最小核 (`--no-default-features`) | 无钥匙串裁剪档 (`--no-default-features --features tui,stats`) | 默认统一发行版 (`default`: 全特性合一) | ELF 链接属性与 `readelf` 核验结果 |
| :--- | :---: | :---: | :---: | :--- |
| **`x86_64-unknown-linux-gnu`** | `~6.2 MiB` | `~8.5 MiB` | `~10.7 MiB` | 动态链接 glibc：仅依赖基础 C / 数学 / 运行时共享库（`NEEDED = 5`，**0 桌面/GUI/外部 SQLite 库**） |
| **`x86_64-unknown-linux-musl`** | `~6.1 MiB` | `~8.3 MiB` | `~10.5 MiB` | **`static-pie` 完全静态 ELF**：无 `PT_INTERP`、**`0` 个 `NEEDED` 共享库**；本机原生三特性档全量测试通过 |
| **`aarch64-unknown-linux-musl`** | `~5.3 MiB` | `~7.4 MiB` | `~9.3 MiB` | **`statically linked` 完全静态 ARM64 ELF**：无 `PT_INTERP`、**`0` 个 `NEEDED` 共享库**；通过 QEMU 用户态端到端冒烟 |
| **`aarch64-unknown-linux-gnu`** | `~5.4 MiB` | `~7.5 MiB` | `~9.5 MiB` | 动态链接 ARM64 glibc：仅依赖基础 C / 数学 / 运行时共享库（`NEEDED = 4`，**0 桌面/GUI/外部 SQLite 库**）；通过 QEMU 用户态端到端冒烟 |

### 7.2 本机原生运行性能指标（`x86_64`）

| 指标项 | 工程设计目标 | 本机实测范围（`gnu` / `musl`） | 测量方法说明 |
| :--- | :---: | :---: | :--- |
| **只读命令进程启动耗时（页缓存热态）** | `P95 < 15 ms` | **`P50 ~5.5–5.6 ms` / `P95 ~6.0–6.3 ms`** | 3 次预热后连续拉起 50 个新子进程端到端计时（含 `/proc` 实时扫描） |
| **GUI / 桌面 / `libdbus` 动态库依赖数** | `0` | **全部 Release 产物均为 `0`** | `readelf -l` + `readelf -d` 逐份静态扫描核验 |

### 7.3 验收证据范围与待外部闭环事项（诚实状态台账）

下表区分**已在自动化测试与云端 CI 中实测验证的范围**与**受运行环境限制仍需持续关注的边界事项**：

| 验证领域 | 已完成的验证范围 | 边界说明与后续关注项 |
| :--- | :--- | :--- |
| **构建、MSRV 与云端 CI 门禁** | 本机隔离沙盒与 GitHub Actions 云端（`Ubuntu 26.04` 5 项门禁作业）均已实测通过：`cargo fmt --check`、`rustc 1.100.0` 与最低 MSRV `rustc 1.89.0` 三特性档零警告 `clippy`、三特性档全量单元与集成测试（基于共享测试夹具 `tests/common/mod.rs` 与 `--test-threads=32` 并发交错压测）、`x86_64` 与 `aarch64` 纯静态 `musl` 构建及 QEMU 端到端正负向冒烟（见 [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)）。 | 云端与本机针对 `aarch64` 的自动化运行验证基于 QEMU 用户态仿真完成，不等同于原生物理 ARM64 服务器硬件上的高负载压测。 |
| **官方 `agy` 契约与在线协议** | 已基于隔离临时 `HOME`、合成 `AGY_SWITCH_CLI_AGY_BIN` 子进程替身、本地 HTTP/SOCKS5 Mock 服务及私有 Mock D-Bus Secret Service 完整验证官方 `agy -p "/usage" --output-format json` 委托查额、Epoch 0 满额未消耗桶归一化、未认证交互提示即时中止、切出前单路径有效槽位本地回采同步、离线 `--from-local` 入库与 PKCE 换码（零自定义 `User-Agent`）。 | 配额刷新依赖本机已安装的官方 `agy` CLI 支持 `-p "/usage" --output-format json` 输出结构；若未来上游官方 `agy` 调整 `/usage` JSON 结构，需随版本同步更新适配器解析逻辑。 |
| **并发锁、崩溃恢复与防回退** | 自动化测试覆盖跨目录混合后端 `L1` 锁互斥（含 `keyring.lock`）、`L1 -> L3` 双层锁解耦、`pending_auth` 落盘与 `issued_token_unpersisted` 退出码 `7` 短路、`email_mismatch` 异号保护、合法符号链接基础目录（`HOME`、`~/.gemini`、XDG 与备份目录）、只读目录 `chmod 0500` 一次性 I/O 失败路径、预置与真实子进程 `SIGKILL` 单阶段日志对账（按槽独立 `switch_journal.json` / `switch_journal_app.json`），以及内联 `512` 条 FIFO 轮换谱系防近期旧备份覆盖。 | 进程级 `SIGKILL` 与只读目录测试验证了应用层协议的一致性，不等同于物理断电或底层存储介质硬件损坏场景下的全矩阵测试。 |
| **许可证与第三方依赖审计** | 完整保留 `CC-BY-NC-SA-4.0` [`LICENSE`](../LICENSE) 与 [`PROVENANCE.md`](../PROVENANCE.md)，已将全仓时间库从 `chrono` 一次性迁移至 `jiff 0.2`（移除 `RUSTSEC-2026-0543` 豁免），引入 `rusqlite 0.43`（内嵌 `SQLite 3.54+`），通过在线 `cargo deny check advisories bans licenses sources` 四项全检（0 安全漏洞）。 | 默认启用的 `secret-service-backend` 特性所用 `secret-service 5.2.0` 经 `zbus 5.19.0` 传递依赖 3 个已合并至 `zbus 6.0` 的子包（`RUSTSEC-2026-0370`/`0371`/`0372` 仓库合并维护提示，无安全漏洞；`--no-default-features` 等裁剪构建不引入该依赖链），已在 [`deny.toml`](../deny.toml) 中记录说明，待 `secret-service 6.0` 稳定发布后升级移除。 |
