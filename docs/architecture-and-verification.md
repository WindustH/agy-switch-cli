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
  - `switch` 提交成功代表目标账号凭据已完成原子写入并通过生效后端全部应有副本的回读核验。
- **运行中会话保护与故障关闭边界**：
  - 已经启动并正在运行的 `agy`（以及通过 `agy acp` 绑定的对话 Worker）与 Antigravity App 后端（`~/.antigravity-server/bin/<ver>/language_server`）均在内存中持有启动时加载的会话，本工具不会向其注入信号或篡改其内存状态。
  - 执行手动 `switch` 或在 `tui` 中按 `Enter`/`s` 切号时，若 `/proc` 已核验到与目标槽位对应的活跃进程正在运行（`cli` 槽位检测 `agy`，`app` 槽位通过 `/proc/<pid>/cmdline` 只读扫描同 UID 且含 `--override_ide_name antigravity` 与 `--subclient_type hub` 的 `language_server`），默认会立即更新凭据槽位并输出对应生效提示（如自动化脚本需要严格空闲才能切号，可传 `--require-idle` 返回退出码 `8`）。
  - 若受限环境无法完整读取 `/proc`（`RuntimeState::Unverified`），未显式传入 `--allow-running` 的手动切号与可选包装器 `run -- agy`（含检测到未受管运行中 `agy` 进程时）均严格按故障关闭拒绝改写并返回退出码 `8`。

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
| `domain/account.rs` | 账号记录 `AccountRecord`（含本地切入/切出时间戳 `last_switched_in_at` / `last_switched_out_at`）、暂存授权记录 `PendingAuthRecord`、单调世代判定纯函数与跨机备份包 `TransferBundle` 结构 |
| `domain/token.rs` | OAuth 令牌模型 `TokenRecord`（自定义 `Debug` 隐藏所有令牌字段）与 SHA-256 刷新令牌摘要计算 |
| `domain/quota.rs` | 配额池分类（`Gemini` / `ThirdParty` / `Argon`）、`OfficialCli` 纯 `quota_groups` 池级双窗口直接评估（按实际返回的 `Weekly` / `5h` 桶评估，不依赖 `subscription_tier` 推断层级）、满额未消耗桶 Epoch 0 重置时间归一化与四态配额评估纯函数 `evaluate_account_quota`（默认 `3600s` 保鲜期，并向后兼容旧 `models` 缓存与历史磁盘冗余字段） |
| `domain/config.rs` / `clock.rs` | `config.json` 配置解析（`Debug` 自动脱敏密钥与代理口令；静默忽略老版本残留 `"notifications"` / `"targets"` 等未知字段）、基于纯 Rust `jiff` 的严格 RFC 3339 / 本地时区 / `YYYY-MM-DD` 自然日工具与测试时钟 |
| `store/locks.rs` | 基于 POSIX `flock` + 线程级顺序守卫的四级单向锁实现（`L1`、`PendingAuthLock`、`L2`、`L3`） |
| `store/fs_atomic.rs` | 受管子路径符号链接拦截、`O_NOFOLLOW \| O_NONBLOCK` 有界普通文件读取、临时文件与父目录双 `fsync` 原子写入及仅在测试/调试构建启用的故障注入钩子（Release 构建编译为空操作） |
| `store/repository.rs` / `transfer.rs` | 账号库事务读写、`switch` 同一 `L3` 事务原子更新切出/切入时间戳、单调授权序号 `auth_sequence.json`、两级轮换指纹谱系归档、备份包导入导出与旧桌面端只读迁移 |
| `session/backend.rs` / `payload.rs` | 官方凭据 JSON 序列化校验（兼容 `agy 1.5+` 紧凑 `id_token_email` 与 Antigravity App 2.x `jetski-standalone-oauth-token` 的 `token.expires_in` + 43 位随机 Base64URL `writer_id`、统一 `16,384` B 与先于 `trim()` 控制字符守卫，以及空 `access_token` 传输包离线切槽）、`auto` 只读 `ListNames` 防唤醒探测、空壳 WSL2 D-Bus 告警消误报、`file` / `dual` / `keyring` 后端边界与纯本地 `--from-local` 凭据提取器 |
| `session/journal.rs` / `process.rs` | 记录 `slot_kind` 并带跨槽守卫的三阶段崩溃恢复日志 `switch_journal.json` 与写前自愈 CAS 对账机、`/proc` 故障关闭进程扫描（覆盖 `cli` 槽位 `agy` 与 `app` 槽位 `.antigravity-server/.../language_server` hub 后端）、三态 `/proc/<pid>/cmdline` 槽位目录解析（不读取 `/proc/<pid>/environ`）与双因子（`pid + starttime`）进程租约 |
| `transport/client.rs` / `proxy.rs` / `user_agent.rs` | 基于 `reqwest` + `rustls` 的 HTTP 传输抽象（标准 OAuth 请求不附加自定义 `User-Agent`）、系统代理环境变量自动规范化与异常项容错隔离（支持 `socks5h`/`socks`、裸 `host:port` 与精确 `url::Host` 本地回环直连分流）、官方 `agy` 可执行路径解析（WSL2 自动跳过 `/mnt/<盘符>/` DrvFs 包装路径）及隔离沙盒下的本机官方 `agy` / 桌面端与 WSL2 `~/.antigravity-server/bin/<ver>/language_server` 版本只读探测 |
| `oauth/registry.rs` / `flow.rs` / `refresh.rs` | 内置与自定义 OAuth 客户端注册表、PKCE（`S256`）授权流、全入口 `/token` 签发后立即 `0600` 落盘与并发防回退续期闭环（零自定义 `User-Agent`） |
| `quota/official_cli.rs` | 官方 CLI 委托查额适配器：仅对当前官方活跃槽位按需执行 `agy -p "/usage" --output-format json < /dev/null`（独立进程组、`Stdio::null()`、512 KiB 有界输出、30 秒进程组 `SIGKILL` 硬超时、未认证交互登录提示即时中止与显式 `--backend file` D-Bus 隔离），同步回采最新令牌并自动维护 `validation_blocked` 状态 |
| `switching/executor.rs` / `runner.rs` | 纯本地离线切槽执行器（`L1` 锁内切出前对称双副本回采当前槽位刷新/轮换后的令牌、事务性删号与 `L3` 切出/切入时间戳记账），以及纯本地离线 `run -- agy` 受管包装启动器（显式 `file` 后端自动隔离 D-Bus） |
| `stats/{mod,readonly_vfs,watch}.rs` | 纯离线零写入的官方本地 SQLite 会话库扫描器（`--source all\|cli\|app`，自定义 `"agy_pinned_ro"` VFS 绑定 `openat` 目录句柄）、有效归档优先与实时回退去重、逐片段独立 Protobuf 帧校验、自然日与 `--recent <N>` 有界最小堆（`O(500)`）窗口下的 `stats summary` 聚合与 `stats list` 十列明细渲染，以及基于只读 `stat` 元数据指纹跳过解码的 `--watch [SECS]` 实时终端看板 |
| `cli/*` / `tui/mod.rs` | 规范化长选项参数定义（无短参数、无隐藏兼容别名、严格 `<ID\|EMAIL>` 选择器）、单槽 `quota --refresh` 与 `refresh` 契约校验、只读 `status` 巡检（含零子进程桌面端 Antigravity App 版本探测）、无回显私密令牌读取器、物理白名单 DTO 渲染器（移除 `Plan`/`subscription_tier`，剥离 `"Models within this group:"` 前缀并按组名对齐冒号），以及顶部按池分行 `Quota` 头部（`7–13` 行自动折叠为单行摘要，`< 7` 行退化单行列表）、精简主表 `# \| Sel \| [ID] \| Email \| Last Used (dur) \| State`（带 `24h`/`12h` 上限单次停留时长）、仅在活跃 `*` 行按 `r` 刷新、`i` 可滚动详情卡片（附 `(used after snapshot · out Xm ago)` 诚实时效提示）与双行分组底栏的 SSH 交互式终端看板 |

---

## 3. 三域存储拓扑、磁盘状态文件与安全 I/O 防护

### 3.1 三域物理隔离设计

为保持官方 `agy` 目录干净，并允许同一台机器上的不同 `--data-dir` 实例安全协调对同一个官方凭据文件的访问，磁盘路径划分为三个职责分明的域：

| 存储域 | 默认路径 | 权限要求 | 存放内容与设计目的 |
| :--- | :--- | :---: | :--- |
| **1. 独立账号仓库域 (`data_dir`)** | `$XDG_DATA_HOME/agy-switch-cli`<br>（回退 `~/.local/share/agy-switch-cli`） | 目录 `0700`<br>文件 `0600` | 存放账号库、可选配置及所有内部事务状态与中下层文件锁 |
| **2. 全局锁与缓存域 (`cache_dir`)** | `$XDG_CACHE_HOME/agy-switch-cli`<br>（回退 `~/.cache/agy-switch-cli`） | 目录 `0700`<br>文件 `0600` | 存放跨 `--data-dir` 共享互斥的顶层槽位锁 `locks/slot-<sha256>.lock` 与钥匙串锁 `locks/keyring-<uid>.lock` |
| **3. 官方凭据生效位 (`active_slot`)** | `cli`：`~/.gemini/antigravity-cli/antigravity-oauth-token`<br>`app`：`~/.gemini/jetski-standalone-oauth-token` | 文件 `0600` | 官方 `agy` CLI 或 Antigravity App 2.x 独立/WSL 后端实际消费的凭据文件。本工具不在 `~/.gemini/` 内创建 `.lock` 文件，且两槽位的 `L1` 锁按规范路径分别哈希隔离 |

`data_dir` 内部文件布局如下（从 `v1.2.x` 升级残留的 `policy.json` 与 `state/daemon_state.json` 会被静默忽略，不会触发报错）：

```text
~/.local/share/agy-switch-cli/          (0700)
├── index.json                          (0600) 账号排列顺序、当前选中账号 ID 与单调版本号 revision
├── config.json                         (0600, 可选) 固定网络代理、凭据后端与自定义 OAuth 客户端配置
├── accounts/                           (0700)
│   └── <account_id>.json               (0600) 单账号令牌、配额缓存、切入/切出时间戳、授权世代与近 512 条已淘汰令牌摘要
└── state/                              (0700)
    ├── switch_journal.json             (0600, 仅切号瞬态存在) 切号事务崩溃恢复日志
    ├── auth_sequence.json              (0600) 全局单调递增的授权签发序号（摆脱系统时钟回拨影响）
    ├── pending_auth/<id>.json          (0600) 已从 Google 换出令牌但尚未完成 userinfo 入库的暂存保险箱
    ├── pending_lineage/<id>.json       (0600) 暂存记录在续期过程中产生的中间轮换摘要链
    ├── token_lineage/<id>.json         (0600) 超出 512 条上限后的历史淘汰令牌摘要溢出归档（上限 65,536 条）
    ├── leases/<pid>.json               (0600) 受管 `run -- agy` 子进程的双因子（pid + starttime）活跃租约
    └── locks/                          (0700) PendingAuthLock、L2 单账号刷新锁与 L3 仓库写锁
```

### 3.2 防御性文件 I/O 机制（`store/fs_atomic.rs`）

所有受管配置文件、账号文件与导入读取路径均经过以下四层底层防护：
- **链式自顶向下 `openat` 非符号链接目录核验**：对经可信解析后的受管根目录自顶向下逐级通过 `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` 获取真实目录句柄，受管子路径中出现符号链接或非目录项时拒绝操作（默认派生的 `HOME`、`~/.gemini` 与 XDG 基础目录允许为指向真实目录的合法符号链接）。
- **父目录句柄直开与 `(dev, ino)` 锚定**：在已校验的父目录句柄内直接调用 `openat` 打开叶子文件，并结合 `fstatat(AT_SYMLINK_NOFOLLOW)` 核对设备号与 inode 一致性，消除路径检查与实际打开之间的竞态窗口（TOCTOU）。
- **非阻塞有界普通文件读取**：使用 `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` 打开文件并验证 `file_type().is_file()`，若异常环境在状态文件路径放置了无写端命名管道（FIFO）或设备节点，可在毫秒级立即识别并报错退出，不会导致进程挂起；同时严格限制单文件最大读取字节数防止内存耗尽。
- **双 `fsync` 原子替换写入**：受管状态更新先在同一父目录下创建带随机后缀的 `0600` 临时文件，写满后对临时文件执行 `sync_all()`（`fsync`），再执行 POSIX 原子 `rename` 覆盖目标文件，最后对父目录句柄执行 `fsync`（应用层协议已由进程级 `SIGKILL` 与故障注入验证；物理掉电时序与存储介质硬件损坏的全矩阵验证见第 7.3 节边界说明）。

### 3.3 官方客户端双层凭据存储与事务性双写机制（`session/backend.rs`）

官方 `agy` CLI（及新版独立桌面端 Antigravity App）内部共用同一套双层凭据存储（`composite_token_storage.go`）与同一组 OAuth `client_id`，按以下固定优先级定位当前登录凭据：

- **第一优先级：Linux 桌面系统钥匙串（D-Bus Secret Service）**
  - 当会话中存在已校验的本机 Unix D-Bus 套接字且运行着 GNOME Keyring 或 KDE Wallet（`org.freedesktop.secrets`）时，官方 `agy` 与桌面端 Antigravity App 均优先读写钥匙串 `login` / `default` 集合中属性为 `service="gemini", username="antigravity"`（显示名 `Password for 'antigravity' on 'gemini'`）的加密条目。
  - 只要钥匙串已解锁且存在该条目，官方客户端在启动阶段直接采用钥匙串中的凭据，不再读取磁盘文件；即便手动清理磁盘上的旧凭据文件，官方客户端与本工具的钥匙串后端均能正常按第一优先级读取当前身份。
- **第二优先级：磁盘凭据文件回退层**
  - 当环境不存在桌面钥匙串（如纯无头 SSH 服务器、Docker 容器、无桌面 WSL2）、钥匙串中无对应条目，或显式指定 `file` 后端并通过可选的 `run` 自动将子进程 `DBUS_SESSION_BUS_ADDRESS` 定向至 `/dev/null` 时，`agy` CLI 回退读写 `~/.gemini/antigravity-cli/antigravity-oauth-token`（桌面端 Antigravity App 与 VS Code 中的 Antigravity 扩展插件则回退读写 `~/.gemini/jetski-standalone-oauth-token`；而常见的 `~/.gemini/oauth_creds.json` 并非官方 Antigravity App 或 `agy` CLI 读写的槽位）。
- **统一全特性发行包与四种清晰后端模式（`auto` / `dual` / `file` / `keyring`）**
  - 默认编译特性统一为 `default = ["tui", "stats", "secret-service-backend"]`，使每个目标架构仅提供单一完整的预编译纯静态二进制（`x86_64` `musl` 约 `14.4 MiB`、`aarch64` `musl` 约 `11.8 MiB`，零外部 `.so` 共享库依赖），免去服务器版与桌面版的选包负担；从源码编译时仍可通过 `--no-default-features` 构建纯 Rust 最小无头核，或按需单独组合 `tui`、`stats`、`secret-service-backend` 特性。
  - 全局 `--backend`（以及 `AGY_SWITCH_CLI_BACKEND` 与 `config.json` `"backend"`）与 `--slot`（以及 `AGY_SWITCH_CLI_SLOT` 与 `config.json` `"slot"`）协同提供边界明确的运行模式：
    - `auto`（默认）：在 `app` 槽位下直接落入纯文件模式；在 `cli` 槽位下先解析并锚定父目录句柄校验本机真实 Unix 域套接字（拒绝 `tcp:`、`unixexec:` 等非本机端点，并在连接后核对套接字 inode 与内核 `SO_PEERCRED` 有效 UID 一致），在 `1500ms` 墙钟上限内**先调用只读 D-Bus `ListNames` 核验 `org.freedesktop.secrets` 当前是否已在运行**（不触发 D-Bus 按需激活唤醒休眠的 `gnome-keyring`），确认已运行后再以只读不解锁方式探测持久化集合——检测到活跃桌面钥匙串时自动启用 `dual`，无活跃钥匙串（含空壳 WSL2 D-Bus）自动回退至 `file`；对于已运行但处于锁定态的钥匙串，只读诊断（`status` / `current`）保持零解锁并如实报告锁定态（退出码 `0`），而尝试导入或切槽写路径则维持零解锁故障关闭（退出码 `8 / keyring_locked`）。
    - 空壳 D-Bus 告警消误报：`status` 的 `D-Bus note` 探测对已校验的本机 D-Bus 会话套接字先以只读方式检查 `ListNames`，未检测到已运行服务时再查询 `ListActivatableNames`，仅当两者均明确确认不存在 `org.freedesktop.secrets`（如默认空壳 Ubuntu WSL2 `active=0, activatable=0`）或当前位于 `app` 槽位时静默消警；若总线查询本身不确定或失败，仍按保守原则保留提示。
    - `dual`：显式执行钥匙串与本地 `~/.gemini/antigravity-cli/antigravity-oauth-token` 事务性双写（仅适用 `cli` 槽位）。
    - `file`：仅读写当前解析目标槽位文件（`cli` 或 `app`），全程不连接 D-Bus 系统钥匙串。
    - `keyring`：仅读写 D-Bus Secret Service 系统钥匙串（仅适用 `cli` 槽位），不创建、修改、读取或要求本地文件存在，同时保留跨多个钥匙串集合（`login` / `default`）的日志对账与可确认安全的失败回滚保护。
  - 当通过 `--backend file`、`AGY_SWITCH_CLI_BACKEND=file` 或 `config.json` `"backend": "file"` **显式指定** `file` 后端且宿主存在桌面会话总线（`DBUS_SESSION_BUS_ADDRESS` 或 `$XDG_RUNTIME_DIR/bus`）时，可选包装器 `run` 会自动将拉起的 `agy` 子进程 `DBUS_SESSION_BUS_ADDRESS` 设为 `unix:path=/dev/null`；而默认 `--backend auto` 在无钥匙串服务器上回退至 `file` 时不会修改子进程的 `DBUS_SESSION_BUS_ADDRESS`，确保子进程内的 `systemctl --user` 不受影响。
  - 执行切号写入时，`SecretServiceSessionBackend` 在持有全局 `L1` 槽位锁与 UID 级钥匙串锁的前提下记录各应有副本（各钥匙串集合及 `dual` 模式下的磁盘文件）的前置缺失状态与摘要，依次更新并回读校验；若步骤出错，对可确认安全的受管副本按前置快照回滚并核验（在 `dual` 模式的本地文件回滚中，若既有文件耐久确认失败，执行原子覆盖写前会再次复验 D-Bus 墙钟取消门控 `MutationGate`，阻止超时后的晚写行为），仅在全部应有副本确认一致后才清理 `switch_journal.json`，不确定或分叉状态保留日志并返回退出码 `7`（后续交互式写命令在可验证的 CAS 条件下尝试对账，无法安全判定时保留现场并继续返回退出码 `7`）。

### 3.4 本地会话 SQLite 零写入统计与明细边界防护（`stats/{mod,readonly_vfs}.rs`）

`agy-switch-cli stats summary` 与 `stats list`（受默认特性 `stats` 控制，静态内嵌 `rusqlite` `bundled` SQLite3 源码）提供完全离线、源目录零写入副作用的本地 Token 聚合统计与最近调用明细查询：

- **可信目录句柄绑定与自定义零写入 VFS（`"agy_pinned_ro"`）**：
  - 拒绝相对 `HOME` 输入，所有数据库路径基于经可信解析规范化后的 `HeadlessPaths.home_dir`（支持合法符号链接的 `HOME` 与 `~/.gemini` 基础目录）绑定真实目录句柄（`~/.gemini/antigravity-cli/conversations/*.db`、`~/.gemini/antigravity/conversations/*.db` 与 `token_usage_archive.db`）；配合测试沙盒的独立环境变量与挂载边界避免访问宿主机真实会话目录，且错误消息采用固定路径类别、JSON 不导出本机绝对路径。
  - 通过注册自定义只读 VFS `"agy_pinned_ro"`，将已通过 `openat(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` 核验普通文件身份的主库描述符直接交付给 SQLite，并使 `-wal`、`-shm`、`-journal` 的每次存在性检查、打开与只读共享内存映射（`PROT_READ`）全部约束在同一 `dir_fd` 下执行，同时关闭 URI 解释并将临时存储强制置于受界进程内存（`PRAGMA temp_store = MEMORY`）。
  - 面对已正常关闭且目录中无伴生文件的 WAL 模式数据库，VFS 提供零字节虚拟只读 WAL；在支持真实 Linux OFD 共享锁（`F_OFD_SETLK`）的标准环境下同时持有 DMS 与 `WAL_READ_LOCK` 进入只读 mmap 分支。上述路径不对官方会话目录创建或修改 `-wal` / `-shm` / `-journal` 伴生文件；对于无 OFD 锁等非标准文件系统或高负载并发写入交错场景，允许读到稍旧快照、短暂退避重试或计入 `unreadable_databases` 降级，不承诺与标准环境一致的读取效果。
- **锁步流式关联、索引归档点查、有界最小堆（`O(500)`）与异常无索引预算保护**：
  - 在标准带索引的官方库与归档库上，通过 `steps` / `gen_metadata` 双游标锁步扫描、索引归档点查（同时打开的数据库句柄恒定 `<= 2`，即 `O(1)` 描述符占用）与容量上限 `500` 的有界最小堆完成聚合与最近明细筛选，无需将全量步骤或归档事件驻留内存；遇到缺少索引的异常表结构时，先仅按 `(rowid, idx)` 在显式行数预算（默认 `50,000` 行）内排序再逐行按 `rowid` 读取（避免将大 BLOB 投入 SQLite 内存排序器），超出预算时明确降级计入 `unreadable_databases`，并将目录迭代错误、损坏文件与权限/I/O 异常统一计入 `unreadable_databases`。
  - 在 SQL 层通过 `typeof(...)` 与 `octet_length(...)` 严格校验列类型与字节上限（过滤 `> 64 MiB` 的异常 `gen_metadata.data` 并区分显式 `NULL` 与超限/非 BLOB 的 `step_payload`）。
- **逐片段 Protobuf 帧校验、有效归档优先去重、统一性能采样与十列响应式明细**：
  - 零外部生成代码的内联 Protobuf 解码器施加 29 位字段号上限（`1..=536,870,911`），区分“字段缺失”与“帧/编码损坏”，在重复子消息拼接前对每个独立片段先行完成帧完整性校验，并对标量字段遵循标准 `Last-One-Wins` 语义。
  - `--source` 默认设为 `all`（无桌面服务器自动等效扫描 `cli`，桌面环境合并汇总 `cli + app`；亦支持显式指定 `cli` 或 `app`）。扫描 `all` 或 `app` 时，按 `(source_key, generation_idx)` 执行有效归档优先去重（若归档行无效则自动回退采用同键有效实时记录，且归档总额仅由三项 Token 明细重算而不依赖可空的冗余 `total_tokens` 列），并按 `antigravity/*` 与 `antigravity-cli/*` 前缀严格隔离归档记录。
  - **统一性能采样与响应式渲染（`stats summary` 与 `stats list` 共用谓词）**：
    - 两者共用同一条记录解码、事件时间与实测 `TPS`（`= live_output_tokens / live_streaming_duration`）过滤谓词：接受已完成步骤 `steps.status == 3`（`DONE`）与经压缩/清理的历史步骤 `steps.status == 5`（`CLEARED`），排除 `6`（`CANCELED`）、`12`（`INTERRUPTED`）与报错/进行中步骤，同时要求 `gen_metadata` 解码有效且无非空白的错误字符串、无非法或超限 `step_payload`、`retries == 0`、实时输出 `live_output_tokens > 0`、`ttft > 0` 且 `live_streaming_duration >= 1.0s`（兼容含工具调用与常规流式回复），状态简码覆盖 `ok` / `clr` / `err` / `canc` / `intr` / `run` / `unk` / `arch`。
    - `stats summary` 线性插值输出 `TTFT` 与 `TPS` 的 `P10 / P50 / P90` 分位值，并在 `Models` 七列表中统一展示 `Input`（总输入）、`Cached` 与一位小数 `Hit%`（存在未缓存输入时封顶 `99.9%`）。
    - `stats list` 输出十列紧凑明细表，常规窄屏保留十列并收紧时间与模型列宽，低于十列最小可读宽度的极窄终端自动切换紧凑多行块格式，避免截去 `TPS` 与 `St`。
  - 四组互斥窗口参数统一校验：`--recent <N>`（`1..=500`，`stats list` 默认 `10`）、`--range <today|yesterday|<N>d|all>`（`stats summary` 默认 `today`）、`--date <YYYY-MM-DD>` 与 `--from <YYYY-MM-DD> [--to <YYYY-MM-DD>]`。

---

## 4. 并发控制、崩溃对账与防令牌回退协议

### 4.1 四级单向锁顺序（编译期与运行期双重防死锁）

当受管启动器 `run`、交互式看板 `tui` 与命令行手动 `refresh`/`switch`/`accounts` 同时运行时，系统通过严格的单向锁获取顺序避免死锁：

```mermaid
flowchart LR
    L1["L1: ActiveSlotLock<br/>跨目录全局凭据槽位互斥锁"] --> PA["PendingAuthLock<br/>单条暂存授权生命周期锁"]
    PA --> L2["L2: AccountRefreshLock<br/>单账号异步 OAuth 刷新互斥锁"]
    L2 --> L3["L3: StoreWriteLock<br/>本地账号库同步事务写锁"]
```

- **单向获取不变量**：任何线程一旦持有低层级锁（例如已持有 `L2` 或 `L3`），若试图反向获取高层级锁（如 `L1` 或阻塞等待另一把 `PendingAuthLock`），线程局部锁栈守卫会立即在运行期拦截报错。
- **L3 纯同步闭包约束**：`with_store_write_lock` 在 Rust 类型签名上仅接受同步闭包 `FnOnce(&StoreWriteTx<'_>)`，不接受 `async` Future，从编译器层面约束持有仓库写锁期间不跨越网络 `.await` 等待。
- **锁文件持久化不删除**：所有 `.lock` 文件在释放 `flock` 时仅关闭文件描述符而不执行 `unlink`，避免并发进程锁在不同 inode 上导致互斥失效。

### 4.2 三阶段切号事务日志与崩溃恢复（`session/journal.rs`）

切换账号需要同时更新“外部官方凭据槽位（及可选系统钥匙串）”和“内部 `index.json` 与账号切入/切出时间戳记录”，这两处位于不同目录，无法用单次文件系统 `rename` 原子完成。为此系统引入了预写日志 `switch_journal.json`：

1. **阶段一（`Prepared`）**：在持有目标槽位对应 `L1` 锁的前提下，分别读取所有生效副本（磁盘槽位与可选系统钥匙串）的前置缺失状态与 SHA-256 指纹，连同事务槽位标识 `slot_kind`（`cli` / `app`，兼容老版本省略默认 `cli`）与后端标识一并在 `L3` 写锁内原子预留写入 `switch_journal.json`（若磁盘上已存在另一笔未完成或跨槽事务的日志则拒绝覆盖）；后续每次阶段推进、对账与清志均在 `L3` 写锁内复核磁盘日志的 `operation_id` 与 `slot_kind` 归属。写路径对账、`switch --dry-run` 与只读 `status` 发现当前命令目标槽位与日志 `slot_kind` 不一致时均立即按故障关闭返回退出码 `7` 并指引使用 `--slot <原槽位>` 对账，防止跨槽误写；只读 `current` 同样不执行任何写入，继续按既有查询契约返回退出码 `0`，并在人读 `Pending journal` 与 JSON `journal_status` 字段中如实报告 `recovery_incomplete`（自动化脚本若需阻断式检查应调用 `status` 或解析 `current --json` 的 `journal_status`）。
2. **阶段二（更新外部槽位并核验全部副本）**：将新账号凭据写入官方生效位（启用双写时依次更新钥匙串与磁盘文件，任一副本落盘或同步出错时同步回滚全部副本并核验），确认全部应有副本摘要均匹配 `target_slot_digest` 后推进事务阶段。其中普通切号写入 `CommittedSlot` 属于尽力而为的过渡标记，其单次写失败不阻断提交也不属于受管耐久主链；真正的耐久提交主链为“写后全副本核验 -> `L3` 写锁内索引与时间戳提交 -> 清理 `switch_journal.json`”，若期间崩溃，对账机仍按各副本实际摘要与 `target_slot_digest` 确定性判定并恢复。
3. **阶段三（提交内部索引、原子记账切入/切出时间戳并清理日志）**：获取 `L3` 写锁在同一事务内更新切出账号的 `last_switched_out_at` / `last_used`（仅当切出前槽位确为该已存账号时记录，遇到外部漂移不伪造）、切入账号的 `last_switched_in_at` / `last_used` 与 `index.json` 的 `selected_account_id`，最后在确认全部应有副本状态一致的前提下删除 `switch_journal.json`。

**崩溃恢复与多副本外部漂移保护（CAS）**：
- 若进程在阶段一刚写完、尚未改动槽位时遭遇 `SIGKILL` 或断电重启，下次对账核实全部事务副本仍匹配各自的前置状态时，清理未提交日志即可恢复（物理掉电时序未做全矩阵实测）。
- 若进程在阶段二已完成全部副本写入、`index.json` 更新前崩溃，下次对账核实全部应有副本均等于 `target_slot_digest` 时，前滚补齐 `index.json` 并清理日志。
- 若仅部分副本写入导致钥匙串与磁盘不一致：
  - 只读命令 `status` 返回退出码 `7`；
  - 交互式写命令（`switch`、`accounts` 等）在满足同后端或超集后端且通过逐集合 CAS 保护与隐藏集合校验的前提下尝试同步修复双端副本（手动 `switch` 同时基于钉扎目录 FD 清理本工具已过期的残留临时文件，若该辅助操作失败则明确报错而不伪装为已恢复）。
- 若 `switch_journal.json` 内容损坏、schema 版本不符或副本元数据不完整/矛盾（含文件副本记录 `file.prev_uniform = false`），程序保留现场不在单后端下擅自清除（`status` 与交互式写命令均返回退出码 `7`）。
- **切出前本地凭据回采同步（Pre-Switch Sync-Back）**：由于日常 `switch` 与 `run` 均为纯本地离线写槽，令牌续期交由官方 `agy` 在运行或查额期间自主完成。因此每次在 `L1` 槽位锁内切出当前账号 A 之前，执行器会先纯本地检查当前官方槽位/钥匙串中的有效凭据：若按 `refresh_token` 指纹或按当前 `selected_account_id` 结合本地 `id_token` / `id_token_email` 大小写不敏感邮箱匹配确认为账号 A，且槽位中存在更新鲜的 `access_token` 或已轮换的 `refresh_token`，则先在 `L3` 写锁内合并回 `accounts/<A>.json`（保留 `66,048` 级已淘汰令牌谱系防回退），再原子写入目标账号 B；若槽位属于外部第三方账号则跳过回采且不伪造原账号的 `last_switched_out_at`。
- 若崩溃后用户在外部登录了第三个新账号，写前对账机不会盲目用旧快照覆盖用户刚在外部登录的新凭据，而是自动保护该外部凭据或遇到双外部冲突时保留现场返回退出码 `7`。

### 4.3 零丢码暂存、授权世代（`auth_seq`）与两级防回退谱系

若上游 OAuth 服务端在刷新或重新授权时轮换 `refresh_token`，一旦 `/token` 返回了新令牌，旧令牌可能随即作废（注：常规刷新是否实际轮换目前以 Mock 覆盖为主，真实日常刷新中的 `refresh_token_rotated` 尚未实测确认）。若在拿到新令牌之后、查询用户邮箱（`userinfo`）时发生网络中断或用户按了 `Ctrl+C`，仅驻留内存的实现会丢失新令牌。为此本工具签发成功后先落盘再请求 `userinfo`（若落盘本身失败，则返回退出码 `7` 并按既有恢复指引处置），并配合以下三项机制：

- **兑换前存储预检与签发后即时 `0600` 落盘**：日常 `switch`、`run` 切槽与 `accounts add --from-local` 均纯本地离线执行、零网络发包；而需要显式访问 Google 标准 OAuth 端点（`oauth2.googleapis.com/token`、`www.googleapis.com/oauth2/v2/userinfo`，且统一不附加自定义 `User-Agent` 头）的 `auth login`、`auth reauthorize`、裸 `refresh_token` 的 `accounts add`（TTY / `--from-file` / `--from-stdin`）及 `auth pending --resume`，在发起 `/token` 网络请求前均先通过短同步 `L3` 预检私有目录可写性并预留单调 `auth_seq`（不跨网络等待持有 `L3`）；`/token` 响应返回后第一时间将新令牌以 `0600` 权限写入 `state/pending_auth/<id>.json`（或原地合并进账号记录），随后才去请求 `userinfo` 接口（若存储故障导致兑换后未能落盘，则显式返回退出码 `7` 脱敏恢复状态）。若 `userinfo` 阶段网络断开，用户稍后运行 `auth pending --resume` 可继续完成绑定。
- **单调授权世代（`auth_seq` 与 `auth_generation`）**：每次新授权暂存时，从 `state/auth_sequence.json` 分配全局单调递增的序号 `auth_seq`；绑定入库时推进账号的 `auth_generation`（与日常凭据更新的 `token_version` 严格区分）。当一个因锁竞争滞后的旧 `pending` 记录苏醒时，在发起网络请求前和写库前都会检查世代号，一旦发现目标账号已经完成了更新一轮的授权，立即零网络开销安全退出，不会把账号回退到旧令牌。若 `reauthorize` 过程中用户误登了另一个邮箱，系统会立即为该暂存记录打上 `email_mismatch = true` 隔离标记，既不污染原账号谱系，也不误删异号有效令牌。
- **两级轮换指纹谱系（`66,048` 次历史追溯）**：账号文件内联保留最近 `512` 条已淘汰刷新令牌的 SHA-256 摘要，超出部分自动归档至 `state/token_lineage/<id>.json`（容量 `65,536` 条）。当用户拿一份几个月前导出的旧备份包执行 `accounts import --from-file <路径> --overwrite` 时，系统能准确识别出备份里的旧令牌属于已被轮换淘汰的历史祖先并予以拦截。

---

## 5. 官方 CLI 委托配额观测、四态评估与受管启动器

### 5.1 官方 CLI 委托查额协议（`quota/official_cli.rs`）

为规避直接调用 Google 内部接口与伪造请求头的风控风险，本工具已移除内部配额 HTTP 客户端与远程版本拉取逻辑，配额查询仅在用户按需触发时委托本机官方 `agy` 二进制执行：

- **仅查当前官方活跃槽位**：调用 `agy -p "/usage" --output-format json < /dev/null`（复用 `resolve_agy_executable()` 定位本机官方 `agy`，并支持自动化测试通过环境变量覆写合成替身）。该官方内置斜杠命令由本机官方 Go 客户端发出，按实测响应返回 `"conversation_id": ""`，未观测到对话落盘与 token 消耗。
- **进程组沙盒与防卡死边界**：
  - 子进程以 `Stdio::null()` 接管标准输入、独立 `process_group(0)` 运行，标准输出与标准错误均施加 `512 KiB` 有界读取上限，并设 `30` 秒进程组 `SIGKILL` 硬超时；
  - 若活跃槽位未认证或授权失效导致官方 `agy` 在 `stderr` 打印交互式登录引导链接，适配器会立即向进程组发送 `SIGKILL` 中止等待，在毫秒级返回结构化 `official_cli_auth_required` 错误（退出码 `6`）；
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

- **纯本地离线启动与双因子防 PID 复用租约（`switching/runner.rs`、`session/process.rs`）**：`run -- agy` 全程纯本地离线，不再触发 OAuth `/token` 续期（由官方 `agy` 启动时按需自行刷新）；启动子进程后读取 `/proc/<pid>/stat`（反向定位最后一个 `)` 以抵御含空格或括号的特殊进程名）提取第 22 字段内核启动时钟滴答 `starttime`，将 `(pid, proc_starttime_ticks, account_id)` 写入 `state/leases/<pid>.json`。即使子进程异常崩溃且 Linux 内核稍后复用该 PID，旧租约也会因 `starttime` 不匹配自动失效；若容器屏蔽了 `/proc` 导致进程状态无法核实，系统按**故障关闭（Fail-Closed）**拒绝盲目切号。
- **单次停留时长记账与展示边界（`AccountRecord`、`tui/mod.rs`）**：`switch` 提交同一 `L3` 事务原子记录切出账号的 `last_switched_out_at` 与切入账号的 `last_switched_in_at`（`accounts add --from-local` 同步记入 `last_switched_in_at`；外部漂移切出不伪造 `last_switched_out_at`）。`tui` 主表 `Last Used (dur)` 列在休眠账号距今 `<= 24h` 且单次停留 `<= 12h` 时附带括号时长，超过上限自动省略括号避免挂机/休眠误导；`i` 详情卡片在 `last_switched_out_at > quota.last_updated + 60s` 时诚实追加 `(used after snapshot · out Xm ago)` 提示。

---

## 6. 秘密零回显防护与终端信号安全

- **命令行与错误通道精确白名单脱敏**：
  - `accounts add` 物理上不设明文 Token 位置参数；程序入口使用 `std::env::args_os()`，遇到非法非 UTF-8 字节参数时直接返回脱敏用法错误（退出码 `2`）而不会触发 panic 或回显原始字节。
  - 自定义 `clap` 错误格式化器直接借用入口已构建的 `Command` 静态元数据派生已注册的子命令词、选项旗标、枚举值与占位符白名单（错误路径不再重建命令树或额外读取环境变量），任何未知参数、未注册选项或 `--flag=secret` 内联值一律固定替换为 `[REDACTED]`；所有含环境变量绑定的参数均启用 `hide_env_values = true`，防止 `--help` 把当前环境变量中的值打印到终端。
  - JSON 反序列化错误仅提取行号、列号与分类描述，D-Bus 未分类异常映射为固定错误类别，避免直接透传外部错误正文。
- **DTO 字段白名单与动态文本归一化**：
  - 所有对外展示与 `--json` 序列化均通过独立的只读视图结构体（`AccountViewDto`、`QuotaViewDto`、`SelectedAccountBriefDto`、`StatsViewDto`、`StatsListViewDto`）转换，结构体字段白名单不包含 `access_token`、`refresh_token`、`id_token`、`client_secret`、`validation_url` 或本机文件路径。对于源自本地数据库的 `StatsViewDto.models[].model` 与 `StatsListViewDto.items[].model`，仅放行严格匹配已知公共模型 ID 或公开家族标签语法的值，其余本地自然语言文本、无扩展名文件名、路径、邮箱、URL 或凭据前缀回退为 `"Unknown"`。
- **终端 `ECHO` 与备用屏幕信号级恢复**：
  - 无回显密码输入（`secret_input.rs`）部署 RAII `Drop` 守卫与 POSIX `sigaction` 同步信号处理器（覆盖 `SIGINT`、`SIGTERM`、`SIGHUP`、`SIGQUIT`）以在退出前恢复 `termios` 回显属性；全屏交互看板（`tui/mod.rs`）与实时统计看板（`stats/watch.rs`）部署 RAII `Drop` 守卫、异步信号退出（`SIGINT`、`SIGTERM`、`SIGHUP`）及 `SIGQUIT` 同步恢复重抛处理器，在退出前恢复 `termios` 与退出备用屏幕。

---

## 7. 跨平台构建矩阵、性能基准与诚实验收边界台账

### 7.1 四目标 × 三特性档 Release 产物实测矩阵

**基准测量环境**：Linux `x86_64`（EndeavourOS，`rustc 1.100.0` 主工具链 + 精确最低支持版本 `rustc 1.89.0` MSRV 工具链，`cargo-deny 0.22.0`，`zig 0.17.1` + `cargo-zigbuild`，`qemu-aarch64-static`；Release 编译配置为 `lto = "thin"`、`codegen-units = 1`、`strip = "symbols"`）。

| 目标三元组 (`--target`) | 精简最小核 (`--no-default-features`) | 无钥匙串裁剪档 (`--no-default-features --features tui,stats`) | 默认统一发行版 (`default`: 全特性合一) | ELF 链接属性与 `readelf` 核验结果 |
| :--- | :---: | :---: | :---: | :--- |
| **`x86_64-unknown-linux-gnu`** | `~8.2 MiB` | `~10.8 MiB` | `~13.2 MiB` | 动态链接 glibc：仅依赖 `libc.so.6`、`libm.so.6`、`libgcc_s.so.1`、`ld-linux-x86-64.so.2`（**0 桌面/GUI/外部 SQLite 库**） |
| **`x86_64-unknown-linux-musl`** | `~7.9 MiB` | `~10.0 MiB` | `~12.7 MiB` | **`static-pie` 完全静态 ELF**：无 `PT_INTERP`、**`0` 个 `NEEDED` 共享库**；本机原生三特性档全量测试通过 |
| **`aarch64-unknown-linux-musl`** | `~6.9 MiB` | `~8.9 MiB` | `~11.2 MiB` | **`statically linked` 完全静态 ARM64 ELF**：无 `PT_INTERP`、**`0` 个 `NEEDED` 共享库**；通过 QEMU 用户态端到端冒烟 |
| **`aarch64-unknown-linux-gnu`** | `~7.2 MiB` | `~9.5 MiB` | `~11.6 MiB` | 动态链接 ARM64 glibc：仅依赖基础 C/数学运行库（**0 桌面/GUI/外部 SQLite 库**）；通过 QEMU 用户态端到端冒烟 |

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
| **官方 `agy` 契约与在线协议** | 已基于隔离临时 `HOME`、合成 `AGY_SWITCH_CLI_AGY_BIN` 子进程替身、本地 HTTP/SOCKS5 Mock 服务及私有 Mock D-Bus Secret Service 完整验证官方 `agy -p "/usage" --output-format json` 委托查额、Epoch 0 满额未消耗桶归一化、未认证交互提示即时中止、切出前双副本对称本地回采同步、离线 `--from-local` 入库与 PKCE 换码（零自定义 `User-Agent`）。 | 配额刷新依赖本机已安装的官方 `agy` CLI 支持 `-p "/usage" --output-format json` 输出结构；若未来上游官方 `agy` 调整 `/usage` JSON 结构，需随版本同步更新适配器解析逻辑。 |
| **并发锁、崩溃恢复与防回退** | 已通过多轮独立代码审查，自动化测试覆盖跨目录混合后端 `L1` 锁互斥、四级锁序防死锁、`PendingAuthLock` 与 `auth_seq` 跨 pending 忙锁防回退、`email_mismatch` 异号保护、受管子路径符号链接与 FIFO 非阻塞拦截（同时支持合法符号链接的 `HOME`、`~/.gemini` 与 XDG 基础目录）、真实子进程 `SIGKILL` 崩溃日志写前可验证 CAS 对账恢复，以及两级轮换谱系防旧备份覆盖（注：当既有 `index.json` 文件内容损坏而非缺失时，写前对账拒绝盲目覆盖并保留现场供人工核查）。 | 进程级故障注入与 `SIGKILL` 测试验证了应用层协议的一致性，不等同于物理断电或底层存储介质硬件损坏场景下的全矩阵测试。 |
| **许可证与第三方依赖审计** | 完整保留 `CC-BY-NC-SA-4.0` [`LICENSE`](../LICENSE) 与 [`PROVENANCE.md`](../PROVENANCE.md)，已将全仓时间库从 `chrono` 一次性迁移至 `jiff 0.2`（移除 `RUSTSEC-2026-0543` 豁免），引入 `rusqlite 0.43`（内嵌 `SQLite 3.54+`），通过在线 `cargo deny check advisories bans licenses sources` 四项全检（0 安全漏洞）。 | 默认启用的 `secret-service-backend` 特性所用 `secret-service 5.2.0` 经 `zbus 5.19.0` 传递依赖 3 个已合并至 `zbus 6.0` 的子包（`RUSTSEC-2026-0370`/`0371`/`0372` 仓库合并维护提示，无安全漏洞；`--no-default-features` 等裁剪构建不引入该依赖链），已在 [`deny.toml`](../deny.toml) 中记录说明，待 `secret-service 6.0` 稳定发布后升级移除。 |
