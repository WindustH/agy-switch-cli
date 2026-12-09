# 代码来源溯源、署名与结构性修改说明（`PROVENANCE.md`）

> **合规声明**：本文档旨在履行 **知识共享 署名-非商业性使用-相同方式共享 4.0 国际公共许可证（`CC-BY-NC-SA-4.0`）** 第 3(a) 条（署名 / Attribution）与第 3(b) 条（相同方式共享 / ShareAlike）规定的衍生作品说明义务。本文档属于工程来源记录，不构成专业法律意见。

---

## 1. 上游来源与许可证信息

- **上游项目名称**：`agy-switch`（“Local Antigravity account switching and usage dashboard”）
- **上游公开仓库**：<https://github.com/anglee0323/agy-switch>
- **上游仓库维护者 / 署名**：`anglee0323` 及 `agy-switch` 项目贡献者（上游 `src-tauri/Cargo.toml` 声明 `authors = ["you"]`）
- **提炼基线提交（Commit SHA）**：[`e5c8eaf5f7d24b6609a33956cdff5103fd9e61ad`](https://github.com/anglee0323/agy-switch/commit/e5c8eaf5f7d24b6609a33956cdff5103fd9e61ad)（对应上游版本 `4.10.15`）
- **适用许可证**：[Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (`CC-BY-NC-SA-4.0`)](https://creativecommons.org/licenses/by-nc-sa/4.0/) —— 官方完整英文法律文本逐字节原样保留于仓库根目录 [`LICENSE`](LICENSE) 文件中（SHA-256：`6f0afc78b16f446941c6201dcc0a53e1d19dcb96b9fc2ccb497b1bf029aa3512`）。
- **非商业性使用限制（NonCommercial）**：根据 `CC-BY-NC-SA-4.0` 许可条款，对本项目的复制、改编与分发**仅限于非商业目的**。任何商业发行、付费托管服务或企业商业环境使用，均须事先向上游著作权人另行取得书面商业授权；严禁将衍生作品改标为 MIT / Apache-2.0 或宣称无商业使用限制。

---

## 2. 衍生重构范围（`agy-switch` → `agy-switch-cli`）

`agy-switch-cli` 是从混合桌面工程 `agy-switch`（基线 `e5c8eaf5f7d24b6609a33956cdff5103fd9e61ad`）中提炼核心领域知识并面向 **Linux 无头环境（SSH、容器、CI）** 全面重构的独立单包 Rust CLI 工程。

在提炼过程中，彻底剥离并排除了以下桌面端耦合及无效代码：
- `tauri` 框架、GTK / WebKitGTK / X11 / Wayland 图形界面与系统托盘模块；
- 桌面端 IDE 的 `state.vscdb` SQLite 数据库注入与 Protobuf 编解码模块；
- 桌面设备指纹伪造（`DeviceProfile`）与客户端网页脚本注入模块；
- 上游仓库中未挂载进模块树的孤立实验文件（如 `src-tauri/src/cli/agy_session 2.rs`）。

---

## 3. 模块映射与结构性修改台账（同步至 `v1.4.2`）

本表反映相对上游基线 `e5c8eaf5` 的当前模块对应关系与主要结构演进（`v1.4.0–v1.4.2` 进一步按比例防御口径拆除了超范围的同 UID 竞态防御、自定义只读 SQLite VFS 与 `comfy-table`，升级 `secret-service 6.0.0` / `zbus 6.6.0`，并将大型单文件按职责拆分为目录模块）。

| 上游参考路径（基线 `e5c8eaf5`） | 新工程 `agy-switch-cli` 模块 | 重构内容与当前实现口径 |
| :--- | :--- | :--- |
| `src-tauri/src/models/{account,token,quota}.rs` | `src/domain/{mod,account,clock,config,token,quota}.rs` | 拆分为带显式 `schema_version: 1` 的无头领域模型（`StoreIndex`、`AccountRecord`、`TokenRecord`、`PendingAuthRecord`、`QuotaObservation`、`HeadlessConfig`、`TransferBundle`）与可注入 `Clock` 抽象；`domain/mod.rs` 承载中立 `hex_encode` 工具。记录结构化禁用原因 `DisableReasonCode`、实际获授权限 `granted_scopes`、本地切入/切出时间戳（`last_switched_in_at` / `last_switched_out_at`）、内联最近 `512` 条 `previous_refresh_token_digests` FIFO 摘要（静默忽略旧版磁盘残留溢出谱系目录与 `auth_sequence.json`）及单环境来源 `source_env`；移除 `subscription_tier` / `tier_source_env` 字段并对历史文件保持反序列化静默兼容；为凭据及含密配置实现脱敏 `fmt::Debug`。 |
| `src-tauri/src/modules/auto_switch.rs`（校验与 `remaining` 算法） | `src/domain/quota.rs` | 纯函数化提炼四态配额评估 `QuotaEval`（`Known`、`Unknown`、`Stale`、`Unavailable`），直接按官方 `/usage` 实际返回的 `Weekly` 与 `5h` 桶评估（无 `5h` 桶时直接按 `Weekly` 评估，不再依赖层级推断，缺失 `quota_groups` 时归入 `"unknown_pool"`）；支持独立周池、`reset_time <= now` 判过期（`Stale`）及满额未消耗桶的 Unix Epoch 0 重置时间归一化。 |
| `src-tauri/src/cli/switch_lock.rs` | `src/store/locks.rs` | 基于 Rust 1.89 稳定的 `std::fs::File::try_lock()` / `unlock()` 收拢为两级零 `unsafe` 锁：<br>1. `L1 ActiveSlotLock` 按规范目标槽位路径（`cli` 或 `app`）求 SHA-256 锁定 `~/.cache/agy-switch-cli/locks/slot-<sha256>.lock`（另含 `keyring.lock`），覆盖跨 `--data-dir` 互斥并隔离两个槽位，不在 `~/.gemini/` 目录写入锁文件。<br>2. `L3 StoreWriteLock` 仅暴露同步闭包接口，避免跨 `.await` 持锁。 |
| `src-tauri/src/utils/fs.rs`<br>`src-tauri/src/modules/cli_credentials.rs` | `src/store/fs_atomic.rs`<br>`src/paths.rs`<br>`src/session/{backend,payload,journal}.rs` | `fs_atomic.rs` 采用纯 `std::fs` 实现（零 `unsafe`）：`0700` 受管目录（仅剥离 `0o077` 保留属主既有 `0500` 只读位）、`0600` 临时文件 + 文件 `sync_all` + `rename` / `hard_link` `create_new`（`EOPNOTSUPP`/`ENOSYS` 回退 `OpenOptions::create_new`）+ 父目录 `fsync`，以及 `O_NOFOLLOW \| O_NONBLOCK` 8 MiB 有界普通文件读；合法符号链接基础目录（`HOME`、`~/.gemini`、XDG 目录与备份目录）照常放行。支持 `--slot auto\|cli\|app`（双槽共存时退出码 `2` 拒绝盲猜）覆盖官方 `agy` CLI 槽位与 Antigravity App 2.x 独立/WSL 槽位（`~/.gemini/jetski-standalone-oauth-token`，`WireToken` / `WirePayload` 统一编解码并保留 `agy 1.5+` 紧凑 `id_token_email`、`token.expires_in` 与 43 位 Base64URL `writer_id`）。提供 `auto`、`dual`、`file`、`keyring` 四种凭据后端模式（`auto` 探测先只读调用 D-Bus `ListNames` / `ListActivatableNames` 不唤醒休眠钥匙串、不主动解锁，已运行锁定态下写路径故障关闭返回退出码 `8`；基于 `SO_PEERCRED` 与 `/proc/self` 校验同 UID；`run_dbus` 统一超时收敛为只读退出 `8`、写删退出 `7`）。`journal.rs` 采用按槽分文件单阶段写前日志（`state/switch_journal.json` 与 `state/switch_journal_app.json`，`#[serde(deny_unknown_fields)]`）：匹配目标补提交并清志、匹配前置清志，其余异常或外部新登录保留现场并返回退出码 `7`（`recovery_incomplete`）。 |
| `src-tauri/src/modules/{account,migration}.rs` | `src/store/{repository,transfer}.rs` | 采用独立数据目录（`~/.local/share/agy-switch-cli`），提供旧桌面版只读迁移 `--from-legacy`、默认跳过重复账号的导入保护（显式 `--overwrite` 校验内联最近 `512` 条已淘汰令牌摘要）、非普通文件/FIFO 导入退出码 `2` 守卫、`switch` 同一 `L3` 事务记录切出/切入时间戳、删号同步清理索引，以及强制 `--include-secrets` 与 `0600` 权限的私有导出。 |
| `src-tauri/src/constants.rs`<br>`src-tauri/src/utils/{http,proxy}.rs` | `src/transport/{client,proxy,user_agent}.rs` | 定义 `HttpTransport` Trait（`HttpRequest` 与显式代理 `Debug` 脱敏清除查询串、片段与认证信息）；复用单一 `reqwest::Client` 装配策略，支持 `--proxy`、`config.json`、标准代理环境变量、`socks5h://` 远程 DNS 与基于 `url::Host` 的 Loopback 直连；移除远程版本探测与自定义伪造 `User-Agent`，保留本机官方 `agy` 路径解析（WSL2 下过滤 `/mnt/<盘符>/` 路径）及 Antigravity App / WSL2 `~/.antigravity-server/bin/<ver>/language_server` 版本只读探测。 |
| `src-tauri/src/modules/{oauth,oauth_server}.rs` | `src/oauth/{registry,flow,refresh}.rs` | 提供带 RFC 7636 PKCE（`S256`）与单值 `state` 校验的 `auth login` / `auth reauthorize`（WSL2 下 `--open-browser` 按 Google OAuth HTTPS 白名单尝试 `wslview` / `rundll32.exe`）；显式标准 OAuth 端点请求不附加自定义 `User-Agent`；`accounts add --from-local`、`switch` 与 `run` 为纯本地离线操作并执行切出前单路径凭据回采；令牌换码响应先落盘 `0600` `state/pending_auth/<uuid>.json` 再执行 `userinfo` 查询，落盘失败按 `issued_token_unpersisted` 返回退出码 `7` 并使 `auth pending --resume` 短路；通过共享借用结构体 `OAuthRuntime` 统一传递依赖上下文，遵守 RFC 6749 Client 绑定与 OAuth 错误脱敏。 |
| `src-tauri/src/modules/quota.rs` | `src/quota/official_cli.rs` | 移除对 Google 内部配额接口的直连调用，改为仅对当前官方 `cli` 活跃槽位按需委托本机官方 `agy -p "/usage" --output-format json`（`Stdio::null()`、512 KiB 有界输出、30 秒超时经 `kill_on_drop` 与 `child.kill()` 终止、未认证交互提示提前中止返退出码 `6`、显式 `--backend file` 屏蔽 D-Bus）；查额成功后顺手本地回采更新鲜或轮换后的令牌，并按响应更新 `validation_blocked`。 |
| `src-tauri/src/modules/auto_switch.rs` | `src/switching/{executor,runner}.rs` | 移除后台自动切号守护、策略、`systemd` 托管与桌面通知模块；保留纯本地离线切槽执行器（`L1` 锁内单路径有效槽位切出前回采、事务性删号与 `L3` 切入/切出时间戳记账；检测到运行中 `agy` 或 App `language_server` 时默认照常切换并提示生效时机，`--require-idle` 返回退出码 `8`）及受管包装器 `run -- agy`（仅保留 `SIGTERM` 转发）。`session/process.rs` 复用 `/proc/<pid>/stat` 中的 `comm` 与 `(pid, starttime)`，仅 `/proc` 根目录不可读时故障关闭返回 `Unverified`，个别进程项不可读时跳过；租约采用 `0600` 普通文件写入并在读取时跳过损坏文件。 |
| `src-tauri/src/cli/{mod,output,picker}.rs` | `src/main.rs`<br>`src/lib.rs`<br>`src/error.rs`<br>`src/terminal.rs`<br>`src/cli/{args,secret_input,dto}.rs`<br>`src/cli/commands/{mod,accounts,auth,ops,diagnostics,tests}.rs`<br>`src/tui/{mod,state,actions,render,detail,tests}.rs` | `src/error.rs` 统一管理退出码 `0..=8`、错误脱敏与 `pub mod codes`（集中收口 `7` 个被内部逻辑分支消费的错误码常量及 `CliError::is_code`）；`src/terminal.rs` 提供中立终端控制字符清洗、双特性显示宽度/截断与 `STDOUT_FILENO` `TIOCGWINSZ` `ioctl` 查询（避免 `crossterm 0.29` 优先读取 `/dev/tty` 在非 `setsid` 子 PTY 下读错尺寸）。`src/cli/` 基于 `args_os` 拦截非 UTF-8 参数并隐藏环境变量敏感值，移除明文 Token 位置参数、`Plan` 展示与 `subscription_tier` 输出，保持退出码 `0..=8` 与 `--json` `schema_version: 1` 向后兼容（含 `status` 与 `auth pending` 的 3 组兼容占位字段）；`cli/commands/` 将原单文件路由器拆分为薄 `dispatch` 与按域划分的子模块；`cli/secret_input.rs` 基于 `libc::termios` 与信号处理器实现无回显输入与异常恢复。`src/tui/` 拆分为状态、动作、渲染、详情与测试子模块，使用直接 UTF-8 框表渲染主表 `# \| Sel \| [ID] \| Email \| Last Used (dur) \| State`（已卸载 `comfy-table`），支持 `↑/↓` 选行、`Space` 多选、`[/]` 调序、`i` 可滚动详情卡、`r` 刷新 `cli` 活跃槽位、`l` 改备注、`e/E` 启用、`d/D` 禁用、`o/O` `0600` 明文二次确认导出与 `x`+`y` 事务删号；终端尺寸低于 `80×24` 时输出单行提示并禁用明文导出确认。 |
| `src-tauri/src/modules/native_token_stats.rs`（参考上游 `v4.10.17` `1f8085e`） | `src/stats/{mod,aggregate,render,sqlite,wire,watch,tests}.rs` | 拆分为入口/日期区间、聚合、表格渲染、SQLite 混合只读读取、Protobuf 线格式解码、`--watch` 看板与测试子模块。采用混合只读策略保障官方会话库源目录零写入：无伴生文件的已关闭库按 `file://...?mode=ro&immutable=1` 直开；存在伴生文件的活跃库将主库与 `-wal`/`-journal`（不复制源 `-shm`）以 `0600` 复制至私有 `0700` 临时目录读取，并在扫描前后复核 `(dev, ino, size, mtime)` 指纹（最多重试 `4` 次，失败计入 `unreadable_databases`）。归档库采用单轨 `HashMap` 加载（`MAX_ARCHIVE_ROWS = 200,000`），最近调用列表使用 `O(500)` 有界最小堆；模型名采用反秘密、路径、邮箱、URL、控制字符与非 ASCII 的特征过滤，不再依赖硬编码词典；支持流式 `TTFT`/`TPS`（`P10/P50/P90`）、`--source all\|cli\|app`、四组互斥时间窗口及复用 `crossterm` 输入与空闲 `stat` 指纹缓存的 `--watch`。 |
| `tests/fixtures/quota-pool-cases.json` | `tests/fixtures/quota-pool-cases.json` | 迁移并维护配额池分类与边界回归测试夹具。 |

---

## 4. 第三方依赖许可证与分发义务说明

本项目本身遵循 [`CC-BY-NC-SA-4.0`](LICENSE)，源码编译最低要求 Rust `1.89.0`（MSRV）。截至 `v1.4.2`，`Cargo.lock` 共解析 `279` 个包（含根包 `agy-switch-cli` 与 `278` 个第三方 Rust crate），覆盖 `x86_64-unknown-linux-gnu`、`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-gnu`、`aarch64-unknown-linux-musl` 四个目标及全部特性档，均通过 `cargo-deny 0.22.3`（`cargo deny check advisories bans licenses sources`）与 `cargo audit` 核验（详见 [`deny.toml`](deny.toml) 与 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)）：

- **密码学与 TLS 组件**：
  - `ring 0.17.14`（`Apache-2.0 AND ISC`，包含源自 BoringSSL 与 Fiat-Crypto 的许可声明）
  - `rustls 0.23.46`（`Apache-2.0 OR ISC OR MIT`）
  - `rustls-webpki 0.103.17`（`ISC`）
- **异步运行时、HTTP 与命令行基础库**：
  - `tokio 1.54.1`（`MIT`）
  - `reqwest 0.12.28`（`MIT OR Apache-2.0`）
  - `clap 4.6.7`（`MIT OR Apache-2.0`）
  - `serde 1.0.230` / `serde_json 1.0.157`（`MIT OR Apache-2.0`）
  - `jiff 0.2.46`（`Unlicense OR MIT`）
  - `url 2.5.9`（`MIT OR Apache-2.0`）
  - `uuid 1.29.2`（`Apache-2.0 OR MIT`）
- **默认内置与可选特性依赖**（`default = ["tui", "stats", "secret-service-backend"]`，同时保留 `--no-default-features` 最小构建）：
  - `rusqlite 0.43.0` / `libsqlite3-sys 0.40.0`（`MIT`，内嵌公共领域 SQLite3 C 源码）
  - `crossterm 0.29.0`（`MIT`，由 `tui` 与 `stats` 共用）
  - `unicode-width 0.2.3` / `unicode-segmentation 1.13.3`（`MIT OR Apache-2.0`）
  - `secret-service 6.0.0`（`MIT OR Apache-2.0`）与 `zbus 6.6.0` / `zbus_utils 6.2.0` / `zruntime 0.2.4`（`MIT`）
  - 原 `comfy-table` 及旧版 `zbus 5` 传递依赖（`zvariant`、`zbus_names`、`zvariant_derive` 等）均已移除，[`deny.toml`](deny.toml) 中 `ignore` 列表为空（零安全漏洞、零 `cargo audit` 维护告警）

**二进制发布包合规清单**：每次公开发布预编译产物时，每个 `.tar.gz` 压缩包内均须附带以下 `5` 个文件，并随 Release 提供对应 `.sha256` 与 `SHA256SUMS.txt`：
- `agy-switch-cli`：对应目标架构的静态 `musl` 可执行文件。
- [`LICENSE`](LICENSE)：`CC-BY-NC-SA-4.0` 完整英文原文（SHA-256：`6f0afc78b16f446941c6201dcc0a53e1d19dcb96b9fc2ccb497b1bf029aa3512`）。
- [`PROVENANCE.md`](PROVENANCE.md)：本溯源与署名说明文件。
- `THIRD_PARTY_NOTICES.txt`：随当版 `Cargo.lock` 生成的完整第三方依赖清单、SPDX 许可证汇总与上游仓库链接。
- `BUILD_MANIFEST.txt`：记录版本号、Git Commit SHA、锚定提交时间的 `packaged_at_utc`、可执行文件 SHA-256、`license_sha256` 与 `provenance_sha256`。
