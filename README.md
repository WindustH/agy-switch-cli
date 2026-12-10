# `agy-switch-cli`

面向 Linux 无头与桌面环境（SSH、Docker、WSL2、CI）的 Antigravity CLI（`agy`）与 Antigravity App 独立/WSL 槽位多账号管理、本地用量统计与离线切号工具。

- **静态单文件发行包**：剥离 Tauri / GTK / WebKit，为对应 Linux 架构（`x86_64` / `aarch64`）提供无外部 `.so` 依赖的 `musl` 静态 ELF 二进制；默认 `--backend auto` 按本机钥匙串运行状态选择 `file` 或 `dual` 双写（已运行但锁定时写路径返回退出码 `8`）。
- **双槽位支持（`--slot auto|cli|app`）**：支持 `agy` CLI 槽位与 WSL2 / 独立版 Antigravity App 2.x 槽位，双槽位共存时拒绝盲猜并提示显式指定。
- **离线优先切号与按需查额**：已移除内部后端直连与后台守护进程；日常切号、本机槽位入库与备份导入均纯本地运行（裸 `refresh_token` 入库仍需请求 Google OAuth 端点），切出前回采已确认归属的更新鲜凭据；配额刷新仅在按需触发时委托本机官方 `agy -p "/usage"`。
- **终端粘贴回调 OAuth 登录**：CLI 端默认零端口监听，在任意可用浏览器完成 Google 授权后粘贴回调 URL 即可登录（亦支持 `--ssh` 本地回环回调）；令牌落盘采用 `0600` 权限并受防回退摘要保护。
- **TUI 看板、REPL 交互壳与本地统计**：内置 SSH 交互式看板 `tui`、短命令交互式 `repl`（支持 `ls`/`sw`/`qt`/`label`、`a1`/`@label` 选择与行内语法高亮）、自动适配 TTY/`NO_COLOR`/`CLICOLOR_FORCE` 的命令行高亮与纯本地用量统计 `stats`；切号后 `cli` 槽位对新启动的 `agy` 进程或新会话立即生效，`app` 槽位需重启 Antigravity App 生效。

> [!IMPORTANT]
> **许可证与非商业声明（`CC-BY-NC-SA-4.0`）**：本项目基于上游 [`agy-switch`](https://github.com/anglee0323/agy-switch)（基线提交 [`e5c8eaf5`](https://github.com/anglee0323/agy-switch/commit/e5c8eaf5f7d24b6609a33956cdff5103fd9e61ad)，v4.10.15）独立重构衍生，遵循 `CC-BY-NC-SA-4.0`。复制、修改与再分发**仅限非商业用途**，商业使用须事先取得上游著作权人书面授权，详见 [`LICENSE`](LICENSE) 与 [`PROVENANCE.md`](PROVENANCE.md)。

> [!WARNING]
> **账号合规与风控提示**：本工具已移除 Google 内部接口直连与后台自动轮换，但按 Google Antigravity 附加服务条款（第 6 节），在第三方工具中程序化调用 `agy -p "/usage"` 或高频操作多个消费级账号（`oauth-personal`）仍存在触发 `403 TOS_VIOLATION` 风控的残余风险。建议优先使用纯离线切号与本地统计，避免短时间高频查额；自动化流水线请改用 Google AI Studio API Key（`GEMINI_API_KEY`）或 Vertex AI 凭据。详见[使用手册第 2 节](docs/user-guide.md#2-上手前必读核心概念与合规风控边界)。

---

## 安装

### 方式一：下载预编译纯静态二进制

从本仓库 Releases 下载对应架构（`x86_64` / `aarch64`）的预编译压缩包并校验 SHA256：

```bash
VER=v1.4.2
ARCH="$(uname -m)"   # x86_64 或 aarch64
curl -fLO "https://github.com/MatrixC7/agy-switch-cli/releases/download/${VER}/agy-switch-cli-${VER}-${ARCH}-unknown-linux-musl.tar.gz"
curl -fLO "https://github.com/MatrixC7/agy-switch-cli/releases/download/${VER}/agy-switch-cli-${VER}-${ARCH}-unknown-linux-musl.tar.gz.sha256"

sha256sum -c "agy-switch-cli-${VER}-${ARCH}-unknown-linux-musl.tar.gz.sha256"
tar -xzf "agy-switch-cli-${VER}-${ARCH}-unknown-linux-musl.tar.gz"
mkdir -p ~/.local/bin
install -m 0755 "agy-switch-cli-${VER}-${ARCH}-unknown-linux-musl/agy-switch-cli" ~/.local/bin/agy-switch-cli
```

### 方式二：Arch Linux / Arch 系发行版（AUR）

```bash
yay -S agy-switch-cli-bin
# 或使用 paru：
# paru -S agy-switch-cli-bin
```

### 方式三：从源码编译（要求 Linux + `rustc >= 1.89`）

```bash
cargo build --release --locked
install -m 0755 target/release/agy-switch-cli ~/.local/bin/agy-switch-cli
```

---

## 快速上手

```bash
# 1. 只读巡检运行环境、槽位状态与官方 agy 版本
agy-switch-cli status

# 2. 添加账号（默认粘贴回调 URL 登录；本地监听可加 --ssh）
agy-switch-cli auth login --label "primary"
# 也可纯本地读取当前槽位已登录凭据，或从旧桌面版 ~/.antigravity_tools 只读迁移：
# agy-switch-cli accounts add --from-local --label "local"
# agy-switch-cli accounts import --from-legacy

# 3. 按需刷新当前活跃账号配额，或只读查看全部账号缓存配额
agy-switch-cli quota --refresh
# agy-switch-cli quota --all

# 4. 查看当前生效账号与模型分组状态
agy-switch-cli current

# 5. 打开交互式看板管理与切号
agy-switch-cli tui
```

若联网请求需走代理，可单次传 `--proxy http://127.0.0.1:7890`、在终端设置 `https_proxy`，或写入 `~/.local/share/agy-switch-cli/config.json` 持久生效（详见 [《完整使用手册》](docs/user-guide.md) 第 6 节）。

---

## 常用命令速查

| 命令 | 用途说明 |
|---|---|
| `agy-switch-cli status` | 只读巡检生效后端、槽位（`cli`/`app`）、本地仓库与官方客户端版本 |
| `agy-switch-cli auth login [--ssh]` | 通过 PKCE 添加 Google 账号（重新授权用 `auth reauthorize`） |
| `agy-switch-cli accounts list / add / label / import / export` | 管理账号列表与顺序，设置或清除账号备注（`label`），离线导入本机槽位或备份包，联网兑换并入库裸 Token，导出备份 |
| `agy-switch-cli repl` | 启动交互式短命令 REPL（`ls` / `sw` / `cur` / `label` / `qt` / `qa` / `ss` / `sl` / `h` / `q`，支持 `a1`/`a2` 操作码与 `@label` 选择） |
| `agy-switch-cli current` | 查看当前生效账号、运行中进程状态与模型分组信息 |
| `agy-switch-cli quota [--refresh \| <ID\|EMAIL> \| --all]` | 查看双窗口配额表；加 `--refresh` 委托官方 `agy` 刷新活跃 `cli` 槽位 |
| `agy-switch-cli refresh [<ACTIVE_ID\|EMAIL>]` | 委托官方 `agy` 刷新当前活跃 `cli` 槽位配额并回采最新令牌 |
| `agy-switch-cli stats summary / list [--watch]` | 纯本地聚合 CLI / 桌面端 Token 用量与 `TTFT`/`TPS` 统计，支持实时看板 |
| `agy-switch-cli [--slot auto\|cli\|app] switch <ID\|EMAIL>` | 纯本地离线切换活跃槽位，切出前自动回采最新令牌 |
| `agy-switch-cli [--backend file] run [--account ...] -- agy ...` | 可选方式：按指定账号或 `file` 后端包装启动 `agy`（仅限 `cli` 槽位） |
| `agy-switch-cli tui` | 打开交互式终端看板，集中查看配额、切换账号与管理条目 |

除 `tui`、`stats --watch`（与 `--json` 互斥）及透传子进程的 `run` 外，其余子命令均支持 `--json`（`schema_version: 1`）与 `0..=8` 稳定退出码契约，详见 [《完整使用手册》](docs/user-guide.md)。

---

## 卸载与本地残留清理

```bash
# 1. 删除可执行文件（二选一）
rm -f ~/.local/bin/agy-switch-cli
# yay -Rns agy-switch-cli-bin        # AUR 安装

# 2. 按需清理本工具自有数据与缓存目录（不影响官方 ~/.gemini 目录）
rm -rf ~/.local/share/agy-switch-cli ~/.cache/agy-switch-cli ~/.local/state/agy-switch-cli
```

<details>
<summary><b>若曾从 v1.2.x 升级：清理旧版 systemd 用户服务单元</b></summary>

```bash
systemctl --user disable --now agy-switch-cli.service 2>/dev/null || true
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/agy-switch-cli.service"
systemctl --user daemon-reload 2>/dev/null || true
```

</details>

完整清理清单与保留官方 `~/.gemini` 凭据说明见[使用手册第 9 节](docs/user-guide.md#9-完整卸载与本地遗留文件清理清单)。

---

## 文档导航

| 文档 | 内容概要 |
|---|---|
| **[《完整使用、配置与部署手册》](docs/user-guide.md)** | 安装、双槽位与四种后端、全量命令与退出码、`config.json`、WSL2 专章、排障与卸载 |
| **[《技术架构、安全机制与验收台账》](docs/architecture-and-verification.md)** | 目录拓扑、双层锁与单阶段崩溃恢复日志、零写入混合只读 SQLite 统计、跨架构构建与验收边界 |
| **[《重构溯源与第三方合规声明》](PROVENANCE.md)** | 上游衍生关系、改动范围与第三方依赖合规说明 |
| **[《许可证全文》](LICENSE)** | `CC-BY-NC-SA-4.0` 许可条款全文 |

---

## 配套项目与致谢

以下同系列项目职责正交，可独立或组合使用：

- **[`agy-context-unlock`](https://github.com/MatrixC7/agy-context-unlock)**：解除命令行工具 `antigravity-cli`（`/usr/bin/agy`）的 256K 本地上下文压缩限制，并支持 `/model` 持久化与 Kettu 等 ACP 无头模式。
- **[`antigravity-context-unlock`](https://github.com/MatrixC7/antigravity-context-unlock)**：解除 Antigravity 桌面端引擎（`language_server`）的本地上下文自动压缩限制。
- **[`antigravity-uipatch`](https://github.com/MatrixC7/antigravity-uipatch)**：解锁 Antigravity 桌面端隐藏工作台、开发者持久化开关与上下文用量指示器。

感谢上游项目 [`anglee0323/agy-switch`](https://github.com/anglee0323/agy-switch) 及其贡献者提供的原始领域探索与桌面端参考实现。

在本项目的独立无头架构重构、核心实现、测试验证与独立安全审查中，主要工作由以下大语言模型协作完成：**Gemini 4 Carbon / Neon**（架构重构、四级锁与防回退核心代码、测试矩阵、跨架构静态构建与中文文档）与 **GPT 6.1 Sol / 6.2 Sol**（独立第三方源码深审、并发与故障注入验证及发布放行签核）；仓库维护者提供了需求定义、验证环境与全流程把关。谨致谢意。
