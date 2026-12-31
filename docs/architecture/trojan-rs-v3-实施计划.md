# `trojan-rs` V3 架构升级实施计划

> **项目路径**：`/Users/toimc/Projects/trojan-rs`
> **核心原则**：严格保留 Trojan 线缆协议 100% 兼容；主程序保持 `< 7.5 MiB`、零 `unsafe`、数据面热路径零回归；所有重型与异构生态扩展通过外置进程（SIP003-Next over UDS）运行，支持对接 GitHub Releases 按需拉取或一次性全量下载。
> **更新日期**：2026-12-31

## 工程红线（全阶段强制遵守）

- **协议冻结**：`crates/trojan-proto` 的 Trojan 标准握手（`hex(SHA224(password)) + CRLF + CMD + ATYP + ADDR + PORT + CRLF`）、UDP 8192B 分帧、`0x7f`/`MUX_CONN`、`Reverse (0x04)`/`ReverseV2 (0x05)` 线协议零改动。
- **内存与安全约束**：全工作区遵守 `edition = "2024"`、`rust-version = "1.88"`、`#![forbid(unsafe_code)]`、`clippy::unwrap_used = "deny"`、`clippy::expect_used = "deny"`、`clippy::indexing_slicing = "deny"`。
- **性能与体积红线**：不启用插件时，数据面热路径不引入跨 `.await` 锁或虚调用穿透；`HotSwap<T>` 基于 `tokio::sync::watch<Arc<T>>`（`load()` 仅做极短 `RwLock` 读锁 `Arc::clone`，竞争可忽略，后续如需严格无锁可平滑替换内部实现）；静态 `musl` 产物**关闭 `plugins` feature 时 `< 6.8 MiB`，开启 `plugins` feature 时 `< 7.5 MiB`**（具体目标须以 Phase 1 实测 `musl` 基线为准）；`M1-M5` 兼容套件 `PASS=40, FAIL=0`；吞吐与 HoL p99 零回归。
- **依赖与供应链合规**：`deny.toml` 在默认构建图中禁用 `ring`（默认 TLS provider 为 `aws-lc-rs`，可选 `--no-default-features --features tls-ring`）；所有新增 crate 须通过双 TLS feature × `plugins` 开关矩阵的 `cargo deny check bans`。

## 总体进度总览

| 阶段 | 名称 | 状态 | 核心产物 |
|---|---|---|---|
| **Phase 1** | 微内核解耦与零中断热重载 | **已完成并提交（`9569341`，83 passed / 0 warnings）** | `crates/trojan-core`、`ServerState` 拆分、`SIGHUP` 热重载、`e2e_rust.rs` 热重载测试 |
| **Phase 2** | 外置插件宿主与 GitHub Releases 分发 | **已完成本地核心与接线（`d6e08e9`、`81ddbc2`，93 passed / 0 warnings）** | `crates/plugin-host`、SIP003-Next UDS 桥接、Ed25519 验签、`trojan-rs plugin sync`（按需 + 全量） |
| **Phase 3** | 首批官方外置插件生态 | **部分完成（Rust 插件与发版工作流已落盘；Go 生态插件待独立仓发版）** | `plugin-socks5`、`plugin-httpupgrade`、`.github/workflows/plugins-release.yml`；（待建：`plugin-utls`、`plugin-shadowtls`） |
| **Phase 4** | 正向 Mux v2/UDP 与控制面可观测性 | **已完成核心实现（94 passed / 0 warnings，待基准与 Linux/CI 复核）** | 正向 Mux `smux v1/v2` 首字节自动协商 + UDP 子流、`plugin-metrics`、`plugin-auth-http` |

## Phase 1：微内核解耦与零中断热重载（已完成，待提交）

### 已落盘清单

- [x] **新增 `crates/trojan-core`**（零新增外部依赖，支持离线编译）
  - `crates/trojan-core/src/hot.rs`：`HotSwap<T>`（基于 `tokio::sync::watch<Arc<T>>` 实现的 RCU 原子快照容器，`load()` 持极短 `RwLock` 读锁克隆 `Arc` 且不跨 `.await`，API 与 `arc_swap::ArcSwap` 对齐，遵守 `#![forbid(unsafe_code)]`）
  - `crates/trojan-core/src/stream.rs`：`DynStream` 与 `BoxedStream`
  - `crates/trojan-core/src/dns.rs`：`CachedDnsResolver`（有界容量 + TTL DNS 缓存）与 `is_private_or_reserved_ip`（SSRF 防护）
  - `crates/trojan-core/src/dialer.rs`：`OutboundDialer` trait 与 `DirectDialer`
  - `crates/trojan-core/src/transport.rs`：`ClientTransportStack`（统一封装 PlainTcp / Tls / WsPlain / Wss）
  - `crates/trojan-core/src/runtime.rs`：`ReloadablePolicy`（聚合认证器、IP 配额、回落目标、静态 HTTP 响应、SSRF 开关）
- [x] **反向代理 ACL 原子热替换**
  - `crates/trojan-proto/src/reverse.rs`：新增 `PortRegistry::replace_all_acls`
- [x] **拆解 `bins/trojan-rs` 上帝对象与接入 `SIGHUP` 热重载**
  - `bins/trojan-rs/src/server/mod.rs`、`handshake.rs`、`proxy.rs`、`reverse.rs`：拆分 `ServerState`，新增 `RunningServer::reload_from_config` 与 `run_server_with_reload`
  - `bins/trojan-rs/src/cascade.rs`、`cli.rs`：级联模式与 CLI 启动路径接入 `SIGHUP` 热重载
  - `bins/trojan-rs/src/client.rs`：移除重复流抽象，切换至 `trojan_core::ClientTransportStack`
- [x] **新增端到端热重载回归测试**
  - `bins/trojan-rs/tests/e2e_rust.rs`：新增 `policy_hot_reload_updates_passwords_and_acls_zero_drop`

### Phase 1 本地验收与收口清单

- [x] **单元测试与端到端测试（独立复核通过）**（`rustc 1.92.0` / `cargo 1.92.0`，满足 `rust-version = "1.88"`、`edition = "2024"`）：
  - `cargo test --workspace`：退出码 `0`，0 warnings，**83 passed, 0 failed, 0 ignored**（含 `policy_hot_reload_updates_passwords_and_acls_zero_drop`、`port_registry_replace_all_acls_last_wins_and_preserves_ownership`、`port_registry_replace_all_acls_evicts_revoked_and_keeps_valid_sessions` 与 `go_rust_bidirectional_interop`）。
  - `cargo clippy --workspace --all-targets`：退出码 `0`，**0 warnings, 0 errors**。
- [x] **Phase 1 审查收口修复（已完成并复跑通过）**：
  - `bins/trojan-rs/src/server/mod.rs`：`SIGHUP` 注册失败告警与 `recv()` 返回 `None` 时退出监听分支（避免空转）；`IpQuotaTracker::set_default_limit` 原地更新上限并保留存量并发计数。
  - `crates/trojan-proto/src/reverse.rs`：`PortRegistry::replace_all_acls` 按 `UserHash` 去重保持 **last-wins** 语义（与 `set_user_acl` 一致），并补充对应单测。
  - `scripts/auto-bump-release.py`：`WORKSPACE_MEMBERS` 补入 `trojan-core`。
  - （低优先级备注）`replace_all_acls` 与 `policy.store` 为两步独立写入（极端并发窗口下新连接可能遇到旧密码+新 ACL）；`cascade` 模式 `SIGHUP` 暂未重跑 `normalize_cascade_config`（当前不影响可热重载字段）；后续可补齐真实 Unix `SIGHUP` 信号、`egress_block_private` / `fallback_target` / `ip_limit` 及存量反向会话存活测试。
- [x] **Phase 1 → Phase 2 衔接小补丁（已完成并通过测试）**：
  - `crates/trojan-core/src/dialer.rs`：保留 `DirectDialer::dial_tcp_direct() -> io::Result<TcpStream>` 零分配快路径，将 `OutboundDialer` trait 返回类型泛化为 `io::Result<BoxedStream>`，以承载 UDS 外置出站插件（`outbound-transport`）与多跳 TLS 级联出站。
  - `crates/trojan-proto/src/reverse.rs`：`PortRegistry::replace_all_acls` 在热替换 ACL 后核查存量 `port_owner`，对**新 ACL 下已被吊销用户或收回端口**的会话触发 `PortOwner.preempt_tx` 精准驱逐并释放端口（合法存量连接依然保持 100% 零中断），并返回驱逐计数供 `server/mod.rs` 日志记录。
- [ ] **兼容性脚本说明**：`scripts/full-compat-test.sh`（`M1-M5`）依赖 Linux `ss` 与预构建二进制，当前 macOS 宿主无法直接运行，需在 Linux CI/容器环境执行；`scripts/docker-interop-test.sh` 需预构建测试镜像。
- [ ] **体积基线与提交**：在 Linux `musl` 环境测量并记录 Phase 1 静态 release 产物大小作为 Phase 2 对比基线，随后干净提交 Phase 1 后再启动 Phase 2。

## Phase 2：外置插件宿主与 GitHub Releases 分发（下一步重点）

### 2.1 新增 `crates/plugin-host`（`feature = "plugins"` 可选编译）

- [x] **清单与验签模块（`manifest.rs` + `verify.rs`，已落盘并通过单测）**
  - 定义 `PluginManifest` 结构：插件名称、版本号、单调递增的 `manifest_epoch`（或 `generated_at`）、兼容的最小内核版本（SemVer 字符串校验）、资产文件名、SHA-256 校验和、支持平台（严格对齐 `.github/workflows/release.yml` Rust target triple：`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、`x86_64-unknown-linux-gnu`、`x86_64-apple-darwin`、`aarch64-apple-darwin`、`x86_64-pc-windows-msvc`）。
  - **供应链解耦与单文件裸二进制分发**：官方插件采用独立 Release Tag 命名空间（如 `plugins-v*` 或独立插件仓库），避免 Go 插件迭代倒逼 Rust 微内核重发版；插件 Release 资产直接发布**单文件裸二进制**（如 `plugin-utls-v1.0.0-x86_64-unknown-linux-musl`）而非 `.tar.gz`/`.zip`，从而免引入 `flate2`/`tar`/`zip` 解压依赖并彻底根除 Zip-Slip 目录穿越攻击面。
  - **Ed25519 验签选型**：锁定纯 Rust `ed25519-dalek`（零 C/BoringSSL/`ring` 依赖，同时兼容默认 `aws-lc-rs` 与可选 `tls-ring` 构建图，满足 `deny.toml` 禁用 `ring` 规则）；对 `manifest.json.sig` 执行强制验签，失败直接中止。
  - **防降级/重放攻击（Anti-Rollback）**：本地 `manifest.lock.json` 记录已接受的最高 `manifest_epoch`；拉取远程清单时即使签名合法，若 `manifest_epoch` 低于本地记录则默认拒绝（仅显式传入 `--allow-downgrade` 时允许回退）。
  - **公钥固定与轮换策略**：内置 `key_id` + 主/备 Ed25519 公钥列表以支持平滑密钥轮换，并允许通过配置显式覆盖（自建镜像/内网签名场景）；明确 `manifest.json` 面向插件宿主机器解析与验签，`SHA256SUMS.txt` 仍保留在 `.github/workflows/release.yml` 供人工/传统脚本校验，两者互补不互相替代。
- [x] **GitHub Releases 下载器与双模式同步（`fetcher.rs`，已落盘；采用 `ureq 3` `rustls-no-provider` + `rustls-webpki-roots`，零 `ring`/`gzip`/`cookies` 泄露）**
  - **HTTPS 下载器选型（稳定安全性与体积实测优先）**：限定在 `feature = "plugins"` 内，优先选用成熟且自带 `HTTPS_PROXY`/重定向防循环/敏感头剥离/chunked 编码支持的纯 Rust 轻量客户端（对比 `ureq` 精简 feature 与 `reqwest` 关闭默认特性仅开 `http1` + 复用现有 `rustls` Provider、不启 `http2`/`cookies`），避免手写 HTTP 解析器带来边界缺陷与维护成本；禁止引入 OpenSSL / `native-tls`，最终以 Phase 2 实测 `musl` 产物增量（目标整体 `< 7.5 MiB`）与 `deny.toml` 检查结果定案。
  - **免 API 限流静态地址**：默认拼接 GitHub Releases 静态重定向下载路径（`releases/latest/download/manifest.json` 或 `releases/download/<tag>/...`），不调用 `api.github.com` JSON 接口，规避未认证 IP 每小时 60 次的速率限制；同时支持自定义镜像源 URL。
  - **按需模式（Lazy Fetch）**：启动 `trojan-rs` 时仅拉取配置 `plugins.enabled` 中声明且本地缓存未命中的插件。
  - **全量打包模式（One-Shot Sync）**：通过 CLI 命令一次性下载清单中声明的全部官方能力插件到本地缓存目录，适用于离线/内网/批量部署场景。
  - 下载过程流式校验 SHA-256，校验通过后通过临时文件原子 `rename` 落盘，Unix 下设置 `0755` 权限。
- [x] **本地不可变缓存布局与跨进程并发锁（`cache.rs`，已落盘并通过单测）**
  - 目录结构：`<cache-dir>/<name>/<version>/<target-triple>/plugin.bin` 与 `manifest.lock.json`。
  - **跨进程排他锁**：执行 `auto-fetch` 或 `plugin sync` 时对 `<cache-dir>/.sync.lock` 加跨进程文件排他锁，防止同机多实例并发拉取踩踏同一缓存目录。
  - 命中缓存时先做本地 SHA-256 核验，无网络环境下秒级冷启动。
- [x] **SIP003-Next 进程间桥接与子进程 Supervisor（`uds.rs` + `supervisor.rs`，已落盘；`#[cfg(unix)]` 实现 + 非 Unix 桩 + `stdin` 生命线管道 EOF 自毁 + `ConnMeta` TLV 实测通过）**
  - **平台作用域**：`tokio::net::UnixListener`/`UnixStream` 与 `0600`/`0755` 权限设置严格限定在 `#[cfg(unix)]`；Windows（`x86_64-pc-windows-msvc`）暂不启用 UDS 插件宿主（或作为后续独立任务补充 Named Pipe / 回环 TCP + 随机 token 方案），避免在跨平台构建时引入编译错误或静默失效。
  - **运行时 UDS 目录权限与 `noexec` 诊断**：非 root 容器用户（`USER trojan`）无权写 `/run/trojan-rs`；默认 UDS 目录按 `$XDG_RUNTIME_DIR/trojan-rs` → `/var/lib/trojan-rs/run` → 可配置的 `plugins.runtime-dir` 解析，并强制校验目录 `0700` 与当前 UID 属主。拉起 `plugin.bin` 遇到 `EACCES` 时，显式检测并输出 `<cache-dir>` 是否位于 `noexec` 挂载分区的诊断提示。
  - `bins/trojan-rs/Cargo.toml` 在 `feature = "plugins"` 下按需开启 `tokio` `"process"`（及必要文件 IO feature）用于拉起与回收子进程。
  - **凭据安全隔离与防孤儿进程生命线管道（Lifelink Pipe）**：环境变量仅传递非敏感路由参数（`TROJAN_PLUGIN_SOCK`、`TROJAN_PLUGIN_ROLE`），禁止通过 `TROJAN_PLUGIN_CONFIG` 环境变量传递密码/Token（避免 `/proc/<pid>/environ` 泄露）；主进程通过常驻只读匿名管道（`stdin`）或控制 UDS 流下发初始化配置并保持连接打开——**插件规范强制要求检测到 `stdin`/控制流 `EOF` 时立即自毁退出**，从而在 `#![forbid(unsafe_code)]`（不调 `PR_SET_PDEATHSIG`）下彻底杜绝主进程被 `SIGKILL` 后孤儿插件占死 `:443` 等端口。
  - **入站 UDS 协议分层模式（`payload_mode`）与真实 Peer IP 透传**：数据面入站角色（`inbound-transport`）在握手时必须声明 `payload_mode`：
    - `"trojan-plain"`（适用于 `plugin-shadowtls`、`plugin-httpupgrade` 等已剥离外层加密的插件）：跳过 `TlsAcceptor` 直接移交 `handle_trojan_transport`，保留 `sniff_and_auth` 与 `handle_fallback` 防主动探测能力；
    - `"tls-raw"`（适用于四层端口分流或外层混淆未解密 TLS 的插件）：移交 `handle_tls_conn` 执行完整 TLS 握手与内层分流。
    每条新建 UDS 连接头部携带极简连接元数据头（标准 PROXY Protocol v2 或固定 TLV：`peer_ip + peer_port + sni`），主进程还原真实 `SocketAddr` 后再进入对应处理入口，确保 `IpQuotaTracker`（`ip_limit`）与审计日志源 IP 不退化。
  - 控制面角色（`control-auth` / `control-router` / `control-metrics`）：轻量 JSON/长度前缀 RPC over UDS，核心侧强制挂接本地 LRU/TTL 缓存（如 30s + 负缓存），不进入数据转发热路径。
  - **`SIGHUP` 边界约定**：收到 `SIGHUP` 时，数据面 `inbound-transport` 插件在 Phase 2 不做热迁移（启停或参数变更需重启进程）；控制面插件支持清空本地缓存与平滑重连。
  - Supervisor 监控子进程退出，异常崩溃按指数退避自动拉起；主进程收到 `SIGTERM`/`SIGINT` 时优雅清理子进程与 UDS 文件，避免僵尸进程。
- [x] **构建与容器打包配套（`Dockerfile` 已预建 `/var/lib/trojan-rs/plugins` 与 `/var/lib/trojan-rs/run`，权限 `0700`、属主 `trojan:trojan`）**
  - `Dockerfile`：若后续新增 `plugins/` 工作区需同步增加 `COPY plugins ./plugins`（或独立构建）；运行时镜像预建 `/var/lib/trojan-rs/plugins` 与 `/var/lib/trojan-rs/run`（权限 `0700`，归属 `trojan:trojan`），满足非 root PID 1 容器开箱即用。

### 2.2 CLI、配置治理与客户端正向出站闭环（`bins/trojan-rs`）

- [x] **配置扩展与旧版 `transport-plugin` 冲突治理（`config.rs`，已落盘并接入 `validate()`）**：
  - 在 `AppConfig` 中新增可选 `plugins` 配置段（未配置时零初始化开销）。
  - 明确与存量 `trojan-go` 兼容字段 `transport_plugin` 的边界：若同时启用非 `plaintext` 的 `transport_plugin.enabled = true` 与 `plugins.enabled`，`validate()` 直接报错拒绝并提示迁移（或仅在 `plugins.enabled` 为空时允许将 `transport_plugin.command` 显式映射为本地离线插件模式），防止旧配置静默失效。
  - 放宽 `RunType::Client` 校验：当启用了 `local-inbound` 角色插件（如 `plugin-socks5`）时，不再强制要求 `reverse.enabled = true`，支持纯正向客户端或正向+反向混合运行。
- [x] **客户端正向 Trojan 出站转发器（`client.rs`，`run_local_inbound_uds_loop` 已落盘并通过端到端回环测试）**：
  - 新增本地 UDS 正向请求接收循环，接收 `local-inbound` 插件传入的目标 `TargetAddr` 与数据流，复用 `ClientTransportStack` 向远端服务端发起标准 Trojan `Command::Connect (0x01)`、`Command::UdpAssociate (0x03)`（及可选 `Command::Mux (0x7f)` 会话池），打通 `plugin-socks5` → `trojan-rs` 客户端 → 远端 Trojan 服务端的完整数据面闭环。
- [x] 在 `bins/trojan-rs/src/cli.rs` 与 `plugins.rs` 新增子命令（`plugin sync --all` / `sync --name` / `list` / `verify` / `clean`）：
  - `trojan-rs plugin sync --all`（一次性下载 GitHub Releases 全部官方扩展能力）
  - `trojan-rs plugin sync --name <plugin>`（按需下载单个指定插件）
  - `trojan-rs plugin list`（列出本地已缓存与当前启用的插件及校验状态）
  - `trojan-rs plugin verify`（重新核验本地缓存所有插件的 SHA-256 与签名）
  - `trojan-rs plugin clean`（清理过期或未使用的插件缓存）
- [x] 将 `PluginHost` UDS 入站桥接（`payload_mode`: `trojan-plain` / `tls-raw` + `ConnMeta`）接入服务端 `server/mod.rs`，并将 `outbound_plugin_sock` 接入客户端正向出站路径。

### Phase 2 验收标准

- [ ] 静态 `musl` 体积：关闭 `plugins` feature 时保持 `< 6.8 MiB`；开启 `plugins` feature 时 `< 7.5 MiB`（对照 Phase 1 实测基线记录增量），且未配置 `plugins.enabled` 时数据面吞吐零下降。
- [ ] CI 依赖检查矩阵：分别在默认（`aws-lc-rs`）与 `--no-default-features --features tls-ring` × 关闭/开启 `plugins` 共 4 种组合下通过 `cargo deny check bans` 与 `cargo check`。
- [ ] 编写 Mock 插件与 Mock Release Server 端到端测试：覆盖按需拉取、全量同步、跨进程缓存锁、离线缓存命中、篡改签名拦截、密钥轮换验签、旧清单回滚拦截（Anti-Rollback）、篡改二进制哈希拦截、UDS 入站 `payload_mode`（`trojan-plain` / `tls-raw`）与真实 Peer IP 透传及 `ip_limit` 生效、客户端正向 UDS 出站闭环、生命线管道 `EOF` 防孤儿进程自毁、插件异常退出自动重启与优雅回收。

## Phase 3：首批官方外置插件生态

独立仓库或 `plugins/` 独立 crate 发版（主程序 `trojan-rs` 零依赖、零体积增量），已新增 `.github/workflows/plugins-release.yml` 支持 `plugins-v*` tag 交叉编译裸二进制资产：

- [x] **`plugin-socks5`（Rust，`plugins/plugin-socks5`）**：补齐 `trojan-rs` 客户端正向 SOCKS5 `CONNECT` 入站，读取 `stdin` 生命线配置并经 `TROJAN_PLUGIN_SOCK` UDS 将目标地址与流交给 `trojan-rs` 封装标准 Trojan 请求。
- [ ] **`plugin-utls`（Go，独立仓待建）**：复用成熟 Go `utls` 库模拟 Chrome / Firefox / Safari TLS 指纹，通过 UDS 向上游暴露标准明文流给 `trojan-rs` 客户端（不在主 Rust 仓引入 Go 工具链）。
- [ ] **`plugin-shadowtls`（Go 或 Rust，独立仓待建）**：实现 ShadowTLS v3 借壳外层握手，剥离外层后将标准 Trojan 字节流通过 UDS 喂给 `trojan-rs` 服务端。
- [x] **`plugin-httpupgrade`（Rust，`plugins/plugin-httpupgrade`）**：极简 HTTP Upgrade 零掩码开销 CDN 传输外层，透传 `ConnMeta` TLV 真实源 IP 并经 `stdin` 生命线管道 EOF 自毁。

### Phase 3 验收标准

- [x] 主程序 `trojan-rs` 依然 0 `unsafe`、不引入 Go 工具链或 BoringSSL/C++ 依赖（全工作区 11 crate `clippy --all-targets` 零警告）。
- [ ] 首批 4 个官方插件（`plugin-socks5`、`plugin-utls`、`plugin-shadowtls`、`plugin-httpupgrade`）均发布至 GitHub Releases 并生成签名清单，通过 `trojan-rs plugin sync --all` 一键拉取与端到端互通测试（当前 2 个 Rust 插件已完成源码与编译校验，2 个 Go/ShadowTLS 插件与线上发版清单待补）。

## Phase 4：正向 Mux 增强与控制面可观测性

- [x] **正向 Mux 升级（`bins/trojan-rs/src/server/proxy.rs`）**：在保持 `trojan-proto` 的 `0x7f`/`MUX_CONN` 线协议 100% 冻结的前提下，服务端 `handle_mux_session` 预读首字节自动协商 `SmuxVersion::V1`（`0x01`）/ `SmuxVersion::V2`（`0x02`）并通过 `PrefixedStream` 无损回放；同时补齐 Mux 内 `Command::UdpAssociate` 子流支持（复用 `handle_udp_associate`）；已新增 `forward_mux_v2_auto_negotiates_and_echoes` 端到端测试并通过。
- [x] **`plugin-metrics`（Rust，`plugins/plugin-metrics`）**：外置 `control-metrics` 控制面插件，通过 UDS 接收 JSON 快照并暴露 Prometheus `/metrics` 端点，支持 `stdin` 生命线管道 EOF 自毁。
- [x] **`plugin-auth-http`（Rust，`plugins/plugin-auth-http`）**：外置 `control-auth` 控制面插件，通过纯 Rust `ureq` + `serde_json` 安全序列化调用 Webhook HTTP API，内置内存 TTL 缓存（含负缓存与 `fail_open_on_error` 策略），支持 `stdin` 生命线管道 EOF 自毁。

### Phase 4 验收标准

- [x] 正向 Mux `v2` 自动协商与端到端回环测试通过（`cargo test --workspace` + `--features plugins --test plugin_e2e` 合计 **94 passed / 0 failed / 0 ignored**，`clippy --workspace --all-targets` 零警告）。
- [ ] 正向 Mux `v2` HoL p99 基准实测（目标 `< 10 ms`，待 Linux 压测环境复核）与控制面插件不可用降级压测。
