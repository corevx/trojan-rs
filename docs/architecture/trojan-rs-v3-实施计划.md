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
| **Phase 2** | 外置插件宿主与 GitHub Releases 分发 | **核心模块已落盘（`d6e08e9`、`81ddbc2`），待 Phase 5 收口缺陷** | `crates/plugin-host`、SIP003-Next UDS 桥接、Ed25519 验签、`trojan-rs plugin sync`（按需 + 全量） |
| **Phase 3** | 首批官方外置插件生态 | **Rust 插件已落盘（`4dfb74a`），待加固与补齐 Go 插件仓** | `plugin-socks5`、`plugin-httpupgrade`、`.github/workflows/plugins-release.yml`；（待建：`plugin-utls`、`plugin-shadowtls`） |
| **Phase 4** | 正向 Mux v2/UDP 与控制面可观测性 | **核心已实现（`4dfb74a`，94 passed），待主流程控制面接线** | 正向 Mux `smux v1/v2` 首字节自动协商 + UDP 子流、`plugin-metrics`、`plugin-auth-http` |
| **Phase 5** | **全仓代码评审收口与生产加固** | **已完成并独立核验通过（`3eb2daa`，120/129 passed / 0 warnings）** | P0×4 / P1×4 / P2×4 全部合入并通过 4 组合特性矩阵；待 Linux/CI 跑 `docker build`、`cargo-deny`、`musl` 体积与 `M1-M5` |

## Phase 1：微内核解耦与零中断热重载（已完成并提交）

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
- [x] **Phase 1 → Phase 2 衔接小补丁（已完成并通过测试）**：
  - `crates/trojan-core/src/dialer.rs`：保留 `DirectDialer::dial_tcp_direct() -> io::Result<TcpStream>` 零分配快路径，将 `OutboundDialer` trait 返回类型泛化为 `io::Result<BoxedStream>`。
  - `crates/trojan-proto/src/reverse.rs`：`PortRegistry::replace_all_acls` 在热替换 ACL 后核查存量 `port_owner`，对**新 ACL 下已被吊销用户或收回端口**的会话触发 `PortOwner.preempt_tx` 精准驱逐并释放端口（合法存量连接依然保持 100% 零中断）。
- [ ] **Linux / CI 补测项**：在 Linux 环境运行 `scripts/full-compat-test.sh`（`M1-M5`）并记录静态 `musl` 产物大小基线。

## Phase 2：外置插件宿主与 GitHub Releases 分发（核心模块已落盘）

### 2.1 `crates/plugin-host`（`feature = "plugins"` 可选编译）

- [x] **清单与验签模块（`manifest.rs` + `verify.rs`）**：`PluginManifest`、6 个标准 Rust target triple、裸二进制校验、`ed25519-dalek` 严格验签、`manifest_epoch` 防回滚、`key_id` 主备密钥轮换。
- [x] **GitHub Releases 下载器与双模式同步（`fetcher.rs`）**：采用 `ureq 3`（`rustls-no-provider` + `rustls-webpki-roots`），走静态 `releases/.../download/` 路径支持 `sync_selected`（按需）与 `sync_all`（全量）及流式 SHA-256 原子落盘。（**注：HTTPS `CryptoProvider` 初始化缺失见 Phase 5 P0-1**）
- [x] **本地不可变缓存布局与跨进程锁（`cache.rs`）**：`<cache-dir>/<name>/<version>/<target-triple>/plugin.bin`、`manifest.lock.json`、`.sync.lock`。（**注：陈旧锁恢复与 `/proc/mounts` 边界见 Phase 5 P1-2 / P2-3**）
- [x] **SIP003-Next 进程间桥接与子进程 Supervisor（`uds.rs` + `supervisor.rs`）**：`#[cfg(unix)]` UDS 绑定、`stdin` 生命线管道下发配置 + EOF 自毁、`ConnMeta` TLV 源 IP/SNI 透传。（**注：按角色区分 Socket 归属权与就绪探活见 Phase 5 P1-1**）
- [x] **容器运行时目录预建（`Dockerfile`）**：已预建 `/var/lib/trojan-rs/{plugins,run}`（`0700`、`trojan:trojan`）。（**注：`COPY plugins` 缺失见 Phase 5 P0-2**）

### 2.2 CLI、配置治理与数据面桥接（`bins/trojan-rs`）

- [x] `config.rs` 新增 `plugins` 配置段、旧版非 `plaintext` `transport_plugin` 冲突拦截、启用 `local_inbound_sock` 时放宽 `RunType::Client` 校验。
- [x] `client.rs` 新增 `run_local_inbound_uds_loop` 正向 UDS 出站转发循环。
- [x] `cli.rs` 与 `plugins.rs` 新增 `trojan-rs plugin {sync,list,verify,clean}` 子命令。
- [x] `server/mod.rs` 接入 `inbound_plugins` UDS 入站桥接（`trojan-plain` / `tls-raw` + `ConnMeta`）。
- [ ] **待在 Phase 5 完成的运行时闭环与验收**：`plugins.enabled` + `auto_fetch` 启动自动引导、`ClientTransportStack::PluginUds` 统一出站、4 组合 `cargo deny check bans` 与静态 `musl` 体积实测。

## Phase 3：首批官方外置插件生态（Rust 插件已落盘，Go 插件待独立仓）

- [x] **`plugin-socks5`（Rust，`plugins/plugin-socks5`）**：客户端正向 SOCKS5 `CONNECT` 入站 + `stdin` 生命线 EOF 自毁。
- [x] **`plugin-httpupgrade`（Rust，`plugins/plugin-httpupgrade`）**：HTTP Upgrade 零掩码外层 + `ConnMeta` 真实源 IP 透传 + `stdin` 生命线 EOF 自毁。
- [ ] **`plugin-utls`（Go，独立仓待建）**：复用 Go `utls` 模拟浏览器 TLS 指纹，对接 `ClientTransportStack::PluginUds`。
- [ ] **`plugin-shadowtls`（Go 或 Rust，独立仓待建）**：实现 ShadowTLS v3 借壳外层握手，剥离外层后以 `trojan-plain` + `ConnMeta` 喂给服务端 UDS。

## Phase 4：正向 Mux 增强与控制面可观测性（核心已落盘，待主流程控制面接线）

- [x] **正向 Mux 升级（`bins/trojan-rs/src/server/proxy.rs`）**：预读首字节自动协商 `SmuxVersion::V1` / `SmuxVersion::V2` 并经 `PrefixedStream` 无损回放；补齐 Mux 内 `Command::UdpAssociate` 子流支持；`forward_mux_v2_auto_negotiates_and_echoes` 测试通过。
- [x] **`plugin-metrics`（Rust，`plugins/plugin-metrics`）** 与 **`plugin-auth-http`（Rust，`plugins/plugin-auth-http`）** 独立二进制实现（待在 Phase 5 完成主程序控制面接线与安全加固）。

## Phase 5：全仓代码评审收口与生产加固落地计划（P0 → P1 → P2）

> **执行准则**：严格按 **5.1 (P0) → 5.2 (P1) → 5.3 (P2)** 顺序推进；每完成一组必须跑通 `cargo test --workspace`、`cargo test -p trojan-rs --features plugins` 与 `cargo clippy --workspace --all-targets --features plugins` 零警告。

### 5.1 P0 阻断性缺陷修复（最高优先级，必做）

- [x] **[P0-1] 修复 `ureq` `rustls-no-provider` 真实 HTTPS 请求运行时 Panic**
  - **改动文件**：`crates/plugin-host/src/fetcher.rs`、`plugins/plugin-auth-http/Cargo.toml`、`plugins/plugin-auth-http/src/main.rs`、`bins/trojan-rs/tests/plugin_e2e.rs`
  - **实施细节**：
    1. 在 `PluginFetcher::new` 入口首行调用 `let _ = transport_tls::install_default_crypto_provider();`，确保 `trojan-rs plugin sync` CLI 入口与运行时按需拉取在构建 `ureq::Agent` TLS 连接前已注册进程级 `CryptoProvider`。
    2. 在 `plugins/plugin-auth-http/Cargo.toml` 中引入 `transport-tls = { workspace = true, default-features = false }`，声明 `features`: `default = ["tls-aws-lc-rs"]`、`tls-aws-lc-rs = ["transport-tls/tls-aws-lc-rs"]`、`tls-ring = ["transport-tls/tls-ring"]`；在 `plugin-auth-http/src/main.rs` 的 `main()` 创建 `ureq::Agent` 前调用 `transport_tls::install_default_crypto_provider()?`。
    3. 在 `plugin_e2e.rs` 增加真实 TLS/HTTPS 请求测试（验证安装 Provider 后 `ureq` 发起 `https://` 连接执行的是正常 TLS 握手/证书校验，绝不触发 `no process-level CryptoProvider available` panic）。

- [x] **[P0-2] 修复 `Dockerfile` 漏拷 `plugins/` 工作区目录导致的构建失败**
  - **改动文件**：`Dockerfile`、`.dockerignore`
  - **实施细节**：在 `Dockerfile` 的 `COPY bins ./bins` 下方补齐 `COPY plugins ./plugins`；核查 `.dockerignore` 确保未忽略 `plugins/`，使容器内 `cargo build --release --locked -p trojan-rs` 正常解析完整 Workspace。

- [x] **[P0-3] 打通 `plugins.enabled` + `auto_fetch` 声明式运行时编排与控制面 `auth`/`metrics` 主流程接线**
  - **改动文件**：`bins/trojan-rs/src/config.rs`、`bins/trojan-rs/src/plugins.rs`、`bins/trojan-rs/src/server/mod.rs`、`bins/trojan-rs/src/server/handshake.rs`、`bins/trojan-rs/src/server/proxy.rs`、`bins/trojan-rs/src/client.rs`
  - **实施细节**：
    1. **配置结构补齐（`config.rs`）**：在 `PluginsConfig` 中新增 `#[serde(default)] pub plugin_configs: HashMap<String, serde_json::Value>`（或结构化 `specs`），允许用户为 `plugins.enabled` 中的每个插件声明传入 `stdin` 的 JSON 参数与可选角色覆盖。
    2. **声明式引导编排器（`plugins.rs` -> `PluginRuntime::bootstrap`）**：当 `cfg.plugins.enabled` 非空时：
       - 检查 `PluginCache` + `manifest.lock.json` 中各启用插件是否已缓存且 SHA-256 校验通过；
       - 若存在缺失且 `cfg.plugins.auto_fetch == true`，自动执行 `PluginFetcher::sync_selected(&cache, &cfg.plugins.enabled)`；若 `auto_fetch == false` 且本地缺失，直接返回明确错误中止启动（fail-closed）；
       - 在 `resolve_runtime_dir` 下为每个已启用插件自动分配 `<runtime-dir>/<name>.sock`，按 `PluginRole` 自动装配 `PluginProcessSpec` 并由 `PluginSupervisor` 统一托管生命周期（`RunningServer` 与 `run_client` 退出时统一调用 `PluginRuntime::shutdown`）。
    3. **控制面 `control-auth` 接线（`handshake.rs` + `server/mod.rs`）**：
       - 新增可选的 `ControlAuthClient`（挂载在 `ReloadablePolicy` 或 `ServerState` 上）：内置固定容量（`16_384`）+ TTL（默认 30s，支持正/负缓存）的快速内存缓存；
       - 当本地静态 `policy.auth` 未命中且配置了 `control-auth` 插件时，查询本地缓存，未命中则经 UDS 发送单行 `{"hash":"<56-hex>"}\n`（单次超时 `3s`，异常时默认 fail-closed），通过后同样纳入 `active_conn_sem` 与 `IpQuotaTracker` 管控；收到 `SIGHUP` 热重载时清空该外部鉴权缓存。
    4. **控制面 `control-metrics` 接线（`server/mod.rs` + `handshake.rs` + `proxy.rs`）**：
       - 在 `ServerState` 中新增轻量 `ServerMetrics`（全部使用 `AtomicU64` `Relaxed` 计数：`active_connections`、`bytes_tx`、`bytes_rx`、`fallback_hits`、`reload_version`；`reverse_ports` 直接读取 `registry.active_ports()`），不启用插件时无任何锁或系统调用；
       - 当启用 `control-metrics` 插件时，后台派生一个定时任务（默认每 `5s`，随 `shutdown_rx` 退出）连接对应 UDS 推送一行 `MetricsSnapshot` JSON。

- [x] **[P0-4] 闭环 `auto-bump-release.py`、`plugins-release.yml` 与内置官方默认公钥**（注：`OFFICIAL_PUBLIC_KEY_2026` 当前为占位素阶曲线点，发版签名前须替换为真实生产公钥）
  - **改动文件**：`scripts/auto-bump-release.py`、`.github/workflows/plugins-release.yml`、`crates/plugin-host/src/verify.rs`、`bins/trojan-rs/src/plugins.rs`
  - **实施细节**：
    1. `scripts/auto-bump-release.py`：`WORKSPACE_MEMBERS` 补齐 `"plugin-socks5"`、`"plugin-httpupgrade"`、`"plugin-metrics"`、`"plugin-auth-http"`（共 11 个包），保证版本自动升级时 `Cargo.lock` 100% 同步。
    2. `.github/workflows/plugins-release.yml`：
       - 移除未生效的 `use_cross` 字段；`aarch64-unknown-linux-musl` 改用原生 `ubuntu-24.04-arm` + `musl-tools`，`x86_64-unknown-linux-musl` 安装 `musl-tools`，Linux runner 统一安装 `cmake gcc g++ make perl`；增加 `workflow_dispatch` 的 `tag` 输入参数；
       - 新增 `publish-plugins-release` 汇总 Job：收集各平台裸二进制资产，生成 `SHA256SUMS.txt` 与结构化 `manifest.json`（含 `manifest_epoch`、各插件 `role`/`min_core_version`/`assets`），支持从 GitHub Actions Secret `PLUGINS_ED25519_SECRET_KEY_HEX` + `PLUGINS_KEY_ID` 生成 `manifest.json.sig`，并通过 `softprops/action-gh-release@v2` 发布到对应 `plugins-v*` Release。
    3. 内置默认公钥：在 `verify.rs` / `plugins.rs` 中定义官方默认 `TrustedKey` 常量（`key_id = "official-2026"`）；当 `cfg.plugins.keys` 为空时默认加载官方内置公钥以保证开箱即用，当用户在配置中显式填写了 `plugins.keys` 时仅信任用户指定的密钥列表（满足私有化环境完全隔离）。

### 5.2 P1 安全、并发与生命周期缺陷修复（高优先级）

- [x] **[P1-1] 分离 UDS Socket 归属权并补齐插件绑定型角色的就绪探活**
  - **改动文件**：`crates/plugin-host/src/manifest.rs`、`crates/plugin-host/src/supervisor.rs`、`bins/trojan-rs/src/server/mod.rs`
  - **实施细节**：
    1. 为 `PluginRole` 新增 `pub const fn host_binds_socket(self) -> bool`：`InboundTransport | LocalInbound` 为 `true`（宿主负责 `bind` 与最终 `remove_file`），`OutboundTransport | ControlAuth | ControlRouter | ControlMetrics` 为 `false`（插件子进程负责 `bind`）。
    2. 在 `PluginSupervisor` 中：当 `spec.role.host_binds_socket() == true` 时，子进程崩溃重启或 Supervisor 退出**绝不删除** `spec.sock_path`；当 `host_binds_socket() == false` 时，`spawn_once` 之后在 `spec.ready_timeout` 内以 `25ms` 步长轮询 `UnixStream::connect(&spec.sock_path)`（同时检查 `child.try_wait()` 是否提前崩溃），探活成功才返回就绪，且在 `shutdown` 时兜底清理 `spec.sock_path`。

- [x] **[P1-2] 为 `SyncLock`（`.sync.lock`）增加陈旧锁检测回收与短暂退避等待**
  - **改动文件**：`crates/plugin-host/src/cache.rs`
  - **实施细节**：锁文件写入 JSON `{"pid": <u32>, "ts": <unix_secs>}`；遇到 `AlreadyExists` 时检查：① Linux 下 `/proc/<pid>` 是否已不存在，或锁文件修改时间距今已超过 `600s`（陈旧锁），满足其一则原子清理后重试获取；② 若持锁进程仍存活，按 `200ms` 间隔最多等待 `10s`，超时仍未释放再返回 `PluginError::CacheLocked`。

- [x] **[P1-3] 加固 4 个官方插件与客户端 UDS 循环的权限、内存上限与防慢速连接 DoS**
  - **改动文件**：`plugins/plugin-auth-http/src/main.rs`、`plugins/plugin-metrics/src/main.rs`、`plugins/plugin-socks5/src/main.rs`、`plugins/plugin-httpupgrade/src/main.rs`、`bins/trojan-rs/src/client.rs`
  - **实施细节**：
    1. **UDS `0600` 强制权限**：`plugin-auth-http` 与 `plugin-metrics` 绑定 UDS 前先确保父目录 `0700`、绑定后立即 `set_mode(0o600)`，防止同机非授权用户注入虚假指标或探测密码哈希。
    2. **`plugin-auth-http` 防 OOM**：UDS 按行读取前嵌套 `.take(4096)` 限制单行最大 4 KiB；缓存表引入硬上限 `MAX_CACHE_ENTRIES = 16_384`（插入前若满载，先清理全部 `expires_at <= now` 项，仍满则驱逐最早过期项）。
    3. **`plugin-metrics` 加固**：UDS 单行读取限制 `<= 64 KiB`；HTTP 抓取端口增加并发 `Semaphore::new(64)` 与 `5s` 读写超时，校验请求首行路径为 `/metrics`（其余返回 `404 Not Found`）。
    4. **`plugin-socks5` / `plugin-httpupgrade` / `client.rs` 加固**：入站 `accept` 循环统一增加并发 `Semaphore`（默认 `1024`）与 `JoinSet` 优雅排空；SOCKS5 握手、HTTP Upgrade 读头及 `UnixStream::connect` 全部包裹 `5s–10s` `tokio::time::timeout`，彻底阻断 Slowloris 半连接耗尽。

- [x] **[P1-4] 补齐客户端 `outbound-transport` 目标元数据握手头并统一覆盖正向与反向客户端**
  - **改动文件**：`crates/trojan-core/src/uds_meta.rs`（新建）、`crates/trojan-core/src/transport.rs`、`bins/trojan-rs/src/client.rs`
  - **实施细节**：
    1. 定义宿主发往 `outbound-transport` 插件（如 `plugin-utls`）的首帧拨号元数据头 `OutboundDialMeta`：`MAGIC "TROD"(4B) | VER(1B=1) | HOST_LEN(1B) | HOST(UTF-8) | PORT(2B BE) | SNI_LEN(1B) | SNI(UTF-8)`，使出站插件自动获知远端 `remote_addr:remote_port` 与 `SNI`。
    2. 在 `trojan_core::ClientTransportStack` 中新增 `#[cfg(unix)] PluginUds { sock_path: PathBuf, remote_host: String, remote_port: u16, sni: String, handshake_timeout: Duration }`（并提供统一的 `ClientTransportStack::connect(&self, remote_addr: &str) -> Result<BoxedStream, String>` 方法）。
    3. 将 `client.rs` 中的 `run_reverse_forward_once`（反向客户端）与 `handle_local_inbound_stream`（正向客户端）统一收敛到 `stack.connect(&remote_addr)`，使正向与反向模式均可无缝通过 `plugin-utls` 出站。

### 5.3 P2 轻量解耦、测试补齐与细节打磨

- [x] **[P2-1] 下沉 `ConnMeta` 至 `trojan-core`，剥离 `plugin-httpupgrade` 重依赖并兼容带 Query 的路径**
  - **改动文件**：`crates/trojan-core/src/uds_meta.rs`、`crates/trojan-core/src/lib.rs`、`crates/plugin-host/src/uds.rs`、`plugins/plugin-httpupgrade/Cargo.toml`、`plugins/plugin-httpupgrade/src/main.rs`
  - **实施细节**：将 `ConnMeta`（连同 `OutboundDialMeta`）放入零重型依赖的 `crates/trojan-core`，`crates/plugin-host` 通过 `pub use trojan_core::ConnMeta;` 保持 API 兼容；`plugins/plugin-httpupgrade/Cargo.toml` 改为依赖 `trojan-core`（不再编译 `ureq`/`rustls`/`aws-lc-sys`/`ed25519-dalek`）；HTTP Upgrade 请求校验支持 `req_path.split('?').next() == Some(expected_path.as_str())` 并校验 `Connection` 头包含 `upgrade` token。

- [x] **[P2-2] 补充正向 Mux `v2` 内 `Command::UdpAssociate` 子流的端到端回归测试**
  - **改动文件**：`bins/trojan-rs/tests/e2e_rust.rs`
  - **实施细节**：在 `forward_mux_v2_auto_negotiates_and_echoes` 中新增一条 `Command::UdpAssociate` `simplesocks` 子流，发送并校验标准 Trojan UDP 分帧回包，锁死无 CRLF `simplesocks` 头与首包 UDP 帧的无缝衔接。

- [x] **[P2-3] 修正 `diagnose_spawn_error` 的 `/proc/mounts` 挂载点路径边界匹配**
  - **改动文件**：`crates/plugin-host/src/cache.rs`
  - **实施细节**：将字符串前缀 `path_str.starts_with(mount_point)` 替换为 `bin_path.starts_with(Path::new(mount_point))` 并按组件深度取最长匹配挂载点，避免 `/var/lib2` 误匹配 `/var/lib20`。

- [x] **[P2-4] 补齐 `plugin_e2e.rs` 关键安全与容错端到端测试**
  - **改动文件**：`bins/trojan-rs/tests/plugin_e2e.rs`
  - **实施细节**：新增 3 条核心断言：① `PluginSupervisor` 子进程异常退出（`exit 1`）后按退避策略自动拉起恢复服务；② 服务端 UDS 入站 `ConnMeta` 透传不同真实客户端 IP 时严格触发 `ip_limit = 1` 配额拦截；③ `control-auth` 与 `control-metrics` 接入主程序后的端到端鉴权放行/拒绝与指标快照刷新断言。

### 5.4 Phase 5 收口总验收门禁（全部通过方可打 V3 正式 Tag）

- [x] `cargo test --workspace`（120 passed / 0 failed / 0 ignored）与 `cargo test --workspace --features trojan-rs/plugins`（129 passed / 0 failed / 0 ignored）全部通过。
- [x] `cargo clippy --workspace --all-targets` 与 `cargo clippy --workspace --all-targets --features trojan-rs/plugins` 零警告。
- [x] 4 组合特性矩阵构建通过（依赖树核验：默认无 `ring`，`tls-ring` 无 `aws-lc-sys`；`cargo-deny` 本机未安装，待 CI 执行）：
  - 默认（`aws-lc-rs`，无 `plugins`）
  - 默认 + `--features plugins`（`aws-lc-rs` + `plugins`）
  - `--no-default-features --features tls-ring`（`ring`，无 `plugins`）
  - `--no-default-features --features tls-ring,plugins`（`ring` + `plugins`）
- [x] `docker build -t trojan-rs:v3-check .` 与 `docker build --build-arg CARGO_FEATURES="--features plugins" -t trojan-rs:v3-plugins-check .` 容器构建双双通过（OrbStack `29.8.2 aarch64`）。
- [x] Linux `aarch64` release 容器产物实测（glibc `bookworm-slim`）：无 `plugins` **`5,709,816 B`（5.45 MiB `< 6.8 MiB`）**，含 `plugins` **`7,152,032 B`（6.82 MiB `< 7.5 MiB`）**；`scripts/docker-interop-test.sh`（`trojan-rs:v3-plugins-check` ↔ `trojan-go:v1.5.1-test`）A1–A7 + B1–B2 全通（14s）。
- [ ] 待 CI 执行项：静态 `musl`（`x86_64` / `aarch64`）产物体积核验、`cargo deny check bans`（本机未装 `cargo-deny`，已用 `cargo tree --edges normal` 确认 4 组合均无 `openssl`/`openssl-sys` 且无 `ring`/`aws-lc-sys` 共存）与 `scripts/full-compat-test.sh`（`M1-M5`，需 `COMPAT_HELPER` 与 Linux `ss`）。
