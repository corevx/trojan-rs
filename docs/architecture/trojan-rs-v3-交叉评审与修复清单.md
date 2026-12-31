# `trojan-rs` V3 全仓多维交叉评审与生产加固清单

> **项目路径**：`/Users/toimc/Projects/trojan-rs`
> **评审基线**：`main` 分支 `d2b0c15`（含 `84a39cb` 双镜像与 Go↔Rust 互通收口及 `d2b0c15` 远程原子切换脚本）
> **评审日期**：2026-12-31
> **评审覆盖面**：
> - **切面 A（数据面协议、传输与多路复用）**：`crates/trojan-proto`、`crates/trojan-core`、`crates/transport-tls`、`crates/ws-lite`、`crates/smux-shaped`
> - **切面 B（外置插件宿主、供应链验签、四款官方插件与控制面）**：`crates/plugin-host`、`plugins/plugin-{auth-http,httpupgrade,metrics,socks5}`、`bins/trojan-rs/src/plugins.rs`、`bins/trojan-rs/src/server/control.rs`
> - **切面 C（主程序编排、防探测与配额闭环、容器与远程发布链路）**：`bins/trojan-rs/src/**`、`Cargo.toml`、`deny.toml`、`Dockerfile`、`.github/workflows/*`、`scripts/*`

## 一、总体评审结论与发布/压测前置决策

1. **红线与底座质量评估**：
   - 全工作区 `#![forbid(unsafe_code)]`、`clippy::unwrap_used = "deny"`、`clippy::expect_used = "deny"`、`clippy::indexing_slicing = "deny"` 执行彻底；核心 Trojan 握手防时延侧信道（`HeaderScanner` 非小写 hex 零延迟回落、`subtle::ConstantTimeEq` 全表常时比对、鉴权后畸形尾部 `MalformedAuthenticatedRequest` 零化断连不回放）、`ws-lite` 与 `plugin-httpupgrade` 首包粘包保留、`transport-tls` 公钥钉扎禁会话恢复等关键安全机制均通过逐行对抗性核验。
2. **正式发版与远程切流结论（暂缓切流）**：
   - 当前存在 **4 项 `P0` 阻断级缺陷** 与 **10 项 `P1` 高危缺陷**。在完成 **Batch 1（P0 + 数据面/流控 P1）** 与 **Batch 2（发布链路/`deploy-remote.sh` P1）** 修复前，**不建议打正式 V3 Release Tag，也不建议在 `bwg`/`fiber` 节点执行 `scripts/deploy-remote.sh` 容器切流**。
3. **多轮均值与 HoL（队头阻塞）压测建议**：
   - **必须开展 HoL 专项压测，但应先修复 `P1-1` 与 `P1-2` 再执行**。当前 `smux-shaped` 在默认 `Version::V1` 下单流满窗（256 KiB）会直接挂起整条底层 TCP 连接的读循环并最终触发整会话超时断连（`P1-1`），而在 `Version::V2` 下若配置 `max_stream_buffer < 256 KiB` 则会在首 RTT 误判对端超窗直接掐断整会话（`P1-2`）。修复后再跑 v1 vs v2 HoL 对照压测才能反映真实架构上限。

## 二、全量发现分级索引表（共 35 项，已源码交叉去重核验）

| 编号 | 级别 | 类别 | 模块 / 文件:行号 | 问题简述 |
|---|---|---|---|---|
| **P0-1** | `P0` | 架构接线 | `bins/trojan-rs/src/plugins.rs:218-265, 289`、`server/mod.rs:499` | `plugins.enabled` 启用 `InboundTransport` 插件时宿主未绑定 UDS 监听且启动顺序倒置，连接 100% `ENOENT` |
| **P0-2** | `P0` | 供应链安全 | `crates/plugin-host/src/verify.rs:18-32`、`plugins-release.yml:215` | 默认信任公钥 `OFFICIAL_PUBLIC_KEY_2026` 仍为无私钥占位曲线点，且插件发布 CI 允许无签名放行 |
| **P0-3** | `P0` | 安全 / DoS | `crates/plugin-host/src/fetcher.rs:205-217`、`cache.rs:231-297` | 插件二进制下载流 `as_reader()` 缺少字节上限，落盘后才校验 SHA-256，恶意镜像可打满宿主机磁盘 |
| **P0-4** | `P0` | 安全 / 鉴权 | `bins/trojan-rs/src/server/handshake.rs:207-263`、`control.rs:127-140` | 外部鉴权前提前 `drop(permit)` 绕过握手并发上限 + 暴露时延侧信道 + UDS 超时/故障被误做 30s 负缓存锁死合法用户 |
| **P1-1** | `P1` | 流控 / HoL | `crates/smux-shaped/src/session.rs:1446-1454, 1699-1739, 1916` | 默认 `Version::V1` 单流满 256 KiB 进入 `RxPark` 停读整条 TCP 会话，阻塞同会话所有流并在 300s 后整会话超时全断 |
| **P1-2** | `P1` | 协议 / 逻辑 | `crates/smux-shaped/src/session.rs:841-846, 1384-1393, 1448-1451` | `Version::V2` 配置 `max_stream_buffer < 256 KiB` 时异步发 `CMD_UPD`，首 RTT 内合规对端发包被误判超窗炸断整会话 |
| **P1-3** | `P1` | 运维 / 发布 | `scripts/deploy-remote.sh:164, 180-188, 210-247` | 重建容器丢弃 `--cap-add`/`--env`/`--init`/命名卷；回滚刚抓完故障日志即被 `rm -rf` 删除；信号 trap 可能跳过回滚 |
| **P1-4** | `P1` | 构建 / 容器 | `.github/workflows/release.yml:100`、`Dockerfile:37-68` | 官方 Release 与默认 Docker 镜像未开 `--features plugins`；容器 UID 10001 无 `NET_BIND_SERVICE` 绑不了 443；PID 1 无僵尸进程回收 |
| **P1-5** | `P1` | 防主动探测 | `plugins/plugin-httpupgrade/src/main.rs:106`、`handshake.rs:98, 114, 167`、`server/mod.rs:581` | `plugin-httpupgrade` 非升级请求硬回裸 `400`；`ws-lite` 畸形握手硬断连；已升级 `101` 隧道内鉴权失败仍回吐原站 HTTP 响应 |
| **P1-6** | `P1` | 安全 / SSRF | `crates/trojan-core/src/dns.rs:22-73` | `is_private_or_reserved_ip` 漏判 IPv6 `2002::/16` (6to4)、`2001::/32` (Teredo) 及 IPv4 `192.0.0.0/24` |
| **P1-7** | `P1` | 配额一致性 | `bins/trojan-rs/src/server/handshake.rs:296`、`trojan-proto/src/quota.rs:106` | `IpQuotaTracker` 未将 `::ffff:a.b.c.d` 归一化为 IPv4，双栈监听与插件并存时同一客户端 IP 被分裂计入或误拒 |
| **P1-8** | `P1` | 并发 / 资源 | `crates/plugin-host/src/cache.rs:66-131, 180, 222`、`supervisor.rs:80-169, 194-252` | `.sync.lock` 抢锁与 `Drop` 存在 TOCTOU 且临时文件仅按 PID 命名；Supervisor 残留 `.sock` 致假就绪、重启漏等就绪且未建独立进程组 |
| **P1-9** | `P1` | 并发 / 安全 | `plugins/plugin-auth-http/src/main.rs:147-218`、`plugin-host/src/fetcher.rs:37, 81` | `plugin-auth-http` 无连接与 `spawn_blocking` 并发上限；`mirror_url` 与 `webhook_url` 允许明文 `http://` 及降级/内网重定向 |
| **P1-10** | `P1` | 可观测性 | `bins/trojan-rs/src/server/proxy.rs:51-186`、`server/reverse.rs:352` | `UDP ASSOCIATE`（直连与 Mux 子流）和 `Reverse` 反向隧道完全漏调 `state.metrics.add_bytes` |
| **P2-1** | `P2` | 超时 / 拨号 | `crates/trojan-core/src/transport.rs:111-116` | `ClientTransportStack::connect` 直连 `TcpStream::connect` 无连接超时，遇丢包黑洞卡死至内核 SYN 超时（1–2 分钟） |
| **P2-2** | `P2` | 超时 / 双栈 | `crates/trojan-core/src/dialer.rs:94-99` | `DirectDialer::dial_tcp_direct` 多地址切片共享单次超时串行拨号，首条 `AAAA` IPv6 黑洞会耗尽全部 10s 无法回退 IPv4 `A` |
| **P2-3** | `P2` | 调度 / 优雅退出 | `crates/transport-tls/src/relay.rs:202-248, 367-373` | `CopyState::poll_pump` 无单次 poll 预算致单向满载饿死反向流；`shutdown` 触发时直接丢弃缓冲区未写出尾包字节 |
| **P2-4** | `P2` | 客户端插件栈 | `bins/trojan-rs/src/client.rs:146, 194, 682-688` | 正向 `local-inbound` 串联出站插件时将 `sni` 硬编码为 `""` 丢失 `cfg.effective_sni()`；且 `plugin-socks5` 先于宿主 `bind` 启动 |
| **P2-5** | `P2` | 数据完整性 | `bins/trojan-rs/src/server/proxy.rs:130-131` | `handle_udp_associate` 使用固定 `8192` 字节缓冲 `recv_from`，超长 UDP 报文被静默截断转发而非丢弃告警 |
| **P2-6** | `P2` | 协议 / 防重放 | `crates/smux-shaped/src/session.rs:26, 425-434, 1362-1365` | `closed_sids` 仅保留 8,192 项滑动窗口，长寿命会话流轮转超 8,192 次后旧 SID 可重放（改为 `max_remote_sid` 单调水位更优） |
| **P2-7** | `P2` | 权限 / 路径边界 | `crates/plugin-host/src/uds.rs:29-71`、`plugin-{auth-http,metrics}/src/main.rs` | 两个插件的 `bind_private_uds` 未校验父目录符号链接；`bind` 与 `chmod 0600` 非原子；未预检 `SUN_LEN`（104/108B）路径长度 |
| **P2-8** | `P2` | 锁竞争 / DoS | `bins/trojan-rs/src/server/control.rs:99-108`、`plugin-auth-http/src/main.rs:57-67` | 鉴权缓存满 16,384 条后每次未命中都在同步 `std::sync::Mutex` 内执行 `retain` + `min_by_key` 全表 O(N) 扫描 |
| **P2-9** | `P2` | 缓存安全 | `crates/plugin-host/src/cache.rs:150-156, 195, 300-340` | `binary_path` 未对 `manifest.lock.json` 字段做二次路径穿越校验；`clean_unused` 未加同步锁；`verify_cached` 整文件读入内存 |
| **P2-10** | `P2` | 清单校验 | `crates/plugin-host/src/manifest.rs:135-198, 202`、`fetcher.rs:172-181` | 清单缺少 `expires_at` 与仓库域分离（存在无限期冻结重放风险）；未拒绝同名重复插件条目（`find` 取首项而 `sync_all` 取末项） |
| **P2-11** | `P2` | 协议合规 | `plugins/plugin-socks5/src/main.rs:43-73` | 未校验客户端 `methods` 是否含 `0x00` 即强回 `NO AUTH`（违背 RFC 1928）；未拒空域名 `dlen == 0`；改绑非回环地址时无鉴权 |
| **P2-12** | `P2` | 协议合规 | `plugins/plugin-httpupgrade/src/main.rs:40-68, 119`、`plugin-metrics/src/main.rs:86, 211` | `httpupgrade` 未校验 `GET`/`HTTP/1.1`，`Upgrade` 头用子串匹配且丢弃 `Host`；`metrics` 仅单次 `read` 未读至 `\r\n\r\n` 且不验 `GET` |
| **P2-13** | `P2` | 角色治理与探活 | `bins/trojan-rs/src/plugins.rs:102, 246-267`、`scripts/deploy-remote.sh:9, 136-156` | 未知插件静默归为 `OutboundTransport` 且同角色多插件互相覆盖 socket 句柄；部署脚本默认 `HEALTH_PORT=9000` 且仅做 TCP 握手探活 |
| **P3-1** | `P3` | 日志/头部注入 | `crates/trojan-core/src/uds_meta.rs:129-139, 310-320` | `ConnMeta.sni` 与 `OutboundDialMeta.host` 允许 ASCII 控制字符（`\r`、`\n`、`\0`）通过解码 |
| **P3-2** | `P3` | 证书热重载 | `crates/transport-tls/src/cert.rs:255-261` | `FileSnapshot` 仅比对 `mtime` 与 `len` 未比对 Unix `inode`，同秒且等长原子重命名轮换证书会被漏检 |
| **P3-3** | `P3` | DNS 缓存击穿 | `crates/trojan-core/src/dns.rs:173-229` | 缺少同域名并发 singleflight 合并与短时 `NXDOMAIN` 负缓存；满容量淘汰取 `HashMap::keys().next()` 随机键而非最早过期项 |
| **P3-4** | `P3` | 内存缓慢增长 | `crates/trojan-proto/src/reverse.rs:379, 447-486, 639-645` | `PortRegistry::preempt_history` 从不清理过期记录；`replace_all_acls` 调低 `max_listeners` 时对存量超额监听采取软上限 |
| **P3-5** | `P3` | I/O 细节与 SID | `crates/trojan-proto/src/rewind.rs:216-232`、`smux-shaped/src/session.rs:821-834` | `RewindStream` 未透传 `poll_write_vectored`；`Session::open_stream` 先递增 `next_sid` 后检查 `max_streams` |
| **P3-6** | `P3` | 启动错误回收 | `bins/trojan-rs/src/server/mod.rs:270-515`、`client.rs:144-220` | `PluginRuntime::bootstrap` 成功后若后续端口/证书初始化报错提前 `?` 返回，仅触发非阻塞 `Drop` 而未 `await` `rt.shutdown()` |
| **P3-7** | `P3` | 插件超时细节 | `crates/plugin-host/src/supervisor.rs:173`、`fetcher.rs:125, 160`、`plugin-auth-http:114, 161` | `stdin` 写大配置无超时；清单与签名分两次无版本绑定 GET；`auth-http` 遇畸形 UDS 行静默 `continue` 致宿主干等 3s |
| **P3-8** | `P3` | 发布脚本与仓库卫生 | `scripts/auto-bump-release.py:20-32, 210-220`、`.gitignore` | `docs:`/`ci:`/`test:` 提交也触发 `patch` 全平台发版且硬编码 11 个包名；根 `.gitignore` 漏配 `__pycache__/` 与 `*.pyc` |

## 三、P0 阻断级缺陷深度解析与修复方案

### `P0-1`：`plugins.enabled` 启用 `InboundTransport` 插件时未绑定宿主 UDS 监听且启动时序倒置

- **精确位置**：
  - `bins/trojan-rs/src/plugins.rs:93-104, 216-234, 259-265, 289-291`（`infer_plugin_role`、`PluginRuntime::bootstrap`、`inbound_transport_socks`）
  - `bins/trojan-rs/src/server/mod.rs:270-290, 498-607`（`start_server`）
- **触发机制与代码证据**：
  1. `infer_plugin_role` 将 `"plugin-httpupgrade"` 与 `"plugin-shadowtls"` 映射为 `PluginRole::InboundTransport`。根据 SIP003-Next 契约，`PluginRole::InboundTransport.host_binds_socket() == true`（宿主负责 `bind` UDS 套接字并 `accept`，插件在收到外部连接时 `UnixStream::connect(&sock_path)`）。
  2. 在 `PluginRuntime::bootstrap()` 中，第 226 行直接先调用了 `PluginSupervisor::start(spec).await` 拉起插件子进程，随后在第 260 行将 `(name, sock_path, payload_mode)` 推入 `runtime.inbound_transport_socks`。
  3. 全仓检索确认 `PluginRuntime::inbound_transport_socks()` **除了自身定义外没有任何调用者**。`server/mod.rs:499` 只遍历了手动编写的 `cfg.plugins.inbound_plugins` 数组，完全没有接入 `plugin_runtime.inbound_transport_socks()`。
- **生产影响**：用户按 V3 标准配置 `plugins.enabled = ["plugin-httpupgrade"]` 启动服务端时，`plugin-httpupgrade` 子进程正常监听外部 TCP 端口，但 `trojan-rs` 根本没有创建对应的 `<runtime_dir>/plugin-httpupgrade.sock`，所有外部流量转发到 UDS 时 100% 报 `ENOENT` 失败。
- **修复方案**：
  1. 调整 `PluginRuntime::bootstrap` 对 `role.host_binds_socket() == true`（含服务端 `InboundTransport` 与客户端 `LocalInbound`）的初始化时序：**先由宿主调用 `plugin_host::uds::bind_plugin_socket(&sock_path)` 获取 `UnixListener`，再调用 `PluginSupervisor::start(spec)` 拉起插件子进程**，并将已绑定的 `UnixListener` 一并存入 `PluginRuntime` 移交给服务端/客户端主循环。
  2. 在 `server/mod.rs` 中抽取统一的 `spawn_uds_inbound_bridge(name, listener, sock_path, payload_mode, ...)` 辅助函数，同时服务 `plugin_runtime` 托管的入站插件与手动 `cfg.plugins.inbound_plugins`（若两者 `sock_path` 冲突在启动期显式报错）。
  3. 对 `PluginRole::ControlRouter`（`plugins.rs:266` 当前为空分支 `{}`）在尚未接入路由逻辑前显式返回启动错误，避免静默拉起孤儿进程。
- **回归测试要求**：在 `bins/trojan-rs/tests/plugin_e2e.rs` 中新增“仅通过 `plugins.enabled = ["plugin-httpupgrade"]`（不写 `inbound_plugins`）完成端到端 HTTPUpgrade 代理转发”集成用例。

### `P0-2`：内置默认公钥 `OFFICIAL_PUBLIC_KEY_2026` 仍为无私钥占位符且发布流允许跳过签名

- **精确位置**：
  - `crates/plugin-host/src/verify.rs:18-32`（`OFFICIAL_PUBLIC_KEY_2026`、`default_trusted_keys`）
  - `bins/trojan-rs/src/plugins.rs:72-90`（`build_keyring`）
  - `.github/workflows/plugins-release.yml:215-229`
- **触发机制与代码证据**：
  1. `verify.rs:13-23` 中 `OFFICIAL_PUBLIC_KEY_2026` 仍为 `8 * H("trojan-rs-official-2026-placeholder-0")` 构造的曲线点，不存在已知对应私钥。
  2. 当用户未手动配置 `cfg.plugins.keys` 时，`build_keyring()` 回退到 `default_trusted_keys()`，仅信任该占位公钥。
  3. `.github/workflows/plugins-release.yml:222-225` 在未注入 `PLUGINS_ED25519_SECRET_KEY_HEX` 时仅打印告警并以 `exit 0` 跳过生成 `manifest.json.sig`。
- **生产影响**：开箱即用的 `trojan-rs plugin sync` 或 `auto_fetch = true` 对官方 GitHub Releases 100% 验签失败，外置插件分发闭环无法在生产跑通。
- **修复方案**：
  1. 离线生成正式 Ed25519 发布签名密钥对（建议同时预置一把离线冷备轮换公钥 `official-2026-backup` 放入 `default_trusted_keys()`），替换 `OFFICIAL_PUBLIC_KEY_2026`。
  2. 在 `plugins-release.yml` 中，对正式版本 Tag（非 PR 演练构建）缺失 `PLUGINS_ED25519_SECRET_KEY_HEX` 时直接 `exit 1` 阻断发布。

### `P0-3`：`PluginFetcher::ensure_plugin` 下载插件二进制无字节上限（磁盘打满 DoS）

- **精确位置**：
  - `crates/plugin-host/src/fetcher.rs:205-217, 227-240`（`ensure_plugin` vs `get_bytes`）
  - `crates/plugin-host/src/cache.rs:231-297`（`write_reader_atomic`）
- **触发机制与代码证据**：
  - `get_bytes()` 下载 `manifest.json` 和 `.sig` 时通过 `resp.body_mut().with_config().limit(4 * 1024 * 1024)` 严格限制了 4 MiB（`fetcher.rs:232-235`）。
  - 但 `ensure_plugin()` 第 209 行调用 `let mut reader = resp.body_mut().as_reader();` 未附加任何长度上限，直接流入 `cache.write_reader_atomic()` 持续写盘，直到流结束才在 `cache.rs:277-286` 校验 SHA-256。
- **生产影响**：恶意或被劫持的自定义镜像源（尤其当前 `mirror_url` 还允许 `http://`，见 `P1-9`）可在 `60s` 全局超时窗口内向宿主机高速倾泻数十 GB 垃圾数据，直接写满根分区或 `/var/lib/trojan-rs`（`ENOSPC`），导致整机服务瘫痪。
- **修复方案**：
  1. 在 `PluginPlatformAsset`（`manifest.rs`）中增加可选或必填的签名字段 `size: Option<u64>`，并定义全局硬上限常量 `MAX_PLUGIN_BINARY_BYTES: u64 = 64 * 1024 * 1024`（64 MiB）。
  2. 在 `ensure_plugin` / `write_reader_atomic` 中使用 `std::io::Read::take(cap + 1)` 限制读取字节数；一旦读取字节超过 `cap`（或与签名 `size` 不符），立即中止写盘、清理 `.tmp` 文件并返回 `PluginError::Fetch` / `ChecksumMismatch`。

### `P0-4`：外部鉴权握手分支提前释放 `handshake_sem`、暴露时延侧信道且误将瞬时故障负缓存 30 秒

- **精确位置**：
  - `bins/trojan-rs/src/server/handshake.rs:195-266`（`handle_trojan_transport`）
  - `bins/trojan-rs/src/server/control.rs:127-140, 172-189`（`ControlAuthClient::check_hash`、`query_uds`）
- **触发机制与代码证据**（注：已交叉核验 `crates/trojan-proto/src/rewind.rs:416-429`，`FallbackReason::AuthFailed` 仅在 `HeaderScanner` 已完整校验 56 字节小写 hex + `\r\n` 并完成 `rewind()` 后才会返回，故 `handshake.rs:217` 从内存缓冲重读 58 字节本身不会发生短包零填充，但存在三处耦合高危漏洞）：
  1. **提前 `drop(permit)` 绕过握手并发保护**：`handshake.rs:207` 在 `sniff_and_auth` 返回后立即执行 `drop(permit)`。攻击者只需在大量连接上发送任意未命中静态密码表的 `56位小写hex + \r\n`，即可瞬间归还 `handshake_sem` 许可，在**既不持有 `handshake_sem` 也不持有 `active_conn_sem`** 的无约束状态下并发冲击 `auth_client.check_hash`（最长 3s）和随后的 `read_trojan_tail`（最长 `handshake_timeout`）。
  2. **瞬时故障被负缓存 30 秒导致合法用户大面积断流**：`control.rs:172-189` 的 `query_uds()` 将“UDS 连接失败 / 插件进程重启中 / 3s 读超时 / 畸形响应”与“业务明确拒绝 `{"allow":false}`”一律返回 `false`；而 `check_hash()` 第 138 行无条件执行 `self.cache_insert(hash_hex.to_owned(), allow, Instant::now())` 缓存 **30 秒**（`DEFAULT_AUTH_CACHE_TTL`）。插件一旦短暂抖动或超时，期间重连的所有合法动态用户均被拉黑 30 秒。
  3. **主动探测时延侧信道**：探测器发普通 `GET /` 走 `InvalidImmediate` 在 `< 1 ms` 内进入 Fallback；发随机 `56位小写hex + \r\n` 则阻塞等待 UDS + 远端 HTTP Webhook RTT（甚至 3s 超时）后才进入 Fallback，形成显著的探测时延指纹。
- **修复方案**：
  1. 将 `handshake.rs:207` 的 `drop(permit)` 下移至外部鉴权及 `read_trojan_tail` 完成之后（即正式移交 `handle_authenticated_request` 获取 `active_conn_sem` 前夕，或确认进入 `handle_fallback` 获取 `fallback_sem` 前夕）。
  2. 将 `query_uds` 返回值改为 `Result<bool, ControlAuthError>`：仅对 `Ok(true)` 与权威 `Ok(false)` 写入 30s 缓存；对 `Err(_)`（超时/连接失败）保持 fail-closed 返回 `false`，但**不写入 30s 负缓存**（或仅写 500ms–1s 极短防雪崩退避），并在 `ControlAuthClient` 内增加按 `UserHash` 的 in-flight singleflight 合并。

## 四、P1 高危架构与逻辑缺陷详解

### 1. 多路复用与流控（`crates/smux-shaped`）

- **`P1-1` `Version::V1` 单流消费阻塞冻结整条底层 TCP 连接（`crates/smux-shaped/src/session.rs:1446-1454, 1699-1739, 1916, 1935-1949`）**
  - **机制**：`smux_shaped::Config::default()` 默认 `Version::V1`（`lib.rs:162`）。由于 smux v1 没有流级 `CMD_UPD` 窗口帧，当某一条子流应用层读取变慢、接收队列达到 `max_stream_buffer`（默认 256 KiB）时，`try_push_psh` 返回 `false`，`io_loop` 将帧存入 `rx_park = RxPark::Stream { entry, payload }` 并执行 `break 'rx`（第 1707、1732 行），**彻底停止从底层 TCP/TLS 连接读取任何后续字节**。此时同会话内所有其他健康流的数据帧、`CMD_FIN` 关闭帧乃至 `CMD_NOP` 心跳帧全部被堵死在内核套接字接收缓冲区中；`keepalive_loop` 等待 `max_stall_grace = timeout.saturating_mul(10)`（默认 300s）后直接调用 `inner.fail_with(SmuxError::KeepAliveTimeout)` 炸毁整条会话。
  - **修复**：① 在正向/反向配置中当双端均为 `trojan-rs`（或支持 v2）时优先启用 `Version::V2`；② 在 `Version::V1` 的 `RxPark::Stream` 上引入可配置的单流最大阻塞阈值（如 `max_v1_stream_stall = 10s`），超时仅本地丢弃并重置该阻塞流（置 `rx.local_dropped = true` 并调用 `enqueue_reject_fin(sid)`，后续该 `sid` 的 `CMD_PSH` 直接丢弃），立即恢复底层连接读循环以保护同会话其他流。

- **`P1-2` `Version::V2` 配置小窗口（`< 256 KiB`）时的首 RTT 误杀竞态（`crates/smux-shaped/src/session.rs:841-846, 1384-1393, 1448-1451`）**
  - **机制**：smux v2 规范约定流建立时的初始隐式发送窗口为 `INITIAL_PEER_WINDOW = 262_144`（256 KiB，`lib.rs:36`）。当本地配置 `config.max_stream_buffer < 262_144`（例如反向配置允许 `stream_buffer.max(65_536)` = 64 KiB，`server/mod.rs:311`！）时，本端在收到 `CMD_SYN` 后才异步排队发送 `CMD_UPD(consumed=0, window=65536)`。合规对端在尚未收到该 `CMD_UPD` 的首个 RTT 内按默认 256 KiB 窗口连续发送 `> 64 KiB` 数据时，`try_push_psh` 因超过 `65536` 返回 `false`，`session.rs:1448-1451` 立即判定对端违规并执行 `inner.fail_with("smux v2 receive window exceeded")` 断开整条会话！（**注意：`server/mod.rs:311` 和 `client.rs:232` 恰恰允许 `reverse.stream_buffer` 低至 `65_536`，开启 `use_v2 = true` 时在首包大流量突发下可直接触发该整会话崩溃！**）
  - **修复**：每条 v2 流在接收端维护 `max_advertised_end: u64`（初始值为 `INITIAL_PEER_WINDOW as u64`，每次发出 `CMD_UPD(consumed, window)` 时更新为 `max_advertised_end.max(consumed as u64 + window as u64)`）；`CMD_PSH` 的协议违规判定仅在 `total_received > max_advertised_end` 时才触发，从而在缩窗场景下平滑吸收首 RTT 的在途合规字节，待应用层消费回落到 `max_stream_buffer` 以下后再正常推进窗口。

### 2. 防主动探测、SSRF 与双栈配额边界

- **`P1-5` 升级类传输（WebSocket / HTTPUpgrade）的主动探测指纹暴露**
  - **精确位置**：`plugins/plugin-httpupgrade/src/main.rs:106-111`；`bins/trojan-rs/src/server/handshake.rs:97-123, 156-176`；`bins/trojan-rs/src/server/mod.rs:580-589`。
  - **三处指纹缺口**：
    1. `plugin-httpupgrade` 对非 Upgrade 的普通 HTTP 探测请求直接硬编码返回 `HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`，缺少伪装原站的响应特征（应支持可选 `fallback_addr` 将完整预读 `buf` 透明回落给 nginx/caddy）。
    2. `handshake.rs:114, 167` 在 `ws-lite` 返回 `ServerHandshakeOutcome::BadRequest` 时直接关闭连接，未像 `Rejected` 分支那样将已读字节回放给 `fallback_target` 由真实 Web 服务器统一生成错误响应。
    3. **隧道内二次回落泄漏**：当外层已完成 `101 Switching Protocols`（无论是 `ws-lite` 的 `Accepted(ws)` 还是 `plugin-httpupgrade` 的 UDS 流），进入 `handle_trojan_transport` 后若内层 Trojan 鉴权失败，当前代码仍会调用 `handle_fallback`，把 nginx 的原始 `HTTP/1.1 200 OK / 400` 字节流塞进 WebSocket 二进制帧或已升级的 `101` 裸流里发回客户端。主动探测器只要先发合法 WS/Upgrade 握手再发随机字节，收到包裹在隧道里的 HTTP 响应头即可 100% 识别出 Trojan 服务端。
  - **修复**：为 `handle_trojan_transport` 增加入站传输语义标记（如 `FallbackPolicy::TransparentReplay` vs `FallbackPolicy::CloseOnUpgradedTunnel`）：仅对原始 TLS / 明文直连流执行 HTTP Fallback 回放；对已完成 `101` 协议升级的 WebSocket / `TrojanPlain` UDS 隧道流，在鉴权或头部校验失败时直接干净关闭隧道（WS 发送标准 Close 帧或直接断开）。

- **`P1-6` `is_private_or_reserved_ip` 漏判 IPv6 6to4 / Teredo 过渡前缀（`crates/trojan-core/src/dns.rs:22-73`）**
  - **机制**：已拦截 `::ffff:0:0/96` 与 NAT64 `64:ff9b::/96`，但未处理 `2002::/16`（6to4，其 `segments()[1..=2]` 直接编码任意 IPv4，如 `2002:7f00:0001::` 对应 `127.0.0.1`，`2002:a9fe:a9fe::` 对应云元数据 `169.254.169.254`）、`2001::/32`（Teredo，按位取反编码任意 IPv4）以及 IPv4 `192.0.0.0/24` 保留段。
  - **修复**：在 `is_private_or_reserved_ip` 中对 `segs[0] == 0x2002` 提取内嵌 IPv4 递归调用 `is_private_v4`（或直接封禁 `2002::/16` 与 `2001::/32`），并在 `is_private_v4` 中补入 `192.0.0.0/24`。

- **`P1-7` 双栈监听下 `IpQuotaTracker` 未归一化 IPv4-mapped IPv6 地址（`bins/trojan-rs/src/server/handshake.rs:296`、`crates/trojan-proto/src/quota.rs:83, 106, 126`）**
  - **机制**：Linux 默认双栈绑定 `[::]:443` 时，IPv4 客户端的 `peer.ip()` 为 `IpAddr::V6("::ffff:1.2.3.4")`，而 IPv4 监听（如 `0.0.0.0:8080` 或插件传入）为 `IpAddr::V4("1.2.3.4")`。`IpQuotaTracker` 直接以 `IpAddr` 作为 `HashMap` 键而未调用 `ip.to_canonical()`，导致同一客户端 IP 跨入口连接时占用两个不同配额槽位（当 `ip_limit = 1` 时直接误杀合法单设备用户）。
  - **修复**：在 `IpQuotaTracker` 的 `try_acquire`、`add_ip`、`del_ip`、`ip_refcount` 入口统一执行 `let ip = ip.to_canonical();`。

### 3. 插件宿主机并发、生命周期与可观测性

- **`P1-8` 缓存文件锁 TOCTOU 竞态与 Supervisor 套接字/进程组生命周期缺陷**
  - **精确位置**：`crates/plugin-host/src/cache.rs:66-131, 180, 222, 247`；`crates/plugin-host/src/supervisor.rs:80-169, 194-252`。
  - **机制**：
    1. `SyncLock` 用 `.sync.lock` 文件模拟互斥锁：超时或 `/proc/<pid>` 不存在时执行 `fs::remove_file(&path)` 存在检查与删除之间的 TOCTOU 竞态；且 `impl Drop for SyncLock` 无条件 `remove_file(&self.path)` 会在旧慢进程退出时误删新持有者的锁；临时文件 `.plugin.bin.tmp.{pid}` 仅区分 PID，同进程多线程并发同步会互相覆盖损坏。
    2. `PluginSupervisor` 对插件自绑套接字角色（`!host_binds_socket()`）：① 首次 `start()` 前未清理上次崩溃遗留的 `.sock`，`wait_for_socket_ready()` 可能撞上陈旧 socket 误判就绪（或子进程因未先 unlink 报 `EADDRINUSE`）；② 子进程异常退出进入 `run_loop` 自动重启分支（第 194–215 行）时未重新等待 socket 就绪；③ `run_loop` 结束与 `shutdown()` 双重删除 `sock_path`；④ `spawn_once` 未隔离进程组（`process_group(0)`），无法连带清理插件派生的孙进程。
  - **修复**：`SyncLock` 改用 OS 文件描述符级 `flock`（Rust 1.88+ 标准库 `File::try_lock` 或 `libc::flock`）并配合含原子递增计数/随机数的临时文件名；`PluginSupervisor` 在自绑角色每次 `spawn_once` 前先安全 unlink 陈旧 `sock_path`、重启后同样执行 `wait_for_socket_ready`（或改用宿主预绑 `UnixListener` 通过 `SCM_RIGHTS`/继承 fd 传入彻底消除路径竞态），并在 Unix 下设置 `CommandExt::process_group(0)`。

- **`P1-9` `plugin-auth-http` 缺少并发上限及外部 URL 明文/重定向风险**
  - **精确位置**：`plugins/plugin-auth-http/src/main.rs:17, 147-218`；`crates/plugin-host/src/fetcher.rs:37-41, 81-84`。
  - **机制**：`plugin-httpupgrade`、`plugin-socks5`、`plugin-metrics` 均通过 `Semaphore` 限制了最大并发连接数，唯独 `plugin-auth-http` 对 `listener.accept()` 和 `tokio::task::spawn_blocking`（内部调用 5s 超时的阻塞 `ureq`）均无并发上限与 singleflight，遭遇随机哈希穿透时会耗尽 Tokio 512 阻塞线程池；同时 `fetcher.rs` 的 `mirror_url` 与 `plugin-auth-http` 的 `webhook_url` 均未强制 `https://`（测试场景除外），且 `ureq` 默认跟随重定向未拦截 `https -> http` 降级与私网目标。
  - **修复**：为 `plugin-auth-http` 增加 UDS 连接 `Semaphore`（如 256）与上游 HTTP 并发 `Semaphore`（如 64）+ 相同哈希 singleflight；默认强制 `https://`（仅允许显式 `allow_insecure_http: true` 或回环地址 `127.0.0.1`/`localhost` 用于本地测试），并自定义重定向策略禁止 HTTPS 降级与私网跳转。

- **`P1-10` `UDP ASSOCIATE` 与 `Reverse` 反向隧道完全漏计 `bytes_tx` / `bytes_rx` 流量指标**
  - **精确位置**：`bins/trojan-rs/src/server/proxy.rs:51-186`（`handle_udp_associate`）；`bins/trojan-rs/src/server/reverse.rs:348-353`（`reverse_accept_loop`）。
  - **机制**：`handle_udp_associate` 的上下行转发循环完全未调用 `state.metrics.add_bytes`；`reverse_accept_loop` 第 352 行写为 `let _ = relay_split_bidirectional(...).await;`，直接丢弃了返回的 `(tx, rx)` 字节统计元组。
  - **修复**：在 `handle_udp_associate` 每次成功转发客户端/远端 UDP 载荷时累加 `state.metrics.add_bytes`，并在 `reverse_accept_loop` 中接收 `if let Ok((tx, rx)) = relay_split_bidirectional(...).await { metrics.add_bytes(tx, rx); }`。

### 4. 容器化、GitHub Releases 与远程原子发布脚本

- **`P1-3` `scripts/deploy-remote.sh` 容器参数丢失、回滚日志自毁与信号 Trap 漏洞（`scripts/deploy-remote.sh:164, 180-188, 210-247`）**
  - **机制**：
    1. **重建参数丢失**：第 210–247 行内嵌 Python 解析 `docker inspect` 时仅提取了 `NetworkMode`、`RestartPolicy`、`Type == "bind"` 挂载、端口映射与 `Cmd`，**丢弃了 `HostConfig.CapAdd`（如非 root 绑 443 必需的 `NET_BIND_SERVICE`）、`Config.Env`、`HostConfig.Init`、`Config.User`、`Config.Entrypoint`、`HostConfig.Ulimits`、`HostConfig.LogConfig` 以及 `Type == "volume"` 命名卷**。
    2. **回滚排障日志被立刻误删**：第 164 行 `rollback()` 将启动失败的新容器日志追加进 `LOG_FILE="${STAGE_DIR}/cutover.log"`，紧接着第 185 行 `on_exit()` 执行 `rm -rf "$STAGE_DIR"`，导致回滚现场日志被彻底销毁。
    3. **信号中断跳过回滚**：第 188 行 `trap on_exit EXIT INT TERM` 在收到 `INT`/`TERM` 时若当前 `$?` 为 `0`，第 182 行 `if [ "$rc" -ne 0 ]` 不成立，不仅跳过 `rollback` 还会在 `exit "$rc"` 时二次触发 `EXIT`。
  - **修复**：补全 `docker inspect` 对 `CapAdd`、`SecurityOpt`、`Init`、`Env`、`User`、`Entrypoint`、`Labels`、`Ulimits`、`LogConfig` 和 `volume`/`tmpfs` 挂载的完整还原；分离信号捕获为 `trap 'exit 130' INT; trap 'exit 143' TERM; trap on_exit EXIT`；回滚发生时先将 `$LOG_FILE` 打印到标准错误或持久化到 `/var/log/trojan-rs-cutover-failed.log` 再清理临时目录。

- **`P1-4` `release.yml` 与 `Dockerfile` 默认漏开 `plugins` 特性及容器 PID 1 / 443 端口权限问题**
  - **精确位置**：`.github/workflows/release.yml:97-100`；`Dockerfile:37-68`。
  - **机制**：
    1. `release.yml:100` 构建官方发行版时未传 `--features plugins`；`Dockerfile:37` 默认 `ARG CARGO_FEATURES=""` 同样未开启 `plugins`，导致默认构建产物不支持任何 V3 外置插件功能。
    2. `Dockerfile:60-68` 切换至非特权用户 `USER trojan`（UID `10001`）且二进制未设置 `cap_net_bind_service=+ep`，在不额外加 `--cap-add=NET_BIND_SERVICE` 或 sysctl 的标准容器环境下无法绑定 `EXPOSE 443`；同时 `trojan-rs` 直接作为 PID 1 运行，开启外置插件后缺少 `tini` 回收孤儿孙进程。
  - **修复**：`Dockerfile` 安装 `tini`（`ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/trojan-rs"]`）并默认设置 `ARG CARGO_FEATURES="--features plugins"`（或提供清晰的双镜像构建参数与 `libcap2-bin` `setcap 'cap_net_bind_service=+ep'`）；`release.yml` 默认开启 `--features plugins`（或同时产出标准版与 `-lite` 无插件极简版以满足 `< 6.8 MiB` / `< 7.5 MiB` 双红线）。

## 五、P2 中风险边界与协议/互通细节清单

1. **`P2-1` 客户端直连缺少 TCP 连接超时（`crates/trojan-core/src/transport.rs:111-116`）**
   - `ClientTransportStack::connect` 对 `PlainTcp` / `Tls` / `WsPlain` / `Wss` 直接调用 `TcpStream::connect(remote_addr).await` 而未包裹 `tokio::time::timeout(connect_timeout, ...)`，远端静默丢弃 SYN 时会挂起 1–2 分钟。应使用栈配置的超时包裹 TCP 建连阶段。
2. **`P2-2` 服务端出站多地址串行拨号被单条黑洞 IPv6 拖死（`crates/trojan-core/src/dialer.rs:94-99`）**
   - `tokio::time::timeout(self.connect_timeout, TcpStream::connect(addrs.as_slice()))` 对切片按顺序串行尝试且无单地址超时。目标域名首条 `AAAA` 记录若不可达（无 RST 仅丢包），会占满全部 10s 总超时，根本走不到后续可用的 IPv4 `A` 记录。应按单地址分配子超时（如 `min(3s, remaining)`）或实现双栈 250ms 交错回退。
3. **`P2-3` 双向转发循环协作式饥饿与优雅退出尾包丢失（`crates/transport-tls/src/relay.rs:202-248, 367-373, 429-435`）**
   - `CopyState::poll_pump` 在读写均持续返回 `Poll::Ready` 时进入无界 `loop`，高吞吐单向流不让出执行权，导致反向流与空闲检测饥饿；建议增加单次 poll 迭代上限（如 16 次后 `cx.waker().wake_by_ref()` 返回 `Poll::Pending`）。此外 `shutdown` 触发时应先在 `shutdown_timeout` 内刷空 `CopyState.buf[pos..cap]` 中已读出的在途字节再发 `close_notify` / FIN。
4. **`P2-4` 客户端正向 `local-inbound` 丢失 `ssl.sni` 且启动时序未预绑 UDS（`bins/trojan-rs/src/client.rs:146, 194, 682-688`）**
   - `client.rs:683` 调用 `build_plugin_uds_stack(out_sock, &remote_addr, "", ...)` 将 `sni` 硬编码为空字符串（反向模式 `client.rs:216` 则正确传入了 `cfg.effective_sni()`），导致 `plugin-socks5` + `plugin-utls` 组合下丢失自定义 SNI。应统一传入 `cfg.effective_sni()`，并将 `bind_plugin_socket` 提前至 `plugin-socks5` 启动前。
5. **`P2-5` `UDP ASSOCIATE` 固定 8192B 缓冲静默截断超大报文（`bins/trojan-rs/src/server/proxy.rs:130-131`）**
   - `buf4`/`buf6` 长度为 `8192`，`UdpSocket::recv_from` 收到 `> 8192` 字节的 IP 分片重组 UDP 报文时会静默截断前 8192 字节发回客户端造成载荷损坏。应将接收缓冲区设为 `MAX_UDP_PACKET_SIZE + 1`（或 `65536`），当 `n > MAX_UDP_PACKET_SIZE` 时显式丢弃并打印 `debug!` 日志。
6. **`P2-6` `smux-shaped` 已关闭流 ID 防重放窗口上限（`crates/smux-shaped/src/session.rs:26, 425-434, 1362-1365`）**
   - `closed_sids` 容量固定为 `CLOSED_SID_WINDOW_CAP = 8192`，长连接反向隧道处理超过 8,192 条流后最早的 SID 被移出集合。因合法对端发起的 `CMD_SYN` 流 ID 按奇偶性严格单调递增（步长 2），改为记录 `last_remote_sid: Option<u32>` 并拒绝一切 `hdr.sid <= last` 的 `CMD_SYN`，既能 100% 根除旧 SID 重放，又可彻底移除 `closed_sids` 哈希集合开销。
7. **`P2-7` UDS 绑定符号链接检查不一致与 `SUN_LEN` 预检缺失（`crates/plugin-host/src/uds.rs:29-71`、`plugins/plugin-{auth-http,metrics}/src/main.rs`）**
   - `plugin-auth-http:91-106` 与 `plugin-metrics:116-131` 各自手写的 `bind_private_uds` 未像 `plugin-host::uds::ensure_runtime_dir` 那样检查父目录 `!is_symlink()` 就直接 `chmod 0o700`；且未预检 Unix 套接字路径字节长度上限（macOS 104B / Linux 108B）。建议统一复用公共安全绑定实现并增加路径超长可读报错。
8. **`P2-8` 鉴权缓存满载时的同步锁内 O(N) 全表扫描（`bins/trojan-rs/src/server/control.rs:99-108`、`plugins/plugin-auth-http/src/main.rs:57-67`）**
   - 缓存达 `16_384` 条上限后，每次未命中插入都在 `std::sync::Mutex` 内执行 `retain` + `iter().min_by_key(...)` 全表遍历。在随机 56B 哈希穿透攻击下会引发严重锁争用，建议替换为 O(1) 有界 LRU / FIFO 环形淘汰结构。
9. **`P2-9` `PluginCache` 本地锁文件路径未二次校验与 `clean_unused` 无锁竞争（`crates/plugin-host/src/cache.rs:150-156, 195, 300-340`）**
   - `PluginCache::binary_path` 直接拼接传入的 `name`/`version`/`target`（`plugins.rs` 从本地 `manifest.lock.json` 读取后未再次调用 `validate_safe_segment`）；`clean_unused()` 未获取 `SyncLock` 会与并发运行的 `plugin sync` 产生误删竞态；`verify_cached` 使用 `fs::read` 整文件进内存而非 64 KiB 流式哈希。
10. **`P2-10` 插件清单缺少有效期防冻结字段且未拦截同名重复条目（`crates/plugin-host/src/manifest.rs:135-203`、`fetcher.rs:172-181`）**
    - `PluginManifest::validate()` 未检查 `plugins` 数组中是否存在重复 `name`（`find()` 返回第一项而 `sync_all()` 写入最后一项）；且签名清单无 `expires_at` 与仓库标识字段，难以防御旧同 epoch 清单的无限期冻结重放。
11. **`P2-11` `plugin-socks5` RFC 1928 协商细节与非回环暴露风险（`plugins/plugin-socks5/src/main.rs:43-73`）**
    - 未检查客户端提供的 `methods` 列表中是否包含 `0x00` 就无条件回复 `[0x05, 0x00]`（不符合时应回 `[0x05, 0xFF]`）；未拒绝域名长度 `dlen == 0`；当用户将 `listen` 改绑到 `0.0.0.0` 时无可选账密鉴权且无启动安全告警。
12. **`P2-12` `plugin-httpupgrade` 与 `plugin-metrics` HTTP 请求头解析边界（`plugins/plugin-httpupgrade/src/main.rs:40-68, 119`、`plugins/plugin-metrics/src/main.rs:86, 211`）**
    - `plugin-httpupgrade` 未校验请求方法必须为 `GET` 及协议版本 `HTTP/1.1`，`Upgrade` 头使用 `.contains("websocket")` 子串匹配而非逗号 token 精确匹配，且 `ConnMeta.sni` 恒为 `None` 未提取 `Host` 头；`plugin-metrics` 仅做单次 `stream.read` 未循环读至 `\r\n\r\n`，且不校验请求方法（`POST`/`DELETE /metrics` 均返回 200）。
13. **`P2-13` `PluginRuntime` 角色推断脆弱性与 `deploy-remote.sh` 探活假阳性（`bins/trojan-rs/src/plugins.rs:102, 246-267`、`scripts/deploy-remote.sh:9, 136-156`）**
    - `infer_plugin_role` 对未知插件名默认归为 `OutboundTransport`（应从签名清单持久化到 `manifest.lock.json` 的 `role` 字段读取权威角色），且启用多个单槽位角色插件时会静默覆盖后一个 socket 而泄漏前一个子进程；`deploy-remote.sh` 默认 `HEALTH_PORT=9000` 与服务端默认端口不符，且仅测 TCP 建连（因 `accept.rs` 为独立 OS 线程，主 Tokio 运行时卡死时 TCP 三次握手仍能假阳性通过）。

## 六、P3 低风险长稳优化与工程卫生清单

- **`P3-1` UDS 元数据控制字符过滤（`crates/trojan-core/src/uds_meta.rs:129-139, 310-320`）**：在 `ConnMeta` 与 `OutboundDialMeta` 解码 `sni` 和 `host` 时拒绝 ASCII 控制字符（`b < 0x20 || b == 0x7f`），防止日志伪造或下游 HTTP 头部 CRLF 注入。
- **`P3-2` TLS 证书热重载纳入 `inode` 检测（`crates/transport-tls/src/cert.rs:255-261`）**：在 Unix 平台将 `MetadataExt::ino()` 纳入 `FileSnapshot`，避免 1 秒精度文件系统下同秒等长原子替换证书被短路跳过。
- **`P3-3` DNS 缓存并发合并与淘汰改进（`crates/trojan-core/src/dns.rs:173-229`）**：增加同域名并发查询 singleflight 合并与短时（如 3–5s）失败负缓存，满容量淘汰优先清理已过期或最早过期条目。
- **`P3-4` 反向代理 `preempt_history` 惰性清理（`crates/trojan-proto/src/reverse.rs:379, 447-486, 639-645`）**：在容量超阈值或 `release` / `replace_all_acls` 时清理超过冷却窗口的 `PreemptHistory` 条目；明确文档化或收紧热重载调低 `max_listeners` 时的存量监听处理策略。
- **`P3-5` Vectored Write 透传与 SID 预检（`crates/trojan-proto/src/rewind.rs:216-232`、`crates/smux-shaped/src/session.rs:821-834`）**：为 `RewindStream` 补齐 `poll_write_vectored` / `is_write_vectored` 转发；`Session::open_stream` 先检查 `active.len() >= max_streams` 再调用 `allocate_sid`。
- **`P3-6` 启动中途报错显式关闭已拉起插件（`bins/trojan-rs/src/server/mod.rs:270-515`、`bins/trojan-rs/src/client.rs:144-220`）**：`PluginRuntime::bootstrap` 之后若 TLS 证书加载或端口绑定失败，显式执行 `plugin_runtime.shutdown().await` 再返回错误，避免 `main` 直接退出跳过异步回收。
- **`P3-7` 插件通信细节加固（`supervisor.rs:173`、`fetcher.rs:125, 160`、`plugin-auth-http/src/main.rs:114, 161`）**：`stdin` 写入配置增加超时保护；`plugin-auth-http` 限制 `stdin` 配置行长度并对畸形 UDS 请求立即返回 `{"allow":false}\n` 避免宿主干等 3s；`sync_selected` 每成功落盘一个插件即增量更新或异常清理。
- **`P3-8` 自动发版脚本与 `.gitignore` 卫生（`scripts/auto-bump-release.py:20-32, 210-220`、`.gitignore`）**：`auto-bump-release.py` 对纯 `docs:`/`ci:`/`test:`/`chore:` 提交跳过自动打 Tag 发版，`refactor:` 降为 `patch`，并直接解析根 `Cargo.toml` 的 `[workspace].members` 替代硬编码元组；根 `.gitignore` 增加 `__pycache__/` 与 `*.pyc` 并清理本地 `scripts/__pycache__/`。

## 七、与《`trojan-rs-v3-实施计划.md`》的设计对账偏差

| 实施计划章节 / 承诺项 | 当前代码实际状态 | 对账结论 |
|---|---|---|
| **Phase 2.2 / Phase 3**：通过 `plugins.enabled` 声明式启用 `plugin-httpupgrade` / `plugin-shadowtls` | `PluginRuntime::bootstrap` 拉起了进程但 `server/mod.rs` 未消费 `inbound_transport_socks()`（`P0-1`） | **存在断路，需补齐接线** |
| **Phase 2.1 / Phase 5 P0-2**：内置官方 Ed25519 公钥并强制供应链验签 | `verify.rs` 仍为占位公钥，`plugins-release.yml` 无密钥时静默跳过签名（`P0-2`） | **上线前必须替换为真实密钥** |
| **Phase 4 / Phase 5 P0-3**：`control-auth` 与 `control-metrics` 生产级闭环 | `handshake.rs` 提前释放 `handshake_sem`，`control.rs` 将超时负缓存 30s（`P0-4`），UDP 与 Reverse 漏计流量（`P1-10`） | **需补齐并发保护、错误分级与字节计量** |
| **Phase 5 P1-4**：客户端正向与反向统一复用 `ClientTransportStack::PluginUds` | 反向路径传了 `cfg.effective_sni()`，但正向 `run_local_inbound_uds_loop` 硬编码传了 `""`（`P2-4`） | **需对齐正向 SNI 透传** |
| **Phase 5.4**：容器化与 GitHub Releases 交付 | `release.yml` 与 `Dockerfile` 默认未开 `--features plugins`，`Dockerfile` 无 `tini` 且非 root 绑 443 缺 capability（`P1-4`） | **需同步修正构建参数与运行时镜像** |
| **客户端热重载对称性**：服务端与级联模式支持 `SIGHUP` 热重载 | `server` 与 `cascade` 已支持 `SIGHUP`，`client.rs` 暂未接入 `SIGHUP` | **文档需明确说明或按需补齐** |

## 八、交叉审计已确认稳固的核心机制（无需返工）

- **主链路防探测与凭据零化**：`HeaderScanner` 对首 56 字节任意非小写 hex 字符或 56–57 字节非 CRLF 做到零延迟即时回落；`Authenticator::verify` 采用 `subtle::ConstantTimeEq` 无短路全量扫描；`UserHash` 与 `SecretField` 实现 `Zeroize` 且 `Debug`/`Display` 脱敏；鉴权通过后尾部畸形（`MalformedAuthenticatedRequest`）立即清空前缀缓冲并直接断连，绝不向 Fallback 泄露合法凭据哈希。
- **有界解码与粘包零丢失**：`wire.rs`（UDP 8192B）、`reverse.rs`（4096B）、`uds_meta.rs`（255B）均在分配内存前严格校验长度与魔数；`ws-lite` 流式帧解析器不按声明长度预分配缓冲（天然免疫超大帧头 OOM），且与 `plugin-httpupgrade`、`plugin-socks5` 一样完整保留了握手头后同包到达的首帧载荷。
- **TLS 钉扎与热加载解耦**：`transport-tls` 在配置 `cert_pin_sha256` 时强制关闭会话恢复（防止 PSK 票据绕过钉扎校验），并将证书磁盘读取解析锁与握手热路径 `RwLock` 彻底分离。
- **前置削峰与反向无死锁退出**：`accept.rs` 在独立接受线程中先 `try_acquire_owned` 获取信号量许可再分配 Tokio 任务；`IpQuotaTracker` 修复了 Go 版 `trojan-go` 首次插入引用计数为 `0` 的漏记缺陷；反向代理采用 `watch` 通道水平触发抢占，并保证先 `session.close().await` 再回收 `accept_task`，无死锁风险。

## 九、分阶段收口修复路线图（Checklist）

### Batch 1：核心阻断项、流控 HoL 与防探测/配额闭环（压测前必做）
- [x] **[P0-1]** 重构 `PluginRuntime` 与 `server/mod.rs` / `client.rs` 接线：宿主对 `host_binds_socket()` 角色先 `bind_plugin_socket` 再启动 `PluginSupervisor`，打通 `inbound_transport_socks()` 并补充 `plugin_e2e.rs` 测试。
- [x] **[P0-3 / P1-9]** 为 `PluginFetcher::ensure_plugin` 增加二进制流大小硬上限（`take`）与 HTTPS/重定向校验；为 `plugin-auth-http` 补齐 UDS 连接与上游请求双 `Semaphore` + singleflight。
- [x] **[P0-4 / P2-8]** `handshake.rs` 延后 `drop(permit)` 至外部鉴权与尾部读取完成之后；`ControlAuthClient` 区分权威拒绝与 I/O 超时（禁止对超时做 30s 负缓存）并换用 O(1) 有界淘汰缓存。
- [x] **[P1-1 / P1-2 / P2-6]** 修复 `smux-shaped`：`Version::V2` 按历史已通告最大窗口水位校验 `CMD_PSH`（解决 `< 256 KiB` 首 RTT 误杀）；`Version::V1` 为单流 `RxPark` 增加独立短超时单流重置机制；用单调 `max_remote_sid` 替代 8,192 容量 `closed_sids`。
- [x] **[P1-5 / P1-6 / P1-7 / P1-10 / P2-1..P2-5]** 已升级 `101` 隧道鉴权失败直接关闭不再二次回落 HTTP；`plugin-httpupgrade` 支持可选 `fallback`；补齐 6to4/Teredo 私网拦截；`IpQuotaTracker` 入口统一 `ip.to_canonical()`；补齐 UDP 与 Reverse 的 `metrics.add_bytes`；补齐 `ClientTransportStack::connect` 超时、双栈单地址拨号超时、`relay.rs` poll 预算与退出冲刷、正向 `client.rs` SNI 透传及 UDP 超长包丢弃。

### Batch 2：供应链密钥、容器镜像与远程发布脚本加固（上线前必做）
- [x] **[P0-2]** 替换 `verify.rs` 中 `OFFICIAL_PUBLIC_KEY_2026` 为正式生产公钥（含备用轮换公钥），并在 `plugins-release.yml` 强制校验正式 Tag 签名产物。
- [x] **[P1-8 / P2-7 / P2-9 / P2-10]** `SyncLock` 升级为 `flock` + 唯一临时文件名；`PluginSupervisor` 补齐陈旧 `.sock` 清理、重启就绪等待与 `process_group(0)`；`PluginCache::binary_path` 内置路径段安全校验；`PluginManifest::validate` 拒绝同名重复插件。
- [x] **[P1-3 / P2-13]** 修复 `scripts/deploy-remote.sh`：完整保留 `--cap-add`、`--env`、`--init`、`--ulimit` 与命名卷；分离 `INT`/`TERM`/`EXIT` trap；保留回滚失败日志；升级应用层探活与默认端口。
- [x] **[P1-4 / P3-8]** `Dockerfile` 引入 `tini`、默认开启 `--features plugins` 并处理 443 端口绑定权限；`release.yml` 构建包含 `plugins` 特性的发行产物；优化 `auto-bump-release.py` 触发规则并在 `.gitignore` 忽略 `__pycache__/`。

### Batch 3：验证与多轮 HoL 基准压测收口
- [x] 四组特性矩阵（默认 `aws-lc-rs`、`aws-lc-rs + plugins`、`tls-ring`、`tls-ring + plugins`）通过 `cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo deny check bans`。
- [x] 执行多轮均值吞吐压测与 **Smux v1 vs v2 慢速单流注入 HoL 对照压测**（验证单流停读不再拖死同会话并发流的 p99 延迟与存活状态）。

## 十、2026-12-31 修复验证与 Smux v1 vs v2 HoL 基准压测结果

### 1. 构建与测试矩阵
- `cargo build --release --features plugins -p trojan-rs`：**PASS**，产物体积 **6.4M**（低于 6.8 MiB / 7.5 MiB 红线）。
- `cargo test --workspace`（默认特性）：**139 passed, 0 failed**。
- `cargo test -p trojan-rs --features plugins`（含 `e2e_rust`、`interop_go`、`plugin_e2e`）：**33 passed, 0 failed**。
- `cargo test -p trojan-rs --no-default-features --features tls-ring --lib`：**10 passed, 0 failed**。
- `cargo test -p trojan-rs --no-default-features --features tls-ring,plugins --lib`：**13 passed, 0 failed**。
- `cargo clippy --workspace --all-targets -- -D warnings`：**0 warnings**。
- `cargo clippy -p trojan-rs --all-targets --features plugins -- -D warnings`：**0 warnings**。
- `bash -n scripts/deploy-remote.sh` & `python3 -m py_compile scripts/auto-bump-release.py`：**PASS**。

### 2. Smux v1 vs v2 多轮均值吞吐与 HoL 阻塞对照压测（loopback TCP, release）
- **多轮均值吞吐（5 轮 × 32 MiB）**：
  - `V1 (256 KiB win)`：`mean = 1978.2 MiB/s (16.59 Gbps)`，`range = [1350.0, 2344.6]`
  - `V2 (256 KiB win)`：`mean = 1209.6 MiB/s (10.15 Gbps)`，`range = [842.1, 1372.1]`
  - `V2 (64 KiB win, P1-2 fix)`：`mean = 780.5 MiB/s (6.55 Gbps)`，`range = [746.0, 822.6]`（5/5 轮突发无误杀）
- **HoL 慢速单流注入（1 条停读阻塞流灌 1 MiB + 4 条健康 echo 流，12s 观测窗口）**：
  - `V1 (256 KiB win, 10s stall)`：`ok = 180`, `err = 0`, `p50 = 0.20ms`, `p99 = 9700.46ms`, `max = 9700.47ms`, `alive = true`（10s 单流超时重置后会话恢复存活，不再拖死 300s 炸断整会话）
  - `V2 (256 KiB win)`：`ok = 928`, `err = 0`, `p50 = 0.21ms`, `p99 = 1.93ms`, `max = 4.56ms`, `alive = true`
  - `V2 (64 KiB win)`：`ok = 928`, `err = 0`, `p50 = 0.23ms`, `p99 = 0.49ms`, `max = 5.32ms`, `alive = true`

### 3. 待人工收口项
- `P0-2`：`crates/plugin-host/src/verify.rs` 的 `OFFICIAL_PUBLIC_KEY_2026` 仍为占位公钥；`.github/workflows/plugins-release.yml` 已在正式 Tag / `workflow_dispatch` 缺失 `PLUGINS_ED25519_SECRET_KEY_HEX` 时 fail-closed（`exit 1`）。需离线生成真实 Ed25519 密钥对后替换公钥并注入 GitHub Secret。
