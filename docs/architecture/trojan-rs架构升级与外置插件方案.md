# `trojan-rs` V3 架构升级方案：极简 Trojan 微内核 + 外置远程按需加载扩展

> **核心理念**：「既简单，又不简单」—— 主程序永远保持 `< 7 MiB`、零 `unsafe`、数据面零额外开销的极简高性能 Trojan 微内核；所有重型、低频或依赖异构生态的扩展（uTLS、REALITY、ShadowTLS v3、正向代理入站、GeoIP 路由、外部鉴权等）全部外置，支持通过签名清单（Signed Manifest）自动远程拉取、本地缓存与进程隔离运行。

## 1. 为什么要这样设计？（核心动机与现状诊断）

当前 `trojan-rs` 已经具备极强的底层工程护城河：`#![forbid(unsafe_code)]`、禁用 `unwrap`/`expect`/切片索引、常量时间鉴权与 `ZeroizeOnDrop`、零拷贝 `smux-shaped`、`6.8 MiB` 静态 `musl` 产物、`359 MB/s` 反向隧道吞吐。但如果直接把生态功能往主程序里堆砌，会立刻重蹈大型单二进制代理内核的覆辙（体积暴涨、编译链污染、内存常驻膨胀）。

结合当前源码，现有架构存在 5 个结构性瓶颈：

| 瓶颈维度 | 源码定位 | 现状问题 | 直接往核心堆砌的风险 |
|---|---|---|---|
| **传输层硬编码** | `bins/trojan-rs/src/server/handshake.rs`、`client.rs` | 服务端多层嵌套 `match` 写死 `TLS -> HTTP/WS -> Trojan`；客户端 `wrap_transport` 穷举 4 种组合 | 每加一个外层（如 HTTPUpgrade / ShadowTLS）都要改核心分流树 |
| **客户端能力单一** | `bins/trojan-rs/src/config.rs` | `RunType::Client` 强制要求 `reverse.enabled=true`，无正向 SOCKS5/HTTP 入站 | 强行内置全套入站协议会增加核心复杂度与攻击面 |
| **上帝对象与静态状态** | `bins/trojan-rs/src/server/mod.rs` | `ServerState` 平铺 25 个字段；用户密码与 Reverse ACL 仅启动时加载，无热更新 | 耦合加深，难以对接外部面板、MySQL 或 Prometheus |
| **外层抗指纹短板** | `crates/transport-tls/src/client.rs` | 客户端直接使用标准 `tokio-rustls`，`ssl.fingerprint` 仅打 `WARN` 忽略 | 在 Rust 核心引入 BoringSSL/C++ 编译链会破坏纯 Rust 静态构建与零 `unsafe` 底线 |
| **出站与 Mux 断层** | `bins/trojan-rs/src/server/proxy.rs` | 正向 Mux 写死 `smux v1` 且丢弃 UDP；出站无 DNS 缓存与 `OutboundDialer` 抽象 | 高并发受限于系统 DNS，且无法灵活编排多跳链式出站 |

## 2. 业界主流方案横向调研与取舍

在确定 `trojan-rs` V3 架构前，我们系统对比了市面上 5 种代表性的代理/网关扩展架构：

| 业界方案 / 代表项目 | 扩展机制 | 核心优势 | 致命短板（对 `trojan-rs` 而言） | 借鉴与取舍结论 |
|---|---|---|---|---|
| **大一统单二进制**（sing-box / Xray-core / mihomo） | 将所有协议（VLESS/Trojan/HY2/uTLS/REALITY/GeoIP/TUN）静态编译进单文件 | 开箱即用，配置统一 | 二进制膨胀（30–60+ MB）、依赖庞杂、未启用模块仍推高维护与审计成本 | **摒弃**。违背 `trojan-rs` 极简核心与极致轻量化定位 |
| **Rust 静态 Trait 管道**（Cloudflare Pingora） | 编译期 Trait 抽象生命周期与连接池，纯 Rust 无锁热路径 | 数据面零额外开销、极致吞吐与内存安全 | 仅靠编译期无法满足“运行时远程动态按需加载” | **吸收为核心骨架**。用于 `trojan-core` 内部解耦，守住热路径性能 |
| **进程外隧道插件**（Shadowsocks SIP003 / Trojan-Go `transport_plugin`） | 外部独立可执行程序作为子进程运行，通过环境变量传参、本地回环对接 | **语言无关**（可用 Go 直接复用 uTLS/REALITY）、进程故障隔离、不用即零开销 | 原版 SIP003 仅 TCP、走 Loopback 有协议栈拷贝、无远程自动拉取与验签 | **升级为核心外置方案（SIP003-Next）**。改用 UDS + 签名清单远程拉取 |
| **Wasm 沙箱扩展**（Envoy Proxy-Wasm） | 远程拉取 `.wasm` 字节码并在宿主 Wasm VM 沙箱执行钩子 | 跨平台单文件、支持远程 URL 热更新、安全沙箱 | Wasm VM 本身增加体积与内存；WASI 对底层裸 Socket / 自定义 TLS 握手支持弱 | **不放进数据面**。仅作为未来可选控制面参考，优先用轻量 UDS Hook |
| **原生动态库**（Rust `.so`/`.dylib` `libloading`） | 运行时 `dlopen` 加载共享库 | 进程内函数调用零 IPC | Rust 无稳定 ABI；强制 `extern "C"` 破坏 `#![forbid(unsafe_code)]` 与静态 `musl`；插件崩溃会拖垮主进程 | **坚决否决**。安全、稳定性与静态部署全面倒退 |

### 为什么最终选择「Pingora 式静态微内核 + SIP003-Next 外置远程插件」？

1. **性能零妥协**：不配置任何插件时，数据面热路径与当前 Round 2 优化版 100% 等价（无 Wasm VM、无额外锁、无动态分发穿透核心循环），继续保持 `350+ MB/s` 吞吐与 `< 7 MiB` 二进制。
2. **打破语言边界**：最棘手的浏览器 TLS 指纹（uTLS）和借壳握手（REALITY / ShadowTLS v3）在 Go 生态最成熟；外置子进程架构允许直接用 Go 写 `plugin-utls` / `plugin-reality`，主程序保持 100% 纯 Rust + `#![forbid(unsafe_code)]`。
3. **按需远程加载 + 故障隔离**：不用的功能既不占磁盘也不占内存；配置声明后自动从远程签名仓库拉取并缓存；插件异常崩溃时由宿主自动重启，绝不拖垮主进程的其他正常连接。

## 3. V3 目标架构设计：极简内核 × 外置生态

### 3.1 Trojan 协议严格保留原则

- **线协议 100% 冻结兼容**：`crates/trojan-proto` 的 `hex(SHA224(password)) + CRLF + CMD + ATYP + ADDR + PORT + CRLF + Payload`、UDP 8192B 分帧、`0x7f`/`MUX_CONN`、`Reverse (0x04)`/`ReverseV2 (0x05)` 全部原样保留。
- **外置插件只包外层或接边缘，绝不篡改 Trojan 协议语义**：
  - 启用 `plugin-shadowtls` 时：公网看到的是 ShadowTLS v3 借壳握手，隧道建立后通过本地 UDS 喂给 `trojan-rs` 的依然是标准 Trojan 字节流。
  - 启用 `plugin-socks5` 时：本地浏览器连 `plugin-socks5`，插件将目标地址交给 `trojan-rs` 客户端核心，由 `trojan-rs` 封装标准 Trojan 请求发往服务端。

### 3.2 核心分层职责

- **L1 极简 Trojan 微内核（关闭 `plugins` `< 6.8 MiB` / 开启 `< 7.5 MiB`，0 `unsafe`）**：包含 `ClientTransportStack`（Native TLS / `ws-lite` / UDS PluginBridge）、冻结的 `trojan-proto`、`smux-shaped`（`v1` + `v2` + `frameshape`）、`OutboundDialer`（`DirectDialer` 快路径 + `BoxedStream` 泛化 + TTL DNS 缓存 + SSRF 防护）、`ReloadablePolicy`（`HotSwap<T>` RCU 原子快照热替换）以及按需编译的 `PluginHost`。
- **L2 数据面外置插件（SIP003-Next over UDS）**：`plugin-utls`（Go uTLS 浏览器指纹）、`plugin-shadowtls`（ShadowTLS v3 借壳外层）、`plugin-httpupgrade`（零掩码开销 CDN 传输）、`plugin-socks5`（正向客户端入站）。按需远程拉取，独立子进程运行。
- **L3 控制面外置插件（UDS Hook + 本地 LRU 缓存）**：`plugin-auth-sql`（外部数据库/面板鉴权）、`plugin-router`（GeoIP/域名分流）、`plugin-metrics`（Prometheus 指标导出）。仅在握手时触发并走本地缓存，绝不进入数据转发热路径。

## 4. 「自动远程加载」机制与安全闭环设计

远程自动加载代码必须有严格的密码学与权限护栏，防止供应链投毒与中间人劫持。`PluginHost` 采用 **声明式配置 + Ed25519 强制验签 + 本地不可变缓存 + 进程托管** 闭环：

### 4.1 声明式配置示例（不配置则零开销）

```yaml
plugins:
  registry: "<your-plugin-registry>/v1/manifest.json"
  cache-dir: "/var/lib/trojan-rs/plugins"
  auto-fetch: true
  # 默认内置官方 Ed25519 公钥，也允许运维覆盖为企业内网私钥对应的公钥
  public-key: "ed25519:MCowBQYDK2VwAyEA..."

  enabled:
    - name: "shadowtls-v3"
      version: "1.2.0"
      role: "inbound-transport"   # 作为外层入站传输包装在 Trojan 外面
      args:
        handshake-server: "gateway.icloud.com:443"
        password: "${SHADOWTLS_PW}"

    - name: "auth-webhook"
      role: "control-auth"        # 仅握手时调用一次，结果本地缓存 30s
      version: "1.0.3"
      cache-ttl-secs: 30
```

### 4.2 自动远程加载 6 步生命周期

1. **配置解析与零开销短路**：若 `plugins.enabled` 为空，`PluginHost` 不初始化 HTTP 客户端、不创建缓存目录、不分配任何运行时资源；若同时启用了非 `plaintext` 的旧版 `transport-plugin` 与 `plugins.enabled`，启动校验直接报错防静默冲突。
2. **本地缓存命中与跨进程并发锁**：按 `<cache-dir>/<name>/<version>/<target-triple>/plugin.bin` 查找（更新时对 `<cache-dir>/.sync.lock` 加跨进程文件排他锁）；若已存在，执行本地 SHA-256 快速核验，命中则零网络请求直接启动。
3. **远程清单拉取、Ed25519 验签与防回滚**：未命中时，走静态 Release 下载路径请求 `manifest.json` 与 `manifest.json.sig`，使用 `ed25519-dalek` 与内置（或配置覆盖）的 `key_id` 公钥列表验证签名，并核对 `manifest_epoch` 不低于本地 `manifest.lock.json` 高水位；**验签或防回滚失败立即中止启动**。
4. **单文件裸二进制下载与哈希强校验**：插件 Release 资产采用独立发版标签与**单文件裸二进制**（免 `tar`/`zip` 解压库，根除目录穿越风险），流式计算 SHA-256 并与已验签清单比对，原子 `rename` 落盘并设置权限 `0755`。
5. **UDS 隔离启动、凭据管道下发与连接元数据透传**：在非 root 用户可写且校验 `0700` 属主的运行时目录（`$XDG_RUNTIME_DIR/trojan-rs` 或 `/var/lib/trojan-rs/run`）创建专属 UDS（权限 `0600`）；环境变量仅传非敏感的 `TROJAN_PLUGIN_SOCK` 与 `TROJAN_PLUGIN_ROLE`，敏感配置经由只读 `stdin` 生命线管道或 UDS 首帧下发；入站 UDS 握手显式声明 `payload_mode`（`trojan-plain` 或 `tls-raw`）并在每条连接头部透传真实 Peer IP + SNI，保住 `IpQuotaTracker` 与防探测回落。
6. **生命线防孤儿进程（Lifelink Pipe）与优雅回收**：主进程与子进程维持常驻 `stdin`/控制流连接，插件检测到 `EOF` 必须立即自毁退出（零 `unsafe` 解决主进程被 `SIGKILL` 后的孤儿进程占端口问题）；Supervisor 按指数退避自动重启异常退出插件，并在 `SIGTERM`/`SIGINT` 时优雅回收全部子进程与 UDS 文件。

## 5. 核心模块解耦与性能护栏

### 5.1 克制的 Workspace 演进（只增 2 个轻量 crate）

| Crate | 定位 | 变化说明 |
|---|---|---|
| `crates/trojan-proto` | 纯协议层 | 冻结 Trojan / UDP / Reverse 线协议与 `RewindStream`；`PortRegistry::replace_all_acls` 支持热替换并驱逐已吊销端口会话 |
| `crates/smux-shaped` | 多路复用与帧整形 | 保持零拷贝优化；开放 `smux v2` 给正向 Mux 使用 |
| `crates/ws-lite` | 零拷贝 WS | 保持不变；外层 HTTPUpgrade 等由外置插件承载 |
| `crates/transport-tls` | TLS 传输层 | 保持默认 `aws-lc-rs` / 可选 `tls-ring` 与证书热重载 |
| **新增 `crates/trojan-core`** | **统一抽象骨架** | 定义 `BoxedStream`、`ClientTransportStack`、`OutboundDialer`（快路径 `TcpStream` + 通用 `BoxedStream`）、`CachedDnsResolver`、`ReloadablePolicy` 与 `HotSwap<T>` 热替换容器 |
| **新增 `crates/plugin-host`** | **外置插件宿主** | 纯 Rust（`feature = "plugins"` 可选编译），负责 GitHub Releases 按需/全量同步、`ed25519-dalek` 验签与防回滚、本地缓存锁、UDS 桥接与生命线 Supervisor |
| `bins/trojan-rs` | 极简组装层 | 拆解 `ServerState` 上帝对象，补齐客户端本地 UDS 正向 Trojan 出站泵、CLI `plugin` 子命令与 `SIGHUP` 热重载入口 |

### 5.2 为什么不会拖慢性能？（4 条性能护栏）

- **数据面零虚调用穿透**：`ClientTransportStack` 与入站 UDS 分流只在连接建立/握手阶段执行一次编排；一旦 Trojan 鉴权完成进入数据转发，默认直连走 `DirectDialer::dial_tcp_direct` + 单任务双工 `relay_stream_and_split`（64 KiB 自适应缓冲区），热路径零新增开销。
- **控制面钩子严格缓存**：外部鉴权/路由插件只在新连接握手时触发，并由核心内置的 `AuthCache`（如 30s TTL + 负缓存防爆破）拦截重复请求，热连接流量完全不经过控制面插件。
- **UDS 替代 TCP Loopback**：数据面外置插件与 `trojan-rs` 之间通过本机 Unix Domain Socket 通信，跳过 TCP 校验和与拥塞控制，且仅在用户主动启用该外置插件时产生少量 IPC 开销。
- **编译期按需裁剪**：`plugin-host` 使用 Cargo feature 开关控制；对于资源极度受限的路由器/嵌入式场景，关闭该 feature 仍可编译出 `< 6.8 MiB` 的纯静态核心。

## 6. 分阶段实施路线图（低风险、每步可验证）

| 阶段 | 核心目标 | 关键交付项 | 验收标准（性能与兼容红线） |
|---|---|---|---|
| **Phase 1：微内核解耦** | 拆分上帝对象，打通 Trait 骨架 | 新增 `trojan-core`；拆解 `ServerState`；用 `HotSwap<T>` 支持 `SIGHUP` 零中断热重载密码与 Reverse ACL（含失权端口驱逐）；内置 TTL DNS 缓存 | `82+` 单测/E2E 全绿；`full-compat-test.sh` `PASS=40, FAIL=0`；吞吐与 RSS 零回归 |
| **Phase 2：插件宿主与远程加载** | 落地 `plugin-host`、SIP003-Next 与客户端正向出站泵 | 实现 UDS 桥接（含 `payload_mode` + Peer IP 透传 + 生命线管道）、`ed25519-dalek` 验签与防回滚、GitHub Releases 按需/全量同步 CLI 及客户端正向 UDS 出站泵 | 关闭 `plugins` `< 6.8 MiB`、开启 `< 7.5 MiB`；无插件性能零下降；离线缓存秒启；篡改/回滚 100% 拦截 |
| **Phase 3：首批官方外置插件** | 验证异构生态外置能力 | 推出 4 个独立发版外置插件：`plugin-socks5`（正向客户端入站）、`plugin-utls`（Go uTLS 客户端指纹）、`plugin-shadowtls`（外层借壳伪装）、`plugin-httpupgrade`（零掩码 CDN 外层） | 主程序保持 0 `unsafe`；4 个插件均可通过 `plugin sync --all` 一键拉取并跑通跨进程端到端测试 |
| **Phase 4：正向 Mux 与可观测性增强** | 完善长连接体验与运维闭环 | 正向 Mux 首帧嗅探支持 `smux v2` 与 UDP 子流；推出外置 `plugin-metrics`（Prometheus）与 `plugin-auth-http`（对接外部面板） | 正向 Mux HoL p99 达到与 `reverse v2` 同级表现（`< 10 ms`） |
