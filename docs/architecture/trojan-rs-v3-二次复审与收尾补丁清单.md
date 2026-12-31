# `trojan-rs` V3 二次代码复审与发版前收尾补丁清单

> **项目路径**：`/Users/toimc/Projects/trojan-rs`
> **复审基线**：`main` 分支 `ff6fe5c`（`v0.4.3`，含首轮 34/35 项修复提交 `eff2b9e..fe644a5` 及最新 V2 动态接收窗口自适应扩容提交 `1f99e5e`）
> **复审日期**：2026-12-31
> **关联前序文档**：`docs/architecture/trojan-rs-v3-交叉评审与修复清单.md`、`docs/architecture/trojan-rs-v3-实施计划.md`

## 一、首轮落地与最新实验核实总结

1. **首轮 35 项问题核验结论（34 / 35 已代码闭环，1 项按计划留人工密钥替换）**：
   - 经对 `d2b0c15..ff6fe5c` 涉及的全部 38 个变更文件逐行复审，首轮报告中的 `P0-1`（`PluginRuntime` 宿主预绑 UDS + `server/mod.rs` 桥接）、`P0-3`（64 MiB 插件下载流硬上限）、`P0-4` 主体（`handshake_sem` 延后释放 + 瞬时故障不写 30s 负缓存）、`P1-1`..`P1-10`、`Dockerfile`（`tini` + `--features plugins` + `setcap cap_net_bind_service=+ep`）、`release.yml` 及 `P2`/`P3` 各项均已真实落地并通过编译与测试矩阵。
   - **唯一待人工操作项（`P0-2`）**：`crates/plugin-host/src/verify.rs` 中的 `OFFICIAL_PUBLIC_KEY_2026` 仍为无私钥占位点，`.github/workflows/plugins-release.yml:221-225` 已实现正式 Tag / `workflow_dispatch` 缺失签名私钥时直接 `exit 1`（fail-closed），正式发版前离线生成 Ed25519 密钥对替换即可。
2. **实验数据与生产配置核验**：
   - **体积与构建红线**：`cargo build --release --features plugins -p trojan-rs` 产物 `6.4 MiB`（严守 `< 6.8 MiB / 7.5 MiB` 红线），4 组特性矩阵（`aws-lc-rs` / `tls-ring` × `plugins` 开关）测试与 `clippy -D warnings` 全部通过。
   - **HoL 与动态窗口扩容评估**：HoL 慢流注入下 `Smux V2` 健康流 `p99` 为 `0.49ms–1.93ms`（较 `V1` 10s 阻塞窗口期的 `9700.46ms` 降低约 3–4 个数量级），且最新 `1f99e5e` 引入的 1/4 窗口提前触发 `cmdUPD` + 热流最大 4 MiB 自适应扩窗有效补齐了 V2 大带宽时延积（BDP）吞吐。
   - **生产配置必查提醒**：`bins/trojan-rs/src/config.rs:429` 中 `ReverseConfig::default().use_v2` 为兼容旧版 `trojan-go` 默认仍为 `false`；在 `bwg` / `fiber` 等双端均为 `trojan-rs` 的生产节点上，**务必在 YAML 配置中显式开启 `reverse.use_v2: true`**。

## 二、二次逐行复审新发现的 7 项回归缺陷与收尾漏点（含 `1f99e5e` 复审）

在对新增的 3,300+ 行补丁（含刚合入的 `1f99e5e` 动态窗口提交）进行并发竞态、整数溢出与声明式配置全路径推演后，定位出 **1 项 `P0` 必现断流缺陷**、**3 项 `P1` 高危并发/配置缺陷** 与 **3 项 `P2` 边界漏点**：

| 编号 | 级别 | 类别 | 精确位置（文件:行号） | 问题简述 |
|---|---|---|---|---|
| **NEW-0** | `P0` | 整数回绕 / 断流 | `crates/smux-shaped/src/session.rs:78-79, 1024-1053, 1367-1372` | `rx.num_read`（`u32`）在单流累计传输满 **4 GiB** 时回绕归零，导致 `rx.max_advertised_end`（`u64`）停止增长，下一帧即被 `rx.total_received`（`u64`）误判超窗 **100% 炸毁整条 Smux V2 会话** |
| **NEW-1** | `P1` | 并发竞态 / 槽位泄漏 | `bins/trojan-rs/src/server/control.rs:193-253`、`plugin-auth-http/src/main.rs:286-346` | Singleflight 在释放 `inflight` 锁**之后**才调用 `notify.notified()` 且无 `Drop` 守卫；发生唤醒丢失时 Follower 永久挂死并永久泄漏 `handshake_sem` 槽位 |
| **NEW-2** | `P1` | 配置校验拦截 | `bins/trojan-rs/src/config.rs:633-637, 682-694` | `AppConfig::validate()` 未识别 `plugins.enabled` 中的 `"plugin-socks5"` 与 `"plugin-auth-http"`，直接拦截纯声明式正向客户端与纯外部鉴权服务端启动 |
| **NEW-3** | `P1` | 慢流重置语义 | `crates/smux-shaped/src/session.rs:995-1075, 1397-1413` | `drop_stalled_v1_stream` 仅置 `rx.local_dropped = true` 并清空缓冲，`StreamReadHalf::poll_read` 未检查该状态，导致本地慢读者永久挂起或收到假 `Ok(0)` 正常 EOF 静默丢数据 |
| **NEW-4** | `P2` | 缓慢内存泄漏 | `bins/trojan-rs/src/server/control.rs:116-148` | `cache_lookup` 过期时仅删 `guard.map` 未清 `guard.order`，当 30s 窗口内活跃用户 `< 16,384` 时 `guard.order` 队列随运行时间无限增长 |
| **NEW-5** | `P2` | 远程切流竞态 | `scripts/deploy-remote.sh:243-245, 353-366` | 代理自举 SSH 断连后仅 `sleep 3` 单次采样（未等待远端 20s soak 结束），可能误报失败或在回滚前误判成功；旧容器无 `User` 时固定注入 `--user 0:0` |
| **NEW-6** | `P2` | E2E 回归与同步 | `bins/trojan-rs/tests/plugin_e2e.rs`、`trojan-rs-v3-交叉评审与修复清单.md` | `plugin_e2e.rs` 缺少声明式 `plugins.enabled`（`plugin-httpupgrade` / `plugin-socks5`）端到端测试；首轮清单第九节复选框未同步勾选；本地残留 `scripts/__pycache__` |

## 三、逐项触发机制与代码级修复规格

### 1. `NEW-0 [P0]`：Smux V2 单流传输跨 `4 GiB` 时的 `u32`/`u64` 回绕失配（100% 炸断整会话）

- **精确位置**：`crates/smux-shaped/src/session.rs:78-79, 1024-1053, 1367-1372`（`StreamRxState`、`StreamReadHalf::poll_read`、`try_push_psh`）
- **触发机制**：
  1. 在 `StreamReadHalf::poll_read`（第 1024 行）中，`rx.num_read` 是按 smux v2 线缆格式定义的 32 位回绕计数器：`rx.num_read = rx.num_read.wrapping_add(c_u32);`。当单条长连接流（如大文件下载、镜像拉取、视频流或长驻隧道）累计读取超过 `u32::MAX`（`4 GiB`）时，`rx.num_read` 回绕至小数（如 `16384`）。
  2. 但在第 1051–1052 行更新本地接收窗口上限水位时，写成了：
     ```rust
     let end = u64::from(rx.num_read).saturating_add(u64::from(window));
     rx.max_advertised_end = rx.max_advertised_end.max(end);
     ```
     回绕后 `end` 骤降为几百 KiB 到几 MiB，由于取了 `.max(end)`，`rx.max_advertised_end` **永远冻结在 `~4 GiB + window` 不再推进**！
  3. 与此同时，`try_push_psh`（第 1367–1370 行）中的 `rx.total_received` 是**永不回绕的 `u64`**：
     ```rust
     let next_total = rx.total_received.saturating_add(len_u64);
     if next_total > rx.max_advertised_end {
         return PushResult::WindowExceeded;
     }
     ```
     一旦对端继续发满剩余的 `window` 字节，`next_total` 立即超过冻结的 `rx.max_advertised_end`，触发 `inner.fail_with("smux v2 receive window exceeded")`，**将整条多路复用会话连同其上所有并发流全部杀死**！
  4. **附带 `1f99e5e` 动态窗口冷却建议**：`1f99e5e` 将热流 `rx.current_window` 翻倍至最高 `min(sess_cap / 2, 4 MiB)`，但流转入空闲/慢速（`!hot_by_rate && !hot_by_backlog`）后 `rx.current_window` 从不缩回。若同一会话先后有 3–4 条流突发扩窗至 `2 MiB` 后同时暂停消费，总在途信用会超过 `max_receive_buffer`（4 MiB），触发会话级 `RxPark::Bucket` 停读。
- **修复规格**：
  1. 在 `StreamRxState` 中新增 64 位单调已读计数 `total_read: u64`（初始 `0`），同时在 `open_stream`（第 873 行）和 `CMD_SYN`（第 1456 行）初始化 `rx.current_window = inner.config.max_stream_buffer`：
     - 每次 `consumed > 0` 时：`rx.total_read = rx.total_read.saturating_add(consumed as u64);`，线缆字段直接取 `rx.num_read = rx.total_read as u32;`（完全等价于 `wrapping_add`）。
     - 计算 `max_advertised_end` 时**必须使用 64 位 `rx.total_read`**：
       ```rust
       let end = rx.total_read.saturating_add(u64::from(window));
       rx.max_advertised_end = rx.max_advertised_end.max(end);
       send_upd = Some((rx.num_read, window));
       ```
  2. （可选加固）当 `!first_read && !hot_by_rate && !hot_by_backlog && rx.current_window > base` 时，平滑衰减 `rx.current_window = (rx.current_window / 2).max(base)`（因 `rx.max_advertised_end` 取 `.max(end)` 单调不减，已通告出去的旧信用绝不会被误杀，待消费追上后自然按缩减后窗口推进）。
  3. **单测要求**：在 `crates/smux-shaped/src/session.rs` 新增单测，将 `rx.total_received`、`rx.total_read`、`rx.max_advertised_end` 与 `rx.num_read` 预置在 `u32::MAX - 32 * 1024` 附近，连续推送并读取 `128 KiB` 跨过 `4 GiB` 边界，断言 `cmdUPD` 正常回绕且会话不报 `WindowExceeded`。

### 2. `NEW-1 [P1]`：`ControlAuthClient` 与 `plugin-auth-http` Singleflight 唤醒丢失导致永久挂死与 `handshake_sem` 泄漏

- **精确位置**：
  - `bins/trojan-rs/src/server/control.rs:193-253`（`ControlAuthClient::check_hash`）
  - `bins/trojan-rs/src/server/handshake.rs:263-277`（持有 `permit` 调用 `check_hash`）
  - `plugins/plugin-auth-http/src/main.rs:286-346`
- **触发机制**：
  - 在 `control.rs:194-207` 中，Follower 在 `self.inflight.lock()` 内仅克隆了 `Arc<Notify>`，**释放互斥锁之后**才在第 206 行调用 `notify.notified().await`（且无超时、无取消安全 `Drop` 守卫）。
  - 若 Leader 在 Follower 第 203 行解锁到第 206 行构造 `Notified` 之间的极短调度窗口内完成了 UDS 查询并执行 `inf.remove(hash_hex)` + `notify.notify_waiters()`（第 248–251 行），Follower 将错过本次广播并**在无人再持有该 `Notify` 的情况下永远卡死在 `.await`**；或者若 Leader 在 `handshake.rs:264` 因 `wait_shutdown` 被取消，缺少 `Drop` 守卫会导致该 `hash_hex` 永远残留在 `self.inflight` 中。
  - 由于 `handshake.rs` 现已把 `handshake_sem` 的 `permit` 保留到 `check_hash` 结束之后释放，每一个挂死的 Follower 都会**永久泄漏 1 个服务端全局握手许可**，直至耗尽 `max_handshake_concurrency` 导致整机停止接受新连接。
  - `plugins/plugin-auth-http/src/main.rs:286-302` 同样在释放 `inflight_c.lock()` 之后才调用 `notify.notified()`，一旦丢唤醒会干等 6s 超时，直接击穿宿主侧 3s `AUTH_UDS_TIMEOUT` 造成合法用户被 fail-closed 误拒。
- **修复规格**：
  - 两处均对齐 `crates/trojan-core/src/dns.rs:121-133, 265-285` 的成熟无竞态写法：
    1. 为 Leader 定义 RAII `InflightGuard`（`impl Drop` 中从 `inflight` 移除 `key` 并调用 `self.notify.notify_waiters()`，保证 panic/取消 100% 唤醒并清理）。
    2. 在持有 `inflight.lock()` 期间**先二次复查 `cache_lookup`**，若已有其它线程写入则直接返回；若命中在途 `existing: &Arc<Notify>`，**在锁内立即构造并激活监听**：
       ```rust
       let mut wait = Box::pin(Arc::clone(existing).notified_owned());
       wait.as_mut().enable();
       ```
       然后再释放 `inflight` 锁并执行 `let _ = tokio::time::timeout(AUTH_UDS_TIMEOUT, wait).await;`。

### 3. `NEW-2 [P1]`：`AppConfig::validate` 误拦截声明式 `plugins.enabled` 客户端与纯外部鉴权服务端

- **精确位置**：`bins/trojan-rs/src/config.rs:633-637, 682-694`（`AppConfig::validate`）
- **触发机制**：
  1. **客户端正向代理被拒（第 682–694 行）**：`has_local_inbound` 仅检查了手动字段 `self.plugins.local_inbound_sock`，漏检了 V3 声明式 `self.plugins.enabled` 中的 `"plugin-socks5"`。当用户按 V3 推荐方式仅配 `run-type: client` + `plugins.enabled: ["plugin-socks5"]`（不开 `reverse`、不手写 `local_inbound_sock`）时，`run_client` 首行 `cfg.validate()?` 直接报错退出！
  2. **纯动态鉴权服务端被拒（第 633–637 行）**：`if self.password.is_empty() && self.reverse.users.is_empty()` 强制要求静态密码非空，导致仅配置 `plugins.enabled: ["plugin-auth-http"]` 全量托管动态用户鉴权的服务端无法启动。
- **修复规格**：
  1. 在 `RunType::Client` 分支中：
     ```rust
     let has_local_inbound = self
         .plugins
         .local_inbound_sock
         .as_deref()
         .is_some_and(|s| !s.trim().is_empty())
         || self
             .plugins
             .enabled
             .iter()
             .any(|p| p.trim() == "plugin-socks5");
     ```
     并将报错提示更新为 `"client mode requires reverse.enabled=true with reverse.forwards, plugins.local_inbound_sock, or 'plugin-socks5' in plugins.enabled"`。
  2. 在 `RunType::Server | RunType::Cascade` 分支中：当 `self.run_type == RunType::Server` 且 `self.plugins.enabled.iter().any(|p| p.trim() == "plugin-auth-http")` 时，允许静态 `password` 与 `reverse.users` 为空（`Cascade` 模式仍维持 `reverse.users` 非空要求）。
  3. 在 `config.rs` 单测中补齐上述两种声明式配置的 `validate().is_ok()` 断言。

### 4. `NEW-3 [P1]`：Smux V1 慢流 10s 超时重置后对本地读取侧缺少错误传递（挂死或假正常 EOF）

- **精确位置**：`crates/smux-shaped/src/session.rs:75-100, 995-1075, 1397-1413`（`StreamRxState`、`StreamReadHalf::poll_read`、`drop_stalled_v1_stream`）
- **触发机制**：
  - `drop_stalled_v1_stream` 在单流阻塞满 10s 时将 `rx.local_dropped` 置为 `true`、清空 `rx.bufs` 并向远端发 `CMD_FIN`。
  - 但 `rx.local_dropped` 原本仅供 `StreamReadHalf::drop` 使用，`StreamReadHalf::poll_read` 从未检查该字段。当本地慢消费者恢复调用 `poll_read` 时：
    - 若远端尚未回发 `CMD_FIN`，`poll_read` 看到 `rx.bufs` 为空且 `rx.remote_fin == false`，会**永远停在 `Poll::Pending`**（而后续到来的 `CMD_PSH` 全被 `try_push_psh` 静默丢弃），同时该流也未从 `inner.streams.active` 摘除；
    - 若远端随后回发了 `CMD_FIN`，`poll_read` 会返回 **`Poll::Ready(Ok(0))`（正常 EOF）**，导致上层应用误以为流数据完整结束（实际上中间已被静默丢弃 `>= 256 KiB` 数据）！
- **修复规格**：
  1. 在 `StreamRxState` 新增 `stalled_reset: bool`（初始 `false`）。
  2. 在 `drop_stalled_v1_stream` 中同时设置 `rx.stalled_reset = true; rx.local_dropped = true;`，并调用 `let _ = inner.detach_stream(entry.sid);` 释放活跃流表项。
  3. 在 `StreamReadHalf::poll_read` 获取 `entry.rx.lock()` 后首行检查：
     ```rust
     if rx.stalled_reset {
         return Poll::Ready(Err(io::Error::new(
             io::ErrorKind::TimedOut,
             "smux v1 stream receive buffer stalled and reset",
         )));
     }
     ```
  4. 在现有单测 `v1_stalled_stream_drops_itself_without_freezing_session` 中取出被阻塞的 `_stalled` 流调用 `.read()`，断言其返回 `Err` 且 `kind() == io::ErrorKind::TimedOut`（绝非挂起或 `Ok(0)`）。

### 5. `NEW-4 [P2]`：`ControlAuthClient` 缓存淘汰队列 `AuthCacheState.order` 在常驻中低基数用户下无限膨胀

- **精确位置**：`bins/trojan-rs/src/server/control.rs:116-148`（`cache_lookup`、`cache_insert`）
- **触发机制**：
  - `cache_lookup`（第 121 行）发现条目过期时执行 `guard.map.remove(hash_hex)`，但未清理 `guard.order`（`VecDeque<String>`）。
  - 紧接着重查 UDS 后执行 `cache_insert`（第 134–141 行）：此时 `!guard.map.contains_key(&hash_hex)` 为 `true`；只要 30s TTL 窗口内并发活跃的不同用户数 `< 16,384`（`self.max_entries`），`while guard.map.len() >= self.max_entries` 就**永远为 `false`**，每次 30s 过期重连都会往 `guard.order` 尾部无限追加新的 56 字节 `String`。
- **修复规格**：
  1. `cache_lookup` 发现过期时直接返回 `None`（不提前 `map.remove`，让紧随其后的 `cache_insert` 走原地覆盖分支，与 `plugin-auth-http` 保持一致）。
  2. 同时在 `cache_insert` 的 `is_new` 分支中先按过期优先弹出队首陈旧项，并把队列长度也纳入兜底约束：
     ```rust
     while guard.map.len() >= self.max_entries
         || guard.order.len() >= self.max_entries.saturating_mul(2)
     {
         let Some(oldest_key) = guard.order.pop_front() else {
             break;
         };
         if guard.map.len() < self.max_entries {
             if let Some(e) = guard.map.get(&oldest_key)
                 && e.expires_at > now
             {
                 guard.order.push_back(oldest_key);
                 break;
             }
         }
         guard.map.remove(&oldest_key);
     }
     ```
  3. 新增单测：容量 `max_entries = 16`，仅用 2 个用户跨越 TTL 反复过期重插 1,000 次，断言 `order.len() <= 32` 且无增长泄漏。

### 6. `NEW-5 [P2]`：`scripts/deploy-remote.sh` 远端切流完成轮询与 `--use-image-user` 可选加固开关

- **精确位置**：`scripts/deploy-remote.sh:243-245, 353-366`
- **触发机制**：
  1. **断连采样竞态（第 353–366 行）**：若运维机正是通过目标节点的代理链路 SSH 连入，切流停旧容器瞬间第 353 行前台 `ssh` 会断开（被 `|| true` 吞掉），而远端 `nohup setsid remote-cutover.sh` 仍在跑 20s `SOAK_SEC`。但第 357 行仅 `sleep 3` 就立即做单次 `docker inspect`：要么此时网络尚未恢复报 `UNKNOWN` 假失败，要么在第 4 秒采到了刚启动但将在第 8 秒探活失败回滚的坏容器而**误报 `SUCCESS`**。
  2. **运行用户继承策略（第 243–245 行）**：旧容器 `Config.User` 为空时固定注入 `--user 0:0`，虽保护了宿主机 `0600 root:root` 证书读取兼容性，但导致旧节点升级后无法切换至新镜像的 `USER trojan`（UID `10001` + `cap_net_bind_service=+ep`）。
- **修复规格**：
  1. 将第 357–358 行的固定 `sleep 3` 改为带超时的远端完成轮询（最长等待 `SOAK_SEC + 30` 秒）：轮询远端 `test ! -d "$REMOTE_STAGE"`（因 `remote-cutover.sh` 的 `on_exit` 在完整跑完 soak 或完成 rollback 后才会 `rm -rf "$STAGE_DIR"`），确认切流脚本彻底收口后再读取 `FINAL_STATE` 校验 `"${IMAGE_TAG} true 0"`。
  2. 增加可选命令行参数 `--use-image-user`（默认关闭以保持向后兼容平滑升级；开启时若设置了该标志则不注入 `--user 0:0`，直接启用镜像内置非特权 `trojan` 用户）。

### 7. `NEW-6 [P2]`：补齐声明式 `plugins.enabled` 端到端集成测试与文档状态收口

- **精确位置**：`bins/trojan-rs/tests/plugin_e2e.rs`、`docs/architecture/trojan-rs-v3-交叉评审与修复清单.md`
- **修复规格**：
  1. 在 `bins/trojan-rs/tests/plugin_e2e.rs` 新增端到端测试 `declarative_enabled_socks5_and_httpupgrade_end_to_end`：
     - 不配置手动 `inbound_plugins` 或 `local_inbound_sock`，完全通过服务端 `cfg.plugins.enabled = vec!["plugin-httpupgrade"]` 与客户端 `cfg.plugins.enabled = vec!["plugin-socks5"]`（编译或复用工作区真实/模拟插件二进制写入临时 `PluginCache` + `manifest.lock.json`）跑通 `SOCKS5 Client -> trojan-rs Client -> HTTPUpgrade -> trojan-rs Server -> Echo Target` 全链路回显。
  2. 删除本地未跟踪缓存目录 `scripts/__pycache__/`。
  3. 将 `docs/architecture/trojan-rs-v3-交叉评审与修复清单.md` 第九节已落地的复选框同步勾选为 `[x]`（仅保留 `P0-2` 生产公钥替换项为 `[ ]`）。

## 四、一次性收尾执行 Checklist（全部完成后即可生成正式签名密钥打 V3 Tag）

- [ ] **[NEW-0]** 修复 `crates/smux-shaped/src/session.rs` V2 `total_read: u64` 窗口水位计算（根除 `4 GiB` `u32` 回绕断流）与空闲窗口回落，补充跨 `4 GiB` 边界单测。
- [ ] **[NEW-1]** 修复 `bins/trojan-rs/src/server/control.rs` 与 `plugins/plugin-auth-http/src/main.rs` Singleflight 锁内 `notified_owned().enable()` 注册 + `InflightGuard` `Drop` 清理 + Follower 超时兜底。
- [ ] **[NEW-2]** 修复 `bins/trojan-rs/src/config.rs` `AppConfig::validate` 对 `plugins.enabled` 中 `"plugin-socks5"` 与 `"plugin-auth-http"` 的识别并补充配置单测。
- [ ] **[NEW-3]** 修复 `crates/smux-shaped/src/session.rs` V1 `drop_stalled_v1_stream` 的 `stalled_reset` 错误传递与 `detach_stream`，补充慢读者 `ErrorKind::TimedOut` 断言。
- [ ] **[NEW-4]** 修复 `bins/trojan-rs/src/server/control.rs` `AuthCacheState` 跨 TTL 重复入队内存泄漏并补充千次过期循环单测。
- [ ] **[NEW-5]** 修复 `scripts/deploy-remote.sh` 断连后等待 `${REMOTE_STAGE}` 收口轮询逻辑并新增 `--use-image-user` 选项。
- [ ] **[NEW-6]** 在 `bins/trojan-rs/tests/plugin_e2e.rs` 新增声明式 `plugins.enabled` 端到端测试，清理 `scripts/__pycache__`，同步勾选前序评审文档 Checklist，复跑 4 特性矩阵 `cargo test` + `cargo clippy -- -D warnings` 全绿。
