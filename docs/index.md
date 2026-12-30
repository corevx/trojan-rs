---
layout: home

hero:
  name: trojan-rs
  text: 协议兼容的 Rust Trojan 引擎
  tagline: 零 unsafe · 7.0 MiB 静态 musl 二进制 · 原生兼容 /etc/tg-ops/config.yaml · 完整支持 reverse 反向隧道与 frameshape
  actions:
    - theme: brand
      text: 快速开始
      link: /guide/quickstart
    - theme: alt
      text: 从 trojan-go-next 迁移
      link: /guide/migration
    - theme: alt
      text: 压测与兼容报告
      link: /guide/benchmarks
    - theme: alt
      text: GitHub
      link: https://github.com/corevx/trojan-rs

features:
  - icon: "\U0001F6E1\uFE0F"
    title: "#![forbid(unsafe_code)] 安全基线"
    details: 全工作区禁用 unsafe、unwrap、expect 与下标切片；口令与私钥通过 ZeroizeOnDrop 清零，鉴权采用恒定时间 SHA-224 比较，日志严禁打印明文密码或完整 56B 哈希。
  - icon: "\U0001F4E6"
    title: "7.0 MiB 静态 musl 产物"
    details: Linux x86_64-unknown-linux-musl static-pie 单二进制（默认 aws-lc-rs，可选 tls-ring），零 libc 依赖，较 Go v1.5.1（19 MiB）体积缩减 63%。
  - icon: "\u26A1"
    title: "低内存与无锁双工吞吐"
    details: 空闲 RSS 仅 ~4.1 MiB（较 Go 低约 3.5×）；单任务无锁双工 smux io_loop + 独立 accept 线程将 64 并发 reverse 吞吐提升至 213.94–214.57 MB/s，v2 HoL p99 仅 7.20 ms。
  - icon: "\U0001F50C"
    title: "原生兼容 /etc/tg-ops/config.yaml"
    details: 同一份 YAML/JSON（kebab-case 与 snake_case 别名）直接启动；同配置 M1–M5 矩阵实测 PASS=40、DIFF=2、FAIL=0（2 项 DIFF 均为 Go v1.5.1 已知行为）。
  - icon: "\U0001F504"
    title: "完整 reverse 与抗探测回落"
    details: 支持 smux v1（Cmd=0x04）与 v2（Cmd=0x05）、frameshape、ACL / same_user_preempt、64 KiB RewindStream、2.5s 嗅探窗口以及保留 HTTP 响应的 TCP 半关闭回落。
  - icon: "\U0001F310"
    title: "TLS / WSS / ws_plain 同口分流"
    details: 同端口自动分流直连 Trojan 与 WSS；独立 ws_plain 监听器共享同一 PortRegistry；内置非 UTF-8 TextFrame(0x1) 读取兼容，无缝对接历史 v1.1.0 客户端。
---

## 与 `trojan-go-next` 的关系

`corevx/trojan-go-next`（Go V1）已停留在 **`v1.5.1`**（含 3 处 P0 安全热修）并正式弃用；**`corevx/trojan-rs`** 是面向生产与 `tg-ops` 的协议兼容 Rust 继承实现。

| 维度 | `trojan-go-next` (`v1.5.1`, Go) | `trojan-rs` (`v0.1.0`, Rust) |
|---|---|---|
| 定位 | 已弃用的 Go V1 全量生态 | 极简、内存安全 Tier 1 核心（`server` / `client` / `cascade` / `reverse`） |
| 二进制体积（Linux `amd64`） | `19M`（`CGO_ENABLED=0`） | **`7.0M`**（`musl` static-pie，`aws-lc-rs`） |
| 空闲 / 稳态 RSS | `14.4–26.8 MiB` | **`4.0–5.7 MiB`** |
| 多流 `reverse` `64×2 MiB` | `119.21 MB/s`（`cpu 610ms`） | **`213.94–214.57 MB/s`**（`cpu 430ms`） |
| 抗探测 HTTP 半关闭回落 | `6/80` `GET`、`1/60` `DEAD` | **`80/80` `GET`、`60/60` `DEAD`** |
| 同配置 `M1–M5` 回归 | `PASS`（2 项已知 `DIFF`） | **`PASS=40, DIFF=2, FAIL=0`** |
