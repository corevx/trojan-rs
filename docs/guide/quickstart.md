# 快速开始与部署

本文介绍 `trojan-rs` 的本地编译、静态 `x86_64-unknown-linux-musl` 交叉编译、配置校验与 Docker 部署方式。

## 环境要求

- Rust `1.88+`（Workspace 使用 `edition = "2024"`，推荐 `1.92`）
- 默认 TLS 后端为 `aws-lc-rs`（编译期需要 `cmake` 与 C 编译器）
- 可选切换为 `ring` 后端：`--no-default-features --features tls-ring`

## 本地构建与测试

```bash
git clone https://github.com/corevx/trojan-rs.git
cd trojan-rs

# 运行全量单测与集成测试
cargo test --workspace

# 构建 release 二进制（开启 thin LTO、strip、panic=abort）
cargo build --release

# 查看版本与校验配置
./target/release/trojan-rs --version
./target/release/trojan-rs -c /path/to/config.yaml --check-config
```

使用 `ring` 后端做编译检查：

```bash
cargo check -p transport-tls --no-default-features --features tls-ring
```

## 静态 `x86_64-unknown-linux-musl` 编译

仓库默认采用 `aws-lc-rs`，可在 `rust:1.92-alpine` 容器内构建零 glibc 依赖的 `static-pie` 单二进制：

```bash
docker run --rm --platform linux/amd64 \
  -v "$PWD:/src" \
  -w /src \
  rust:1.92-alpine sh -c '
    apk add --no-cache build-base cmake pkgconfig linux-headers musl-dev &&
    cargo build --release --locked -p trojan-rs --target x86_64-unknown-linux-musl
  '
```

产物位于 `target/x86_64-unknown-linux-musl/release/trojan-rs`（约 `7.0M`，`static-pie linked, stripped`）。

## CLI 参数说明

```text
trojan-rs [OPTIONS] [COMMAND]

Options:
  -c, --config <CONFIG>        YAML 或 JSON 配置文件路径（默认 config.yaml）
      --check-config           仅校验配置并退出，不启动服务
      --log-level <LOG_LEVEL>  覆盖日志级别（trace, debug, info, warn, error）
  -h, --help                   打印帮助信息
  -V, --version                打印版本信息

Commands:
  plugin sync [--all] [--name <NAME>] [--allow-downgrade]
                               从 GitHub Releases 或配置的镜像源下载插件
  plugin list                  列出本地缓存与已配置的插件
  plugin verify                重新校验所有缓存插件二进制的 SHA-256 摘要
  plugin clean                 清理未在 manifest.lock.json 中记录的旧版本插件
```

::: tip 与 `trojan-go` 的参数差异
`trojan-go` 使用单短横线 `-config` 和 `-version`；`trojan-rs` 使用 POSIX 风格 `-c` / `--config` 与 `--version`。迁移 systemd 单元时请同步更新 `ExecStart`。
:::

## 最小服务端配置示例

```yaml
run-type: server
local-addr: 0.0.0.0
local-port: 27100
log-level: info
max-handshake-concurrency: 256
max-fallback-concurrency: 256

password:
  - "replace-with-strong-password"

ssl:
  cert: /etc/trojan-rs/fullchain.pem
  key: /etc/trojan-rs/privkey.pem
  sni: example.com
  fallback-addr: 127.0.0.1
  fallback-port: 80

websocket:
  enabled: false
  path: /ws
  host: example.com

reverse:
  enabled: true
  default-bind-host: 127.0.0.1
  idle-timeout: 60
  max-conns-per-port: 128
  users:
    - password: "replace-with-reverse-user-password"
      allow-ports:
        - "27061-27099"
      max-listeners: 4

shaping:
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
```

启动前先校验配置：

```bash
trojan-rs --config /etc/trojan-rs/config.yaml --check-config
```

## Docker 构建与运行

仓库根目录提供多阶段 `Dockerfile`，运行时基于 `debian:bookworm-slim` 并以非 root 用户（UID `10001`）启动：

```bash
# 构建镜像（默认 aws-lc-rs）
docker build -t trojan-rs:v0.4.4 .

# 可选：使用 ring 后端构建
docker build --build-arg CARGO_FEATURES="--no-default-features --features tls-ring" \
  -t trojan-rs:v0.4.4-ring .

# 验证版本
docker run --rm trojan-rs:v0.4.4 --version

# 启动服务
docker run -d --name trojan-rs \
  -p 27100:27100 \
  -v /path/to/config.yaml:/etc/trojan-rs/config.yaml:ro \
  -v /path/to/fullchain.pem:/etc/trojan-rs/cert.pem:ro \
  -v /path/to/privkey.pem:/etc/trojan-rs/key.pem:ro \
  trojan-rs:v0.4.4 -c /etc/trojan-rs/config.yaml
```

## 优雅停机与证书热重载

- 收到 `SIGTERM` 或 `SIGINT` 后，`trojan-rs` 会通知专用 accept 线程退出、排空连接并释放监听端口与全部 `reverse` 绑定端口。
- `HotReloadCertResolver` 按 `ssl.cert-check-rate`（默认 `60` 秒）检查证书/私钥文件摘要变化，实现零断链热更新。
