# syntax=docker/dockerfile:1

ARG RUST_VERSION=1.92
FROM rust:${RUST_VERSION}-bookworm AS builder

# cmake + build-essential are required for aws-lc-sys (default TLS provider).
# Override CARGO_FEATURES="--no-default-features --features tls-ring" to build with ring.
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    build-essential \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Optional mirror override for restricted networks (e.g. sparse+https://mirrors.tuna.tsinghua.edu.cn/crates.io-index/).
ARG CARGO_MIRROR=""
RUN if [ -n "${CARGO_MIRROR}" ]; then \
        case "${CARGO_MIRROR}" in \
            sparse+https://*|https://*) ;; \
            *) echo "ERROR: CARGO_MIRROR must use https:// or sparse+https://" >&2; exit 1 ;; \
        esac; \
        if printf '%s' "${CARGO_MIRROR}" | LC_ALL=C grep -qE "[\"'[:space:][:cntrl:]]"; then \
            echo "ERROR: CARGO_MIRROR contains illegal quote, whitespace, or control character" >&2; exit 1; \
        fi; \
        mkdir -p "${CARGO_HOME:-/usr/local/cargo}"; \
        printf '[source.crates-io]\nreplace-with = "mirror"\n\n[source.mirror]\nregistry = "%s"\n' "${CARGO_MIRROR}" \
            > "${CARGO_HOME:-/usr/local/cargo}/config.toml"; \
    fi

ENV CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse

WORKDIR /src
COPY Cargo.toml Cargo.lock deny.toml ./
COPY crates ./crates
COPY bins ./bins
COPY plugins ./plugins

ARG CARGO_FEATURES="--features plugins"
RUN set -f; if [ -n "${CARGO_FEATURES}" ]; then \
        cargo build --release --locked -p trojan-rs ${CARGO_FEATURES}; \
    else \
        cargo build --release --locked -p trojan-rs; \
    fi

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libcap2-bin \
    tini \
    tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin trojan

COPY --from=builder /src/target/release/trojan-rs /usr/local/bin/trojan-rs

# Note: file capability cap_net_bind_service=+ep on trojan-rs is NOT inherited
# by external plugin child processes and is stripped when running with
# --security-opt=no-new-privileges:true. External inbound plugins should bind
# unprivileged ports (>=1024), or pass --cap-add=NET_BIND_SERVICE to docker run.
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/trojan-rs \
    && mkdir -p /etc/trojan-rs /var/lib/trojan-rs/plugins /var/lib/trojan-rs/run \
    && chown -R root:trojan /etc/trojan-rs \
    && chmod 0750 /etc/trojan-rs \
    && chown -R trojan:trojan /var/lib/trojan-rs \
    && chmod 0700 /var/lib/trojan-rs/plugins /var/lib/trojan-rs/run

USER trojan
WORKDIR /etc/trojan-rs

EXPOSE 443 27100

STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/trojan-rs"]
CMD ["-c", "/etc/trojan-rs/config.yaml"]
