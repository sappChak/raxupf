# syntax=docker/dockerfile:1.7

FROM rustlang/rust:nightly-bookworm AS chef
WORKDIR /app

RUN curl -L --proto '=https' --tlsv1.2 -sSf \
      https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh | bash \
 && cargo binstall -y --locked cargo-chef


FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json


FROM chef AS builder

RUN rm -f /etc/apt/apt.conf.d/docker-clean \
 && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
      pkg-config

RUN rustup toolchain install nightly --profile minimal --component rust-src \
 && cargo binstall -y bpf-linker

ENV CARGO_PROFILE_RELEASE_STRIP=symbols

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

COPY . .
RUN cargo build --release --bin raxupf

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
      iptables \
      iproute2 \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

ENV RUST_LOG=info \
    APP_ENVIRONMENT=local APP_CONFIG_DIR=/config

COPY --link config /config
COPY --link --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
COPY --link --from=builder /app/target/release/raxupf /usr/local/bin/raxupf

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
