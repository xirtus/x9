# Multi-stage production build for X9 Protocol (`x9d` daemon & `x9` CLI)
FROM rust:1.86-slim AS builder

WORKDIR /src
COPY . .

RUN cargo build --release --bin x9d --bin x9

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /var/lib/x9 --shell /usr/sbin/nologin x9 \
    && mkdir -p /var/lib/x9 \
    && chown -R x9:x9 /var/lib/x9

COPY --from=builder /src/target/release/x9d /usr/local/bin/x9d
COPY --from=builder /src/target/release/x9 /usr/local/bin/x9

USER x9
WORKDIR /var/lib/x9

EXPOSE 7978/udp 7977/udp 7979/tcp 7980/tcp

ENTRYPOINT ["x9d"]
CMD ["--name", "public-seed", "--public-seed", "--udp-bind", "0.0.0.0:7978", "--ws-bind", "0.0.0.0:7979", "--http-bridge", "0.0.0.0:7980"]
