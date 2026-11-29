# syntax=docker/dockerfile:1
#
# The decision server: a static musl binary on distroless (the default image), or on Alpine with git
# for `[reload.git]` (target `runtime-git`).
#
#   image, distroless/static, non root:   --target runtime (the default, the last stage)
#   image with git for git reload:        --target runtime-git
ARG RUST_VERSION=1.99.0

FROM rust:${RUST_VERSION}-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p strig-serverd --features otel \
 && cp target/release/strig-server /strig-server

FROM alpine:3.22 AS runtime-git
RUN apk add --no-cache git ca-certificates \
 && adduser -D -u 65532 -h /var/lib/strig strig
COPY --from=build /strig-server /usr/local/bin/strig-server
USER 65532:65532
ENV HOME=/var/lib/strig
EXPOSE 8080 9191
ENTRYPOINT ["/usr/local/bin/strig-server"]
CMD ["--config", "/etc/strig/strig.toml"]

# The default image: the last stage.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
COPY --from=build /strig-server /usr/local/bin/strig-server
USER 65532:65532
EXPOSE 8080 9191
ENTRYPOINT ["/usr/local/bin/strig-server"]
CMD ["--config", "/etc/strig/strig.toml"]
