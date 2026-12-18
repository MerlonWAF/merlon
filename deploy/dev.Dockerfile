# SPDX-License-Identifier: Apache-2.0
#
# Toolchain image for running the Rust checks without installing anything locally:
#   docker build -f deploy/dev.Dockerfile -t merlon-dev deploy/
#   docker run --rm -v "$PWD":/w -w /w merlon-dev cargo test --workspace
# The Rust version matches rust-toolchain.toml.
FROM rust:1.100.1-trixie

ARG CARGO_DENY_VERSION=0.22.3

# cmake: needed by libz-ng-sys (a Pingora dependency).
# libmodsecurity-dev + libclang-dev: the signature engine and its bindgen bindings.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake libmodsecurity-dev libclang-dev \
    && rm -rf /var/lib/apt/lists/* \
    && rustup component add rustfmt clippy \
    && curl -fsSL "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
       | tar -xz --strip-components=1 -C /usr/local/cargo/bin "cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl/cargo-deny" \
    && cargo deny --version

# ONNX Runtime (CPU), loaded at run time by the `ort` crate (load-dynamic). The version matches
# the one `ort` is built for. GPU runs mount a CUDA build instead (see docs/decisions/0014).
ARG ORT_VERSION=1.31.0
RUN curl -fsSL "https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VERSION}/onnxruntime-linux-x64-${ORT_VERSION}.tgz" \
       | tar -xz -C /opt \
    && ln -s "/opt/onnxruntime-linux-x64-${ORT_VERSION}" /opt/onnxruntime
ENV ORT_DYLIB_PATH=/opt/onnxruntime/lib/libonnxruntime.so
