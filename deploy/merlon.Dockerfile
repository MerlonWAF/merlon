# SPDX-License-Identifier: Apache-2.0
#
# The Merlon proxy images. Build from the repository root:
#   docker build -f deploy/merlon.Dockerfile -t merlon .                  # CPU (default)
#   docker build -f deploy/merlon.Dockerfile --target gpu -t merlon-gpu .  # NVIDIA GPU
# Run the GPU image with the NVIDIA container runtime:
#   docker run --device nvidia.com/gpu=all ... merlon-gpu       (CDI)
#   docker run --gpus all ... merlon-gpu                         (nvidia runtime)
# The model registry is mounted, not baked in; see deploy/k8s/ and docs/decisions/0024.

FROM rust:1.100.1-trixie AS build
# cmake: libz-ng-sys (a Pingora dependency). libmodsecurity-dev: the signature engine.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake libmodsecurity-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin merlon \
    && cp target/release/merlon /usr/local/bin/merlon
# The pinned, checksum-verified OWASP CRS (see scripts/fetch-crs.sh).
RUN ./scripts/fetch-crs.sh /opt/crs
# ONNX Runtime for the in-process judge (judge.onnx), loaded at run time. This is the CPU build,
# the version `ort` is built for. For a GPU, use the CUDA 13 build of the same library and a
# CUDA 13 + cuDNN 9 base image instead (docs/decisions/0014-onnx-judge.md).
ARG ORT_VERSION=1.31.0
RUN curl -fsSL "https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VERSION}/onnxruntime-linux-x64-${ORT_VERSION}.tgz" \
        | tar -xz -C /opt \
    && mv "/opt/onnxruntime-linux-x64-${ORT_VERSION}" /opt/onnxruntime

# --- GPU libraries: ONNX Runtime CUDA provider, CUDA 13 and cuDNN 9, pinned wheels ------------
# These are the versions the model was benchmarked with (docs/benchmarks/m10-promotion.md). Only
# the shared libraries the provider loads are kept. `ort` is built for ONNX Runtime 1.31 and
# loads this 1.32 library, which keeps older API versions (docs/decisions/0014-onnx-judge.md).
FROM python:3.12-slim-trixie AS gpu-libs
RUN pip install --no-cache-dir --no-deps --target /pkgs \
        onnxruntime-gpu==1.32.0 \
        nvidia-cuda-runtime==13.0.96 nvidia-cublas==13.1.1.3 nvidia-cufft==12.0.0.61 \
        nvidia-curand==10.4.0.35 nvidia-nvjitlink==13.5.79 nvidia-cuda-nvrtc==13.0.88 \
        nvidia-cudnn-cu13==9.24.0.43 \
    && mkdir -p /gpu/lib \
    && cp -a /pkgs/onnxruntime/capi/libonnxruntime.so.1.32.0 \
             /pkgs/onnxruntime/capi/libonnxruntime_providers_shared.so \
             /pkgs/onnxruntime/capi/libonnxruntime_providers_cuda.so /gpu/lib/ \
    && ln -s libonnxruntime.so.1.32.0 /gpu/lib/libonnxruntime.so \
    && cp -a /pkgs/nvidia/cu13/lib/lib*.so* /pkgs/nvidia/cudnn/lib/lib*.so* /gpu/lib/ \
    && rm -f /gpu/lib/libcufile* /gpu/lib/libnvperf* /gpu/lib/libcheckpoint* /gpu/lib/libnvblas* \
             /gpu/lib/libcusolverMg* /gpu/lib/libcufftw*

FROM debian:trixie-slim AS gpu
RUN apt-get update \
    && apt-get install -y --no-install-recommends libmodsecurity3t64 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home merlon
COPY --from=build /usr/local/bin/merlon /usr/local/bin/merlon
COPY --from=build /opt/crs /opt/merlon/crs
COPY --from=gpu-libs /gpu/lib /opt/gpu/lib
COPY config/merlon.toml /etc/merlon/merlon.toml
COPY config/profiles /opt/merlon/config/profiles
COPY config/policies /opt/merlon/config/policies
WORKDIR /opt/merlon
USER merlon
# NVIDIA_* tell the NVIDIA runtime which driver libraries to inject (libcuda comes from the host).
ENV MERLON_CONFIG=/etc/merlon/merlon.toml \
    MERLON_LOG_FORMAT=json \
    ORT_DYLIB_PATH=/opt/gpu/lib/libonnxruntime.so \
    LD_LIBRARY_PATH=/opt/gpu/lib \
    NVIDIA_VISIBLE_DEVICES=all \
    NVIDIA_DRIVER_CAPABILITIES=compute,utility
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/merlon"]
CMD ["run"]

# --- CPU image (the default target: the last stage) -------------------------------------------
FROM debian:trixie-slim AS cpu
RUN apt-get update \
    && apt-get install -y --no-install-recommends libmodsecurity3t64 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home merlon
COPY --from=build /usr/local/bin/merlon /usr/local/bin/merlon
# `tier1.crs_dir` defaults to the relative path crs/rules, so keep the CRS under the
# working directory.
COPY --from=build /opt/crs /opt/merlon/crs
COPY --from=build /opt/onnxruntime/lib /opt/onnxruntime/lib
COPY config/merlon.toml /etc/merlon/merlon.toml
# Default profiles and decision tables (policy.profiles_dir / policies_dir are relative).
COPY config/profiles /opt/merlon/config/profiles
COPY config/policies /opt/merlon/config/policies
WORKDIR /opt/merlon
USER merlon
ENV MERLON_CONFIG=/etc/merlon/merlon.toml \
    MERLON_LOG_FORMAT=json \
    ORT_DYLIB_PATH=/opt/onnxruntime/lib/libonnxruntime.so
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/merlon"]
CMD ["run"]
