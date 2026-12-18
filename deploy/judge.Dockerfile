# SPDX-License-Identifier: Apache-2.0
#
# The Python judge service (docs/design.md 5.8), the `remote` Tier 2 backend, with the `stub`
# backend: no models, a few hundred MB. Used by the end-to-end and kind drills. Build from the
# repository root:
#
#   docker build -f deploy/judge.Dockerfile -t merlon-judge:0.0.1 .
#
# A model backend (an LLM on vLLM is planned for review-UI suggestions, ADR 0029) needs its own
# image with packages and checkpoints downloaded at build time. The running service makes no
# outbound calls (docs/design.md 5.8): the offline switches below are set in the image, and the
# Kubernetes add-on also blocks all egress.

# --- The service and its locked dependencies ---
FROM python:3.12-slim-trixie AS service
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
WORKDIR /app
COPY python/pyproject.toml python/uv.lock python/README* ./
RUN uv sync --frozen --no-dev --no-install-project
COPY python/merlon_judge_service ./merlon_judge_service
RUN useradd --system --uid 10002 --no-create-home judge
# Model libraries never try the network, and keep their caches in /tmp (the add-on runs with a
# read-only root filesystem and an emptyDir at /tmp).
ENV HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 \
    HOME=/tmp \
    HF_HOME=/tmp/hf \
    TRITON_CACHE_DIR=/tmp/triton
EXPOSE 8000

# --- The stub backend ---
FROM service AS stub
USER judge
ENTRYPOINT ["/app/.venv/bin/python", "-m", "merlon_judge_service", "--backend", "stub", "--host", "0.0.0.0", "--port", "8000"]
