#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Escalated-request latency on a GPU host: builds the GPU image, runs it against a model,
# and measures how much the proxy adds when Tier 2 runs (budget: 11 ms p99, docs/design.md 4).
#
#   tests/bench/gpu.sh /path/to/model-dir          # a dir with model.onnx, tokenizer.json, ...
#
# Needs Docker with GPU access (NVIDIA container toolkit) and BuildKit (Ubuntu: apt install docker-buildx). Builds
# the image (about 10 minutes on 8 cores), starts Valkey, a trivial upstream and the proxy, then
# sends 3,200 requests at 100 req/s for three query sizes. Results go to stdout and

set -eu
cd "$(dirname "$0")/../.."

MODEL_DIR="${1:?usage: tests/bench/gpu.sh MODEL_DIR}"
[ -f "$MODEL_DIR/model.onnx" ] || { echo "no model.onnx in $MODEL_DIR" >&2; exit 2; }
MODEL_DIR=$(cd "$MODEL_DIR" && pwd -P)
N="${N:-3000}"; RATE="${RATE:-100}"
NET=merlon-gpubench; IMG=merlon-gpu:bench
OUT=$(mktemp -d); chmod 777 "$OUT"   # the proxy runs as uid 10001 and writes events here

# GPU access: the NVIDIA runtime (--gpus all) or CDI (--device nvidia.com/gpu=all).
if docker run --rm --gpus all ubuntu:24.04 nvidia-smi -L >/dev/null 2>&1; then GPU="--gpus all"
elif docker run --rm --device nvidia.com/gpu=all ubuntu:24.04 nvidia-smi -L >/dev/null 2>&1; then GPU="--device nvidia.com/gpu=all"
else echo "Docker cannot see an NVIDIA GPU (install the NVIDIA container toolkit)" >&2; exit 2; fi

cleanup() { docker rm -f merlon-gpubench-proxy merlon-gpubench-valkey >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

echo "== building $IMG"
docker build -q -f deploy/merlon.Dockerfile --target gpu -t "$IMG" .
docker network create "$NET" >/dev/null
docker run -d --name merlon-gpubench-valkey --network "$NET" --network-alias redis valkey/valkey:8.1-alpine >/dev/null
# shellcheck disable=SC2086
docker run -d --name merlon-gpubench-proxy --network "$NET" --network-alias merlon $GPU \
    -v "$PWD/tests/bench/gpu/merlon.toml:/etc/merlon/merlon.toml:ro" \
    -v "$MODEL_DIR:/models/model:ro" -v "$OUT:/out" "$IMG" run >/dev/null

echo "== waiting for the proxy"
ready=0
for _ in $(seq 90); do
    if docker run --rm --network "$NET" python:3.12-slim python3 -c \
        "import urllib.request,sys; sys.exit(0 if b'ready' in urllib.request.urlopen('http://merlon:9090/readyz').read() else 1)" >/dev/null 2>&1; then ready=1; break; fi
    sleep 2
done
[ "$ready" = 1 ] || { docker logs merlon-gpubench-proxy 2>&1 | tail -20; echo "proxy did not become ready" >&2; exit 1; }
docker logs merlon-gpubench-proxy 2>&1 | grep -o '"message":"onnx judge loaded"[^}]*' || true

GPU_NAME=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1 || true)
{
echo "GPU: ${GPU_NAME:-unknown}   model: $(basename "$MODEL_DIR")   rate: $RATE req/s   n: $N"
docker run --rm --network "$NET" --network-alias bench -v "$PWD/tests/bench:/bench:ro" -v "$OUT:/out:ro" \
    python:3.12-slim sh -c '
python3 /bench/gpu/upstream.py & sleep 1
for n in 0 663 3000; do
  p=$(python3 - "$n" <<PY
import sys, urllib.parse
n = int(sys.argv[1])
s = "Thanks for the quick delivery the product arrived on time and works as described. " * 50
print("/api/login?user=alice" + (("&note=" + urllib.parse.quote(s))[: n + 6] if n else ""))
PY
)
  echo "=== query chars: $n"
  python3 /bench/escalated.py --direct 127.0.0.1:9000 --proxy merlon:8080 --path "$p" \
      --events /out/events.jsonl --n '"$N"' --rate '"$RATE"' 2>&1 | tail -8
done'
} 2>&1 | tee gpu-bench-results.txt
