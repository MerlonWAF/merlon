#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Throughput sweep: how Merlon's added latency and Tier 2 behave as the request rate rises.
#
#   tests/bench/sweep.sh clean                  # Tier 1 only (CPU image)
#   tests/bench/sweep.sh escalated MODEL_DIR    # every request goes to Tier 2 (GPU image)
#
# The proxy container gets CPUS (default 2) CPUs and runs 2 threads, the shape of a pod in
# deploy/k8s. nginx answers every request with a tiny 200, so the upstream is never the
# bottleneck. For each rate, oha sends DURATION of traffic at that fixed rate with latency
# correction (time spent waiting to be sent counts), first straight to nginx and then through
# Merlon. The last column is the change in the proxy's own counters during the run: Tier 2 calls
# by result, calls shed by the quota, dropped decision events and signature (CRS) errors.
# Rate limits and quotas are lifted (tests/bench/sweep/merlon.toml) so the sweep measures
# capacity, not the limits.
#
# Overrides: RATES="250 500", DURATION=20s, CONNS=128, CPUS=2, IMAGE=<prebuilt image, no build>.
# Results go to stdout and sweep-results-<mode>.txt. Needs Docker; escalated mode also needs an
# NVIDIA GPU visible to Docker (NVIDIA container toolkit) and BuildKit.

set -eu
cd "$(dirname "$0")/../.."

MODE="${1:?usage: tests/bench/sweep.sh clean | escalated MODEL_DIR}"
DURATION="${DURATION:-20s}"
CONNS="${CONNS:-128}"
CPUS="${CPUS:-2}"
USER_IMAGE="${IMAGE:-}"
NET=merlon-sweep
OHA=ghcr.io/hatoo/oha:1.17.0@sha256:9e8cd7468794d692acda410de42738aa1d2fa0268a5c56d1d58581874ee2b0eb
OUT=$(mktemp -d)
chmod 777 "$OUT"   # the proxy runs as uid 10001 and writes events here
CONF="$OUT/merlon.toml"
MODEL_DIR=""
GPU=""

case "$MODE" in
clean)
    RATES="${RATES:-250 500 1000 2000 4000 8000}"
    TARGET="/api/orders/42?expand=items&sort=-created"
    IMAGE="${USER_IMAGE:-merlon-sweep:cpu}"
    BUILD_TARGET=""
    sed 's/^provider = "cuda"/provider = "cpu"/' tests/bench/sweep/merlon.toml >"$CONF"
    ;;
escalated)
    MODEL_DIR="${2:?usage: tests/bench/sweep.sh escalated MODEL_DIR}"
    [ -f "$MODEL_DIR/model.onnx" ] || { echo "no model.onnx in $MODEL_DIR" >&2; exit 2; }
    MODEL_DIR=$(cd "$MODEL_DIR" && pwd -P)
    RATES="${RATES:-100 250 500 1000}"
    TARGET="/api/login?user=alice"
    IMAGE="${USER_IMAGE:-merlon-sweep:gpu}"
    BUILD_TARGET="--target gpu"
    if docker run --rm --gpus all ubuntu:24.04 nvidia-smi -L >/dev/null 2>&1; then GPU="--gpus all"
    elif docker run --rm --device nvidia.com/gpu=all ubuntu:24.04 nvidia-smi -L >/dev/null 2>&1; then GPU="--device nvidia.com/gpu=all"
    else echo "Docker cannot see an NVIDIA GPU (install the NVIDIA container toolkit)" >&2; exit 2; fi
    cp tests/bench/sweep/merlon.toml "$CONF"
    ;;
*)
    echo "unknown mode $MODE (clean | escalated)" >&2
    exit 2
    ;;
esac
chmod 644 "$CONF"

cleanup() {
    docker rm -f merlon-sweep-proxy merlon-sweep-nginx merlon-sweep-valkey >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

if [ -z "$USER_IMAGE" ]; then
    echo "== building $IMAGE"
    # shellcheck disable=SC2086
    docker build -q -f deploy/merlon.Dockerfile $BUILD_TARGET -t "$IMAGE" . >/dev/null
fi
docker network create "$NET" >/dev/null
docker run -d --name merlon-sweep-valkey --network "$NET" --network-alias redis \
    valkey/valkey:8.1-alpine >/dev/null
docker run -d --name merlon-sweep-nginx --network "$NET" --network-alias nginx \
    -v "$PWD/tests/bench/sweep/nginx.conf:/etc/nginx/conf.d/default.conf:ro" nginx:1.28-alpine >/dev/null
# shellcheck disable=SC2086
docker run -d --name merlon-sweep-proxy --network "$NET" --network-alias merlon --cpus "$CPUS" $GPU \
    -v "$CONF:/etc/merlon/merlon.toml:ro" -v "$OUT:/out" \
    ${MODEL_DIR:+-v "$MODEL_DIR:/models/model:ro"} "$IMAGE" run >/dev/null

echo "== waiting for the proxy"
ready=0
for _ in $(seq 90); do
    if docker exec merlon-sweep-nginx wget -qO- http://merlon:9090/readyz 2>/dev/null | grep -q ready; then
        ready=1
        break
    fi
    sleep 2
done
[ "$ready" = 1 ] || { docker logs merlon-sweep-proxy 2>&1 | tail -20; echo "proxy did not become ready" >&2; exit 1; }
if [ "$MODE" = escalated ]; then
    docker logs merlon-sweep-proxy 2>&1 | grep -q '"onnx judge loaded"' ||
        { docker logs merlon-sweep-proxy 2>&1 | tail -20; echo "no model loaded" >&2; exit 1; }
fi

load() { # $1 = base URL, $2 = rate, $3 = duration
    docker run --rm --network "$NET" "$OHA" --no-tui --output-format json --latency-correction \
        -z "$3" -q "$2" -c "$CONNS" \
        -H 'Host: shop.example' \
        -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0' \
        -H 'Accept: text/html,application/xhtml+xml' \
        "$1$TARGET"
}
metrics() { docker exec merlon-sweep-nginx wget -qO- http://merlon:9090/metrics; }

# Warm up both paths (connection pools, CRS caches, the model's first runs).
load http://nginx:80 100 5s >/dev/null
load http://merlon:8080 100 5s >/dev/null

GPU_NAME=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1 || true)
{
    echo "mode: $MODE   proxy CPUs: $CPUS   host cores: $(nproc)   GPU: ${GPU_NAME:-none}   duration per rate: $DURATION"
    printf '%-6s %8s %8s %7s %9s %9s %9s %9s %9s  %s\n' rate achieved success non200 direct99 merlon50 merlon99 merl99.9 added99 'counters (delta)'
    for rate in $RATES; do
        load http://nginx:80 "$rate" "$DURATION" >"$OUT/direct.json"
        metrics >"$OUT/m0.txt"
        load http://merlon:8080 "$rate" "$DURATION" >"$OUT/via.json"
        sleep 2   # events and their counters are written asynchronously
        metrics >"$OUT/m1.txt"
        python3 - "$OUT" "$rate" <<'PY'
import collections, json, re, sys
out, rate = sys.argv[1], int(sys.argv[2])
d = json.load(open(f"{out}/direct.json"))
v = json.load(open(f"{out}/via.json"))
dp, vp = d["latencyPercentiles"], v["latencyPercentiles"]
codes = v.get("statusCodeDistribution", {})
non200 = sum(n for c, n in codes.items() if c != "200")

def counters(path):
    """Counter values worth watching under load, keyed by a short label."""
    got = collections.Counter()
    for line in open(path):
        m = re.match(r'^(merlon_\w+?)(?:\{([^}]*)\})? ([0-9.eE+-]+)$', line.strip())
        if not m:
            continue
        name, labels, value = m.group(1), dict(re.findall(r'(\w+)="([^"]*)"', m.group(2) or "")), float(m.group(3))
        if name == "merlon_t2_calls_total":
            got["t2_" + labels.get("result", "?")] += value
        elif name == "merlon_t2_shed_total":
            got["shed_" + labels.get("reason", "?")] += value
        elif name in ("merlon_events_dropped_total", "merlon_t1_signature_errors_total"):
            got[name.removeprefix("merlon_").removesuffix("_total")] += value
    return got

delta = counters(f"{out}/m1.txt")
delta.subtract(counters(f"{out}/m0.txt"))
shown = " ".join(f"{k}={int(n)}" for k, n in sorted(delta.items()) if n)
ms = lambda x: (x or 0) * 1000
print(f"{rate:<6} {v['summary']['requestsPerSec']:8.0f} {v['summary']['successRate']*100:7.2f}% "
      f"{non200:7d} {ms(dp['p99']):9.2f} {ms(vp['p50']):9.2f} {ms(vp['p99']):9.2f} "
      f"{ms(vp.get('p99.9')):9.2f} {ms(vp['p99']) - ms(dp['p99']):9.2f}  {shown or '-'}")
PY
    done
} 2>&1 | tee "sweep-results-$MODE.txt"
