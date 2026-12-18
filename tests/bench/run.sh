#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Clean-request latency benchmark: nginx directly vs nginx behind Merlon (monitor mode,
# CRS on, Redis counters, events on). Prints p50/p99 for each and the added overhead.
#
#   tests/bench/run.sh            # print results
#   MAX_OVERHEAD_MS=1 tests/bench/run.sh   # also fail if added p99 exceeds the budget
#   ATTEMPTS=3 MAX_OVERHEAD_MS=5 tests/bench/run.sh   # measure again when over budget
#
# Retrying: a shared CI runner is noisy (the same code measured 5.4 ms and 2.3 ms added p99 on
# two runs), and noise only ever adds latency. A real regression is slow in every attempt, so the
# check passes when any attempt is within budget and fails only when all are over.
#
# Both runs use a fixed request rate well below saturation, so the numbers are latency,
# not throughput. The overhead is the difference, which cancels most host noise.
set -eu
cd "$(dirname "$0")/../.."

COMPOSE="docker compose -f deploy/docker-compose.bench.yml"
RATE="${RATE:-1000}"          # requests per second
DURATION="${DURATION:-20s}"
CONNS="${CONNS:-16}"
MAX_OVERHEAD_MS="${MAX_OVERHEAD_MS:-}"
ATTEMPTS="${ATTEMPTS:-1}"      # how many measurements before an over-budget result fails

$COMPOSE up -d --build --wait >/dev/null
trap '$COMPOSE down -v >/dev/null 2>&1' EXIT

# A realistic clean browser request. A hostname Host header avoids CRS's numeric-IP rule.
run() { # $1 = url
    $COMPOSE run --rm -T oha --no-tui --output-format json -z "$DURATION" -q "$RATE" -c "$CONNS" \
        -H 'Host: shop.example' \
        -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0' \
        -H 'Accept: text/html,application/xhtml+xml' \
        -H 'Accept-Language: en-US,en;q=0.5' \
        "$1/api/orders/42?expand=items&sort=-created"
}
ms() { python3 -c "import json,sys; d=json.load(sys.stdin); p=d['latencyPercentiles']; print(p['p50']*1000, p['p99']*1000, d['summary']['successRate'], d['summary']['requestsPerSec'])"; }

# Warm up both paths (connection pools, CRS regex caches).
run http://nginx:80 >/dev/null; run http://merlon:8080 >/dev/null

attempt=1
while :; do
    echo "attempt $attempt of $ATTEMPTS"
    echo "direct (nginx):"; direct=$(run http://nginx:80 | ms); echo "  $direct"
    echo "via merlon:";     via=$(run http://merlon:8080 | ms);  echo "  $via"

    if python3 - "$direct" "$via" "$MAX_OVERHEAD_MS" <<'PY'
import sys
d50, d99, dok, drps = map(float, sys.argv[1].split())
v50, v99, vok, vrps = map(float, sys.argv[2].split())
print(f"\nclean-request latency (ms)   p50      p99")
print(f"  direct                     {d50:6.3f}  {d99:6.3f}")
print(f"  via merlon                 {v50:6.3f}  {v99:6.3f}")
print(f"  added by merlon            {v50-d50:6.3f}  {v99-d99:6.3f}")
print(f"  success rate: direct {dok:.4f}, merlon {vok:.4f}; rate {vrps:.0f} req/s")
budget = sys.argv[3]
if budget and (v99 - d99) > float(budget):
    print(f"over budget: added p99 {v99-d99:.3f} ms exceeds {budget} ms")
    sys.exit(1)
PY
    then
        exit 0
    fi
    if [ "$attempt" -ge "$ATTEMPTS" ]; then
        echo "FAIL: added p99 over the ${MAX_OVERHEAD_MS} ms budget in all $ATTEMPTS attempt(s)"
        exit 1
    fi
    attempt=$((attempt + 1))
    echo "over budget; measuring again"
    echo
done
