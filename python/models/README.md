# Tier 2 model backends

The judge service (`merlon_judge_service`) has two backends: `stub` (tests) and `llm` (vLLM).
The LLM backend is GPU specific and pins its own `torch`, so it lives in its own environment,
outside the project lock. Laya and GLiClass were removed (ADR 0029).

| Backend | Install into its own venv | Serve |
| --- | --- | --- |
| `llm` | `uv pip install vllm` (brings its own torch) | `--backend llm --model <dir>` |

The only container image (`deploy/judge.Dockerfile`) has the `stub` backend. An `llm` image is
planned for review-UI suggestions, with a fine-tuned Qwen model (ADR 0029).

## Fetching checkpoints (build time)

```sh
python3 models/fetch.py --dest ~/.cache/merlon-models     # prints each checkpoint's revision
python3 models/fetch.py --dest DIR org/name@<sha>          # exactly that revision
```

The service makes **no outbound calls at runtime**: point `--model` at the downloaded
directory and set `HF_HUB_OFFLINE=1`. `fetch.py` shells out to `curl` because the Hub
rate-limits some Python HTTP stacks much harder than curl.

All default checkpoints are Apache-2.0; see `docs/decisions/0011-tier2-base-models.md`.

## Benchmark

```sh
# 1. Build the corpus (downloads CSIC 2010 from a mirror, generates synthetic traffic,
#    renders states with the Rust normaliser). Needs the merlon-state binary:
#    cargo build --release -p merlon-normalize --bin merlon-state
MERLON_STATE_BIN=target/release/merlon-state python -m merlon_train.corpus --out data/corpus

# 2. One run per backend.
python -m merlon_train.bench --backend llm --model <dir> --corpus data/corpus --out results/llm.json

# 3. Tables for the report.
python -m merlon_train.bench_report results/*.json
```

Results and discussion: `docs/benchmarks/tier2-base-models.md`.
