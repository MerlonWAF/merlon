# Merlon Python components

| Package | Purpose | Milestone |
| --- | --- | --- |
| `merlon_judge_service` | FastAPI service exposing `POST /v1/judge` (LLM backend for review-UI suggestions, stub for tests) | M3 |
| `merlon_train` | Datasets, fine-tuning, calibration, ONNX export and release gates | M4 |
| `merlon_review` | Labelling UI (FastAPI + Jinja + HTMX) | M4 |

Development (needs [uv](https://docs.astral.sh/uv/)):

```sh
cd python
uv sync
uv run ruff check . ../tests
uv run ruff format --check . ../tests
uv run pytest
```
