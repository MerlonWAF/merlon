# Local model registry

Model versions live in `models/<version>/` and contain `model.onnx`, `tokenizer.json`, `calibration.json` and `card.json` (metrics, data hash, versions and the upstream licence). `models/current` points at the active version.

Model files are not committed: this directory is gitignored except for this README. Training exports into it from milestone M4.

## Layout and deployment

```
models/
  m4-v1/            first fp32 export (the Rust parity test's default, parity-m4-v1.json)
  m17-1024/         fp32 export of the released model (golden file parity-m17-1024.json)
  m17-1024-fp16/    the released model: fp16 conversion of m17-1024
  current -> m17-1024-fp16
```

Each version holds `model.onnx`, `tokenizer.json`, `calibration.json` and `card.json` (which now also lists the `categories` order and `max_len` the runtime needs). `judge.registry` (default `models/current`) points at the active one. To deploy a new version, copy it next to the others and flip the symlink atomically:

```sh
ln -s m5-v1 models/current.next && mv -T models/current.next models/current
```

A running proxy notices within `judge.onnx.watch_secs`, loads and warms the new model, and swaps it in. A version that fails to load is ignored and counted in `merlon_reload_total{what="onnx_model",result="error"}`. Convert a fp32 export to fp16 with `python -m merlon_train.reexport --fp16`, then run `merlon_train.gate` on the result before deploying it.

To fetch a published version instead of copying it, run the pull script. It checks the Ed25519 signature on the release's `SHA256SUMS` (needs the `openssl` command), checks every file against it and switches `current` atomically (ADR 0027):

```sh
python3 deploy/k8s/addons/model-pull/fetch-model.py \
    --url https://github.com/MerlonWAF/merlon/releases/download/TAG/ --dest models \
    --public-key deploy/k8s/addons/model-pull/model-signing.pub
```

`model-signing.pub` is the Community model key; a release it doesn't verify is refused. Publishing a model to a release is described in `docs/RELEASING.md`.

In Kubernetes the `deploy/k8s/addons/model-pull` Job runs the same script against the `merlon-models` volume.
