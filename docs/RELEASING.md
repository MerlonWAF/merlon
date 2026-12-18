# Releasing Merlon

Releases are semantic-versioned tags (`vMAJOR.MINOR.PATCH`). A tag must be **annotated and
signed**; the `Release` workflow refuses anything else.

## One-time setup

1. Add your signing key to GitHub as a *Signing key* (Settings, SSH and GPG keys). An SSH key works:
   `git config gpg.format ssh` and `git config user.signingkey ~/.ssh/id_ed25519.pub`.
2. Check a test tag shows "Verified" on GitHub before relying on it.

## Cutting a release

1. `main` is green on CI (including the latency guard) and `docs/` and the model card for the
   shipped model are up to date.
2. Tag and push:
   ```sh
   git tag -s v0.1.0 -m "Merlon 0.1.0"
   git push origin v0.1.0
   ```
3. The workflow then:
   - verifies the tag is annotated and GitHub shows its signature as verified;
   - builds `ghcr.io/<owner>/merlon` (CPU) and `ghcr.io/<owner>/merlon-gpu` (NVIDIA), tagged
     `0.1.0` and `sha-<short>`, each with an **SBOM** and a **SLSA provenance** attestation stored
     with the image (`docker buildx imagetools inspect <image>:0.1.0 --format '{{json .SBOM}}'`);
   - uploads a CycloneDX SBOM per Rust crate (`cargo cyclonedx`) as the `rust-sbom` artifact;
   - creates the GitHub release for the tag, with those SBOMs attached.
4. If the release ships a Community model, publish it to the release (below).
5. Deploy with the Kubernetes overlays in `deploy/k8s/`, setting `newTag` to the version.

## What is not in the image

The model. It is a registry directory mounted at `/models` (a new version is a directory plus a
symlink flip, no new image). Model cards record the licence and data hash (`card.json`).

## Model signing key (one time)

Model releases are signed with an Ed25519 key, so the pull Job can tell a model we published from
one swapped on the release page. The private key never goes near the repository or CI.

1. On a machine you trust, create the key pair. You are asked for a passphrase:
   ```sh
   scripts/model-signing-key.sh ~/keys/merlon-model-signing.pem
   ```
   This writes the encrypted private key where you said and the public key to
   `deploy/k8s/addons/model-pull/model-signing.pub`.
2. Keep the private key offline (a password manager or an encrypted drive), with a backup.
   Anyone holding it and its passphrase can publish models the pull Job will trust.
3. Commit `model-signing.pub`, and turn on signature checks in the pull add-on:
   - `kustomization.yaml`: add `model-signing.pub` under `files`;
   - `job.yaml`: replace `- --allow-unsigned` with `- --public-key` and
     `- /scripts/model-signing.pub`, and add `{key: model-signing.pub, path: model-signing.pub}`
     to the `scripts` volume items.

   Run `make k8s-check`. From then on the Job refuses a release whose `SHA256SUMS.sig` doesn't
   verify.

## Publishing a model

Only Community models go to the public release: `card.json` must say `Apache-2.0` and the
model's `gate-report.json` must show a passing gate. Pro and Enterprise models never do.

1. Cut the release first (above), so the GitHub release exists.
2. Check and sign without uploading:
   ```sh
   cd python
   uv run python -m merlon_train.publish --model ../models/<version> --tag v0.1.0 \
       --key ~/keys/merlon-model-signing.pem --dry-run
   ```
3. Run it again without `--dry-run`. It uploads `model.onnx`, `tokenizer.json`,
   `calibration.json`, `card.json`, `SHA256SUMS` and `SHA256SUMS.sig`, never replaces assets that
   are already there, then downloads them back and checks them as the pull Job will.
4. Point the pull Job's `url` at `https://github.com/<owner>/<repo>/releases/download/v0.1.0/`.
   For extra assurance, put the SHA-256 of `SHA256SUMS` in the release notes; operators can pin
   it with `sums-sha256`.

## Rotating the model signing key

Create a new pair in a scratch checkout (`scripts/model-signing-key.sh` refuses to overwrite the
committed public key), replace `model-signing.pub` with the new one, and sign new releases with
the new key. The pull Job trusts one key at a time, so models published before the rotation must
be re-signed with the new key (re-upload `SHA256SUMS.sig`) or pulled with an older checkout's key.
If the private key leaks, rotate at once and re-sign every release you still support.

## Checks

- A lightweight or unsigned tag fails the first job; delete the tag, re-create it with `-s`.
- `make k8s-check` validates the manifests; `make check` runs the language checks.
