# SPDX-License-Identifier: Apache-2.0
#
# Developer shortcuts. `make check` runs everything CI runs except the e2e job.
# No local Rust toolchain? Use the dev image (see CONTRIBUTING.md).

PY_LICENSES := MIT;BSD;Apache;ISC;Zlib;MPL-2.0;PSF;Python Software Foundation;Unicode
MERLON_PORT ?= 8080
MERLON_ADMIN_PORT ?= 9090

.PHONY: check rust-check deny py-check license-check e2e up down crs bench k8s-check review-image-check

check: rust-check deny py-check license-check

crs:
	./scripts/fetch-crs.sh

rust-check: crs
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo test --workspace --locked

deny:
	cargo deny check

py-check:
	cd python && uv sync --locked
	cd python && uv run ruff check . ../tests ../demo ../scripts ../deploy/k8s/addons/model-pull
	cd python && uv run ruff format --check . ../tests ../demo ../scripts ../deploy/k8s/addons/model-pull
	cd python && uv run pytest

license-check:
	cd python && uv run pip-licenses --partial-match --ignore-packages merlon --allow-only "$(PY_LICENSES)"

licence-headers:
	sh scripts/check-licence-headers.sh

up:
	MERLON_PORT=$(MERLON_PORT) MERLON_ADMIN_PORT=$(MERLON_ADMIN_PORT) docker compose up -d --build --wait

down:
	docker compose down

# Needs `make up` first.
e2e:
	cd python && MERLON_E2E_URL=http://127.0.0.1:$(MERLON_PORT) \
		MERLON_E2E_ADMIN_URL=http://127.0.0.1:$(MERLON_ADMIN_PORT) \
		uv run pytest ../tests/e2e

# Kill-the-judge drill: Tier 2 on with a stub judge container, stopped mid-run.
e2e-judge:
	MERLON_PORT=$(MERLON_PORT) MERLON_ADMIN_PORT=$(MERLON_ADMIN_PORT) docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.judge.yml up -d --build --wait
	cd python && MERLON_E2E_JUDGE=1 MERLON_E2E_URL=http://127.0.0.1:$(MERLON_PORT) \
		MERLON_E2E_ADMIN_URL=http://127.0.0.1:$(MERLON_ADMIN_PORT) \
		uv run pytest ../tests/e2e/test_judge_drill.py; \
		status=$$?; cd .. && docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.judge.yml down -v; exit $$status

# Clean-request latency: direct vs through Merlon. Needs Docker.
bench:
	tests/bench/run.sh

# Kubernetes manifests: build both overlays and validate them against the API schemas. Needs Docker.
KUSTOMIZE_IMAGE := registry.k8s.io/kustomize/kustomize:v5.6.0
KUBECONFORM_IMAGE := ghcr.io/yannh/kubeconform:v0.6.7
K8S_VERSION := 1.31.0
k8s-check:
	@for o in overlays/gpu overlays/cpu addons/review addons/model-pull addons/judge; do \
		echo "== $$o"; \
		out=$$(docker run --rm -v "$$PWD/deploy/k8s:/k8s:ro" $(KUSTOMIZE_IMAGE) build /k8s/$$o) || exit 1; \
		printf '%s\n' "$$out" | docker run --rm -i $(KUBECONFORM_IMAGE) -strict -summary \
			-kubernetes-version $(K8S_VERSION) - || exit 1; \
	done

# Builds the review UI image and checks that it starts and serves. Needs Docker and curl.
review-image-check:
	docker build -q -f deploy/review.Dockerfile -t merlon-review:check .
	@docker run -d --rm --name merlon-review-check -p 127.0.0.1:18100:8100 \
		-e MERLON_REVIEW_PASSWORD=check-password -e MERLON_REVIEW_SECRET=check-secret \
		-e MERLON_REVIEW_HMAC_KEY=check-hmac --read-only --tmpfs /tmp --tmpfs /data:uid=10003 \
		merlon-review:check >/dev/null; \
	ok=1; for i in $$(seq 30); do \
		[ "$$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18100/login)" = 200 ] && ok=0 && break; \
		sleep 1; \
	done; \
	[ "$$ok" = 0 ] || docker logs merlon-review-check; \
	docker stop merlon-review-check >/dev/null; \
	exit $$ok
