# SPDX-License-Identifier: Apache-2.0
#
# The review UI (python -m merlon_review serve): labelling queue, false-positive lookup and the
# allowlist. Build from the repository root:
#   docker build -f deploy/review.Dockerfile -t merlon-review .
# Needs MERLON_REVIEW_PASSWORD, MERLON_REVIEW_SECRET and MERLON_REVIEW_HMAC_KEY at run time, and
# a volume at /data for the SQLite database. Cookies are HTTPS-only: run it behind TLS.
FROM python:3.12-slim-trixie
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
WORKDIR /app
COPY python/pyproject.toml python/uv.lock python/README* ./
COPY python/merlon_review ./merlon_review
RUN uv sync --frozen --no-dev --no-install-project
RUN useradd --system --uid 10003 --no-create-home review && mkdir /data && chown review /data
USER review
ENV MERLON_REVIEW_DB=/data/review.db
VOLUME /data
EXPOSE 8100
ENTRYPOINT ["/app/.venv/bin/python", "-m", "merlon_review"]
CMD ["serve", "--bind", "0.0.0.0:8100"]
