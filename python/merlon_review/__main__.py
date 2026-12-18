# SPDX-License-Identifier: Apache-2.0
"""``python -m merlon_review serve`` / ``ingest`` / ``purge`` / ``export``."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

from merlon_review.app import Settings, create_app
from merlon_review.ingest import DEFAULT_STREAM, ingest, ingest_stream, purge_if_due
from merlon_review.store import Store


def _ingest_stream(store: Store, a: argparse.Namespace) -> None:
    import redis

    url = os.environ.get("MERLON_REDIS_URL")
    if not url:
        raise SystemExit("set MERLON_REDIS_URL to read the Redis stream")
    client = redis.Redis.from_url(url)
    while True:
        if a.follow and (purged := purge_if_due(store)) is not None:
            print({"purged": purged}, flush=True)
        try:
            out = ingest_stream(store, client, a.redis_stream, a.judge_url)
            if out["seen"] or not a.follow:
                print(out, flush=True)
        except redis.RedisError as e:
            if not a.follow:
                raise SystemExit(f"cannot read the stream: {e}") from e
            print(f"stream unavailable, retrying: {e}", file=sys.stderr, flush=True)
        if not a.follow:
            return
        time.sleep(a.interval)


def main() -> None:
    p = argparse.ArgumentParser(prog="merlon_review")
    p.add_argument("--db", default=os.environ.get("MERLON_REVIEW_DB", "review.db"))
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--bind", default="127.0.0.1:8100")
    s.add_argument("--insecure-cookies", action="store_true", help="allow plain HTTP (dev only)")
    i = sub.add_parser("ingest")
    i.add_argument("events", nargs="?", type=Path, help="a decision-event JSONL file")
    i.add_argument(
        "--redis-stream",
        nargs="?",
        const=DEFAULT_STREAM,
        metavar="KEY",
        help="read the proxy's Redis stream instead (URL from MERLON_REDIS_URL)",
    )
    i.add_argument("--follow", action="store_true", help="keep reading the stream")
    i.add_argument("--interval", type=float, default=5.0, help="seconds between reads")
    i.add_argument("--judge-url", default=os.environ.get("MERLON_JUDGE_URL"))
    sub.add_parser("purge")
    e = sub.add_parser("export")
    e.add_argument("out", type=Path)
    a = p.parse_args()
    if a.cmd == "serve":
        from hypercorn.asyncio import serve
        from hypercorn.config import Config

        settings = Settings(
            password=os.environ.get("MERLON_REVIEW_PASSWORD", ""),
            db_path=a.db,
            secret=os.environ.get("MERLON_REVIEW_SECRET")
            or Settings.__dataclass_fields__["secret"].default_factory(),
            redis_url=os.environ.get("MERLON_REDIS_URL"),
            https_only=not a.insecure_cookies,
            hmac_key=os.environ.get("MERLON_REVIEW_HMAC_KEY", ""),
        )
        cfg = Config()
        cfg.bind = [a.bind]
        asyncio.run(serve(create_app(settings), cfg))
        return
    store = Store(a.db)
    if a.cmd == "ingest":
        if a.redis_stream:
            _ingest_stream(store, a)
        elif a.events:
            print(ingest(store, a.events, a.judge_url))
        else:
            raise SystemExit("give an events file or --redis-stream")
    elif a.cmd == "purge":
        print(store.purge())
    else:
        key = os.environ.get("MERLON_REVIEW_HMAC_KEY", "")
        if not key:
            raise SystemExit("set MERLON_REVIEW_HMAC_KEY (rotating key for label ids)")
        print({"exported": store.export_labels(a.out, key.encode())})


if __name__ == "__main__":
    main()
