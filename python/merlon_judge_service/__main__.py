# SPDX-License-Identifier: Apache-2.0
"""``python -m merlon_judge_service --backend llm --model DIR --port 8000``

Serves HTTP/2 (cleartext, or TLS with ``--certfile``/``--keyfile``; add ``--client-ca`` to
require client certificates, i.e. mTLS) using hypercorn, because the Rust client speaks
HTTP/2.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import ssl

from hypercorn.asyncio import serve
from hypercorn.config import Config

from merlon_judge_service.app import create_app
from merlon_judge_service.backends import load_backend


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--backend", default="stub", choices=["stub", "llm"])
    p.add_argument("--model", default=None, help="model id or path for the backend")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--max-concurrency", type=int, default=4)
    p.add_argument("--certfile")
    p.add_argument("--keyfile")
    p.add_argument("--client-ca", help="require client certificates signed by this CA (mTLS)")
    args = p.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    kwargs = {"model": args.model} if args.model else {}
    backend = load_backend(args.backend, **kwargs)
    app = create_app(backend, max_concurrency=args.max_concurrency)

    cfg = Config()
    cfg.bind = [f"{args.host}:{args.port}"]
    cfg.accesslog = None  # access logs carry no bodies, but keep the surface minimal
    if args.certfile:
        cfg.certfile, cfg.keyfile = args.certfile, args.keyfile
        if args.client_ca:
            cfg.ca_certs = args.client_ca
            cfg.verify_mode = ssl.CERT_REQUIRED
    asyncio.run(serve(app, cfg))


if __name__ == "__main__":
    main()
