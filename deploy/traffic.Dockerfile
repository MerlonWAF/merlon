# SPDX-License-Identifier: Apache-2.0
# Normal-traffic generator for the customer demo (ADR 0031). Build from the repository root.
FROM python:3.12-slim-trixie
COPY demo/traffic/traffic.py /app/traffic.py
USER nobody
EXPOSE 8082
ENTRYPOINT ["python", "/app/traffic.py"]
