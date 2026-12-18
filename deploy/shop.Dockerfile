# SPDX-License-Identifier: Apache-2.0
# The fake shop for the customer demo (ADR 0031). Build from the repository root.
FROM python:3.12-slim-trixie
COPY demo/shop/app.py /app/app.py
USER nobody
EXPOSE 8080 8081
CMD ["python", "/app/app.py"]
