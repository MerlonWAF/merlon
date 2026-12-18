# SPDX-License-Identifier: Apache-2.0
# Toy upstream for development and end-to-end tests. Build from the repository root.
FROM python:3.12-slim-trixie
COPY tests/e2e/toyapp/app.py /app/app.py
USER nobody
EXPOSE 8080
CMD ["python", "/app/app.py"]
