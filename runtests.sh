#!/usr/bin/env bash
# 在拋棄式容器裡跑 pytest（WSL 沒有 python3-venv，不想動系統套件）。
# --network host：容器直接連 WSL 的 127.0.0.1 上的 lab server。
# --dist loadfile：不同題平行跑，同一個檔案內維持順序（部分測試的順序有意義，見 conftest.py）。
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
log="$(mktemp)"; trap 'rm -f "$log"' EXIT
docker build --network host -q -t mcplab-tests -f - "$HERE" >"$log" 2>&1 <<'DOCKER' || { cat "$log" >&2; exit 1; }
FROM python:3.12-slim
COPY requirements-test.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements-test.txt
WORKDIR /work
DOCKER
docker run --rm --network host -e LAB_STRICT="${LAB_STRICT:-0}" -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$HERE:/work" -v mcplab-outbox:/outbox:ro mcplab-tests \
  pytest tests -p no:cacheprovider -n "${TEST_JOBS:-5}" --dist loadfile "$@"
