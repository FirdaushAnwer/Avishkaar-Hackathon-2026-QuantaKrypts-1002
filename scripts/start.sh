#!/bin/sh
set -eu

PORT="${PORT:-8501}"
HOST="${HOST:-0.0.0.0}"

uvicorn target_app.main:app --host 127.0.0.1 --port 8001 &
TARGET_PID=$!

uvicorn platform_api.main:app --host 127.0.0.1 --port 8000 &
PLATFORM_PID=$!

cleanup() {
  kill "$TARGET_PID" "$PLATFORM_PID" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

python -c "
import time, httpx
for url in ('http://127.0.0.1:8001/health', 'http://127.0.0.1:8000/health'):
    for _ in range(60):
        try:
            if httpx.get(url, timeout=2.0).status_code == 200:
                break
        except Exception:
            pass
        time.sleep(1)
"

streamlit run dashboard/app.py \
  --server.address "$HOST" \
  --server.port "$PORT" \
  --server.headless true
