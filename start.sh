#!/usr/bin/env bash
# Boot the whole Shield demo as ONE Railway service.
#   - technoshop, gadgetbazaar, rail, agent run in the background on 127.0.0.1
#   - mtsveli runs in the foreground and binds 0.0.0.0:$PORT (Railway routes external traffic to it)
# All background services stream to the container's stdout with a [name] prefix so Railway's
# Deploy Logs are populated.
set -e
cd "$(dirname "$0")"

# Build .env from environment variables when it is missing (Railway injects them).
if [ ! -f .env ]; then
  cat > .env <<EOF
LLM_PROVIDER=${LLM_PROVIDER:-anthropic}
ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-}
OPENAI_API_KEY=${OPENAI_API_KEY:-}
AGENT_MODEL=${AGENT_MODEL:-}
CLASSIFIER_MODEL=${CLASSIFIER_MODEL:-}
CLASSIFIER_ENABLED=${CLASSIFIER_ENABLED:-1}
AGENT_PROFILE=${AGENT_PROFILE:-naive}
EOF
fi

PY=${PYTHON:-python}
MTSVELI_HOST=${HOST:-0.0.0.0}
MTSVELI_PORT=${PORT:-8000}

provider="${LLM_PROVIDER:-anthropic}"
yesno() { if [ -n "${!1}" ]; then echo yes; else echo no; fi; }
echo "[boot] LLM_PROVIDER=${provider}"
echo "[boot] ANTHROPIC_API_KEY set: $(yesno ANTHROPIC_API_KEY)"
echo "[boot] OPENAI_API_KEY set: $(yesno OPENAI_API_KEY)"

bg() {   # bg <name> -- <cmd...>
  local name=$1; shift
  ( "$@" 2>&1 | sed -u "s/^/[$name] /" ) &
  echo "[boot] started $name (pid $!)"
}

wait_http() {   # wait_http <name> <url>
  local name=$1 url=$2
  for _ in $(seq 1 60); do
    if "$PY" -c "import sys,urllib.request,urllib.error
try:
  urllib.request.urlopen('$url', timeout=1)
except urllib.error.HTTPError:
  pass
except Exception:
  sys.exit(1)" >/dev/null 2>&1; then
      echo "[boot] $name ready ($url)"
      return 0
    fi
    sleep 0.5
  done
  echo "[boot] $name FAILED to become ready at $url"
  return 1
}

echo "[boot] Shield services (mtsveli on ${MTSVELI_HOST}:${MTSVELI_PORT})…"
bg technoshop   "$PY" -u shops/shop_server.py --data shops/technoshop/products.json --port 8101
bg gadgetbazaar "$PY" -u shops/shop_server.py --data shops/gadgetbazaar/products.json --port 8102
bg rail         "$PY" -u rail/tpay_mock.py
# The agent connects to mtsveli over MCP; point it at the port mtsveli will bind in this container.
HOST=127.0.0.1 PORT=8001 MTSVELI_MCP_URL="http://127.0.0.1:${MTSVELI_PORT}/mcp" \
  bg agent "$PY" -u agent/agent.py

# Wait for background services before starting mtsveli in the foreground.
failed=0
wait_http agent        http://127.0.0.1:8001/health || failed=1
wait_http rail         http://127.0.0.1:8003/      || failed=1
wait_http technoshop   http://127.0.0.1:8101/      || failed=1
wait_http gadgetbazaar http://127.0.0.1:8102/      || failed=1
if [ "$failed" = "1" ]; then
  echo "[boot] one or more background services did not come up; starting mtsveli anyway"
fi

echo "[boot] starting mtsveli on ${MTSVELI_HOST}:${MTSVELI_PORT}"
exec env HOST="$MTSVELI_HOST" PORT="$MTSVELI_PORT" "$PY" -u -m mtsveli.server
