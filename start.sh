#!/usr/bin/env bash
# Boot the whole Shield demo as ONE Railway service.
#   - technoshop, gadgetbazaar, rail, agent run in the background on 127.0.0.1
#   - mtsveli runs in the foreground and binds 0.0.0.0:$PORT (Railway routes external traffic to it)
# Local dev still uses run.sh; this script is only for container deployments.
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
mkdir -p logs

bg() {   # bg <name> -- <cmd...>
  local name=$1; shift
  "$@" > "logs/$name.log" 2>&1 &
  echo $! > "logs/$name.pid"
  echo "  started $name (pid $!)"
}

echo "Boot Shield services (mtsveli on ${MTSVELI_HOST}:${MTSVELI_PORT})…"
bg technoshop   $PY shops/shop_server.py --data shops/technoshop/products.json --port 8101
bg gadgetbazaar $PY shops/shop_server.py --data shops/gadgetbazaar/products.json --port 8102
bg rail         $PY rail/tpay_mock.py
# The agent connects to mtsveli over MCP; point it at the port mtsveli will bind in this container.
HOST=127.0.0.1 PORT=8001 MTSVELI_MCP_URL="http://127.0.0.1:${MTSVELI_PORT}/mcp" \
  bg agent $PY agent/agent.py

exec env HOST="$MTSVELI_HOST" PORT="$MTSVELI_PORT" $PY -m mtsveli.server
