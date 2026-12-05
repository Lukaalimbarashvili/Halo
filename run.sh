#!/usr/bin/env bash
# Start all Mtsveli demo services. Usage: ./run.sh [--fresh]
#   --fresh  start with an empty audit log
set -e
cd "$(dirname "$0")"

# Find a Python 3.11+ (macOS's built-in python3 is often 3.9)
PYBIN=""
for c in python3.13 python3.12 python3.11 /opt/homebrew/bin/python3 /usr/local/bin/python3 \
         /Library/Frameworks/Python.framework/Versions/Current/bin/python3 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
    PYBIN="$c"; break
  fi
done
if [ -z "$PYBIN" ]; then
  echo "Python 3.11+ not found. Install it with: brew install python@3.12  (or from python.org)"; exit 1
fi
echo "Using $PYBIN ($("$PYBIN" --version))"

if [ ! -d .venv ]; then
  echo "Creating virtual environment…"
  "$PYBIN" -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt
fi
PY=.venv/bin/python

[ -f .env ] || { cp .env.example .env; echo "Created .env – put your API key in it (LLM_PROVIDER + key) and run again."; exit 1; }
if [ "$1" == "--fresh" ]; then rm -f mtsveli/mtsveli.db; fi

./stop.sh >/dev/null 2>&1 || true
mkdir -p logs

start() { name=$1; shift; "$@" > "logs/$name.log" 2>&1 & echo $! > "logs/$name.pid"; echo "  started $name (pid $!)"; }

echo "Starting services…"
start technoshop   $PY shops/shop_server.py --data shops/technoshop/products.json --port 8101
start gadgetbazaar $PY shops/shop_server.py --data shops/gadgetbazaar/products.json --port 8102
if [ -f ../shopMarina/app.py ]; then
  start marina     $PY ../shopMarina/app.py
else
  echo "  (optional) ../shopMarina not found: running without Marina. GadgetBazaar gb-101 carries the poisoned review."
fi
start rail         $PY rail/tpay_mock.py
sleep 1
start mtsveli      $PY -m mtsveli.server
sleep 1
start agent        $PY agent/agent.py
sleep 2

echo ""
echo "Mtsveli dashboard : http://127.0.0.1:8000/"
echo "TechnoShop        : http://127.0.0.1:8101/   (ts-005 = over-limit item, 320 GEL)"
echo "GadgetBazaar      : http://127.0.0.1:8102/   (gb-101 has the poisoned review)"
[ -f ../shopMarina/app.py ] && echo "Marina (our shop) : http://127.0.0.1:8201/   (mr-01 has the poisoned review)"
echo "Agent profile     : $(grep -E '^AGENT_PROFILE=' .env | cut -d= -f2 || echo naive)  (naive = stands in for a hijacked agent)"
echo "TPay mock ledger  : http://127.0.0.1:8003/"
echo "Logs in ./logs. Stop with ./stop.sh"
command -v open >/dev/null && open http://127.0.0.1:8000/ || true
