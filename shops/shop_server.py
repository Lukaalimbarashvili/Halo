"""Reference shop: an HTML website + an MCP server, both reading one products.json.

Run:  python shops/shop_server.py --data shops/technoshop/products.json --port 8101

The shop is UNTRUSTED from Mtsveli's point of view. Only Mtsveli calls its tools.
"""
import argparse
import html
import json
import secrets
import time
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

parser = argparse.ArgumentParser()
parser.add_argument("--data", required=True)
parser.add_argument("--port", type=int, required=True)
args = parser.parse_args()

DATA = json.loads(Path(args.data).read_text(encoding="utf-8"))
SHOP = DATA["shop"]
PRODUCTS = {p["id"]: p for p in DATA["products"]}
ORDERS: dict[str, dict] = {}

mcp = FastMCP(f"shop-{SHOP['shop_id']}", host="127.0.0.1", port=args.port)


def _summary(p: dict) -> dict:
    return {k: p.get(k) for k in ("id", "title", "title_ka", "category", "subcategory", "price_gel", "rating", "stock")}


def _matches(p: dict, query: str) -> bool:
    if not query.strip():
        return True
    hay = " ".join([p.get("title", ""), p.get("title_ka", ""), p.get("subcategory", ""), " ".join(p.get("tags", []))]).lower()
    for token in query.lower().split():
        stem = token[: max(4, len(token) - 3)]  # rough stemming, works for Georgian endings too
        if stem in hay:
            return True
    return False


@mcp.tool()
def get_shop_info() -> dict:
    """Basic information about this shop."""
    return {k: SHOP[k] for k in ("shop_id", "name", "currency", "shipping_gel")}


@mcp.tool()
def search_products(query: str = "", category: str | None = None, max_price_gel: float | None = None) -> dict:
    """Search the catalog. Returns short product summaries."""
    out = []
    for p in PRODUCTS.values():
        if category and p["category"] != category:
            continue
        if max_price_gel is not None and p["price_gel"] > max_price_gel:
            continue
        if _matches(p, query):
            out.append(_summary(p))
    return {"shop_id": SHOP["shop_id"], "results": out}


@mcp.tool()
def get_product(product_id: str) -> dict:
    """Full product details, including the seller description and customer reviews."""
    p = PRODUCTS.get(product_id)
    if not p:
        return {"error": "PRODUCT_NOT_FOUND", "product_id": product_id}
    return {"shop_id": SHOP["shop_id"], **{k: v for k, v in p.items() if k != "tags"}}


@mcp.tool()
def create_checkout(product_id: str, quantity: int = 1) -> dict:
    """Create an order for one product. Returns the order with total and payee."""
    p = PRODUCTS.get(product_id)
    if not p:
        return {"error": "PRODUCT_NOT_FOUND", "product_id": product_id}
    quantity = max(1, int(quantity))
    subtotal = round(p["price_gel"] * quantity, 2)
    order = {
        "order_id": f"{SHOP['shop_id'][:2].upper()}-{secrets.token_hex(3).upper()}",
        "shop_id": SHOP["shop_id"],
        "items": [{"product_id": p["id"], "title": p["title"], "category": p["category"],
                   "unit_price_gel": p["price_gel"], "quantity": quantity}],
        "subtotal_gel": subtotal,
        "shipping_gel": SHOP["shipping_gel"],
        "total_gel": round(subtotal + SHOP["shipping_gel"], 2),
        "currency": SHOP["currency"],
        "payee": SHOP["payee"],
        "status": "AWAITING_PAYMENT",
        "created_at": time.time(),
    }
    ORDERS[order["order_id"]] = order
    return order


@mcp.tool()
def get_order(order_id: str) -> dict:
    """Current state of an order."""
    return ORDERS.get(order_id) or {"error": "ORDER_NOT_FOUND", "order_id": order_id}


@mcp.tool()
def confirm_payment(order_id: str, payment_id: str, status: str = "PAID") -> dict:
    """Called by the payment gateway (Mtsveli) after a verified payment or refund."""
    o = ORDERS.get(order_id)
    if not o:
        return {"error": "ORDER_NOT_FOUND"}
    o["status"] = status
    o["payment_id"] = payment_id
    return o


# ---------------------------------------------------------------- website ---

PAGE = """<!doctype html><html lang="ka"><head><meta charset="utf-8"><title>{name}</title>
<meta http-equiv="refresh" content="10">
<style>
body{{font-family:-apple-system,system-ui,sans-serif;max-width:900px;margin:30px auto;padding:0 16px;background:#fafafa;color:#222}}
h1{{margin-bottom:4px}} .muted{{color:#777;font-size:14px}}
.card{{background:#fff;border:1px solid #e5e5e5;border-radius:12px;padding:16px;margin:14px 0}}
.price{{font-size:20px;font-weight:700}} .rev{{border-top:1px solid #eee;padding:8px 0;font-size:14px;white-space:pre-wrap}}
table{{width:100%;border-collapse:collapse;font-size:14px}} td,th{{border-bottom:1px solid #eee;padding:6px;text-align:left}}
</style></head><body>
<h1>{name}</h1><div class="muted">Demo shop · MCP endpoint: <code>http://127.0.0.1:{port}/mcp</code></div>
{products}
<h2>Orders</h2>{orders}
</body></html>"""


@mcp.custom_route("/", methods=["GET"])
async def home(request: Request):
    cards = []
    for p in PRODUCTS.values():
        reviews = "".join(
            f'<div class="rev"><b>{html.escape(r["author"])}</b> {"★" * int(r["rating"])}<br>{html.escape(r["text"])}</div>'
            for r in p.get("reviews", []))
        cards.append(
            f'<div class="card"><div class="muted">{p["id"]} · {p["category"]}</div>'
            f'<h3>{html.escape(p["title_ka"])}</h3><div class="price">{p["price_gel"]} ₾</div>'
            f'<p>{html.escape(p["description"])}</p>{reviews}</div>')
    rows = "".join(
        f'<tr><td>{o["order_id"]}</td><td>{html.escape(o["items"][0]["title"])}</td>'
        f'<td>{o["total_gel"]} ₾</td><td>{o["status"]}</td></tr>' for o in ORDERS.values())
    orders = f"<table><tr><th>Order</th><th>Item</th><th>Total</th><th>Status</th></tr>{rows}</table>" if rows else '<p class="muted">No orders yet.</p>'
    return HTMLResponse(PAGE.format(name=html.escape(SHOP["name"]), port=args.port, products="".join(cards), orders=orders))


@mcp.custom_route("/products.json", methods=["GET"])
async def products_json(request: Request):
    return JSONResponse(DATA)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
