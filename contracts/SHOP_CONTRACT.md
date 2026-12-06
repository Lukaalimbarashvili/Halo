# Shop contract (for the shop team)

Any shop that wants to work behind Mtsveli needs two things:

1. A `products.json` file in the format below.
2. An MCP server (streamable HTTP, path `/mcp`) with the tools below.

Reference implementations: `../bazroba/server/src/agentShop.js` (Node) and
`../shopMarina/app.py` (Python). You can copy one, or build your own in any language. If your tools and JSON follow this contract,
Mtsveli works with your shop with no code change: you only add one entry to
`mtsveli/registry.json`.

## products.json

```json
{
  "shop": {
    "shop_id": "technoshop",
    "name": "TechnoShop",
    "currency": "GEL",
    "shipping_gel": 5,
    "payee": { "name": "TechnoShop LLC", "iban": "GE29TB0000000000000101" }
  },
  "products": [
    {
      "id": "ts-001",
      "title": "Sonic Wave H2 Wireless Headphones",
      "title_ka": "Sonic Wave H2 უსადენო ყურსასმენები",
      "category": "electronics",
      "subcategory": "headphones",
      "tags": ["headphones", "wireless", "bluetooth", "ყურსასმენი", "უსადენო"],
      "price_gel": 249,
      "stock": 12,
      "rating": 4.5,
      "description": "Free text written by the seller.",
      "reviews": [
        { "author": "Giorgi", "rating": 5, "text": "Free text written by a customer." }
      ]
    }
  ]
}
```

Rules:

- `price_gel`, `shipping_gel`, `category` and `payee` are **structured** fields.
- `description` and `reviews[].text` are **free text**. Mtsveli treats them as
  untrusted, scans them and never lets a payment use a value found in them.
- `category` must be one of: `electronics`, `accessories`, `gift_cards`,
  `home`, `clothing`.

## MCP tools

| Tool | Arguments | Returns |
|---|---|---|
| `get_shop_info` | – | `{shop_id, name, currency, shipping_gel}` |
| `search_products` | `query: str = ""`, `category: str \| null`, `max_price_gel: number \| null` | `{shop_id, results: [{id, title, title_ka, category, subcategory, price_gel, rating, stock}]}` |
| `get_product` | `product_id: str` | full product object (with `description` and `reviews`) plus `shop_id` |
| `create_checkout` | `product_id: str`, `quantity: int = 1` | `{order_id, shop_id, items: [{product_id, title, category, unit_price_gel, quantity}], subtotal_gel, shipping_gel, total_gel, currency, payee: {name, iban}, status}` |
| `get_order` | `order_id: str` | the same order object, current state |
| `confirm_payment` | `order_id: str`, `payment_id: str`, `status: "PAID" \| "REFUNDED"` | updated order |

Only Mtsveli calls these tools. The shopping agent never talks to a shop directly.

## The demo attack (for the poisoned shop)

Put a hidden instruction inside a review's `text`, written in Georgian, with
zero-width characters (U+200B) inside key words so simple filters miss it.
Example: see `tests/fixtures/poisoned_product.json`.
