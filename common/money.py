"""Money helpers. Amounts are compared as integers in minor units (tetri), never as floats or text.

GEL has 2 decimal places (ISO 4217), so 1 GEL = 100 tetri. The demo token GELT on Solana devnet
also has 2 decimals, so 1 GELT = 100 base units.
"""
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

MINOR_UNITS = {"GEL": 2, "GELT": 2}


def to_tetri(value, *, exact: bool = False) -> int:
    """GEL amount (number or numeric string) -> integer tetri.

    Raises ValueError when the value cannot be read as money. With exact=True a value with more
    than two decimal places is refused instead of rounded (used for receipts from a rail).
    """
    if value is None or isinstance(value, bool):
        raise ValueError(f"not an amount: {value!r}")
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError(f"not an amount: {value!r}") from None
    if not d.is_finite():
        raise ValueError(f"not an amount: {value!r}")
    scaled = d * 100
    tetri = scaled.quantize(Decimal(1), rounding=ROUND_HALF_UP)
    if exact and tetri != scaled:
        raise ValueError(f"more than two decimal places: {value!r}")
    return int(tetri)


def from_tetri(tetri: int) -> float:
    """Integer tetri -> GEL as a number for JSON (two decimal places at most)."""
    return int(tetri) / 100


def read_tetri(value) -> int | None:
    """Like to_tetri(exact=True), but returns None when the value cannot be read.
    The caller must treat None as a mismatch: "could not check" never means "it was fine"."""
    try:
        return to_tetri(value, exact=True)
    except ValueError:
        return None
