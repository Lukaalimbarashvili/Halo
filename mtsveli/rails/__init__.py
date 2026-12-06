"""Payment rails behind one interface (see base.py)."""
import os

from mtsveli.rails.base import NullRail, RailError, RailPayment, RailUnavailable  # noqa: F401
from mtsveli.rails.tbc import TBCRail

DEFAULT_SANDBOX_URL = "https://api.tbcbank.ge"   # TBC documents no separate sandbox host, see rails/tbc.py


def build_rails(*, rail_key: str, callback_url: str, return_url: str) -> dict:
    """Create every rail from the environment. A rail that is not configured becomes a NullRail:
    it answers "unavailable" and sends nothing, so switching a real rail on is configuration only."""
    rails: dict = {}

    mode = (os.getenv("TBC_MODE") or "mock").strip().lower()
    if mode == "mock":
        rails["tbc"] = TBCRail(mode="mock", base_url=os.getenv("TBC_MOCK_URL") or None, callback_url=callback_url,
                               return_url=return_url, mtsveli_key=rail_key, timeout=_float("TBC_TIMEOUT_S", 10))
    elif mode == "sandbox":
        rails["tbc"] = TBCRail(mode="sandbox", base_url=os.getenv("TBC_BASE_URL") or DEFAULT_SANDBOX_URL,
                               api_key=os.getenv("TBC_API_KEY") or None, client_id=os.getenv("TBC_CLIENT_ID") or None,
                               client_secret=os.getenv("TBC_CLIENT_SECRET") or None, callback_url=callback_url,
                               return_url=return_url, timeout=_float("TBC_TIMEOUT_S", 10),
                               real_api_ok=(os.getenv("TBC_REAL_API_OK") or "").strip().lower() == "yes")
    else:
        rails["tbc"] = NullRail("tbc", f"TBC_MODE must be mock or sandbox; got {mode!r}")

    try:
        from mtsveli.rails.solana import SolanaRail
        rails["solana"] = SolanaRail()
    except ImportError as e:                      # the solana / solders packages are optional
        rails["solana"] = NullRail("solana", f"Solana packages are not installed ({e.name})")
    except Exception as e:                        # e.g. a mainnet RPC URL, which is refused
        rails["solana"] = NullRail("solana", str(e))
    return rails


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name) or default)
    except ValueError:
        return default
