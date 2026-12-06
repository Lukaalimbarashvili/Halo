"""Common payment-rail interface.

Every rail (TBC TPay, Solana devnet) implements the same verbs, so Mtsveli's payment logic
(ALLOW -> pay, STEP-UP -> hold, then capture or cancel) does not depend on the rail.

    pay(...)      immediate payment
    hold(...)     reserve the amount without taking it (TBC: preAuth)
    capture(...)  take a held amount (TBC: /completion)
    cancel(...)   release a hold (TBC: /cancel before completion)
    refund(...)   give money back after a capture (TBC: /cancel with an amount)
    status(...)   the rail's own answer about a payment: the only thing Mtsveli settles on

All amounts are integers in minor units (tetri).
"""
from dataclasses import dataclass, field

# Normalised statuses. A raw status with no word here becomes UNKNOWN and is flagged, never guessed.
PENDING = "PENDING"                        # created or still processing
AUTHORIZED = "AUTHORIZED"                  # amount is held, nothing captured yet
SUCCEEDED = "SUCCEEDED"                    # captured
FAILED = "FAILED"                          # declined; nothing was charged
EXPIRED = "EXPIRED"                        # the payer never completed it
CANCELLED = "CANCELLED"                    # a hold was released; nothing was captured
PARTIALLY_REFUNDED = "PARTIALLY_REFUNDED"
REFUNDED = "REFUNDED"
UNKNOWN = "UNKNOWN"

KNOWN_STATUSES = {PENDING, AUTHORIZED, SUCCEEDED, FAILED, EXPIRED, CANCELLED, PARTIALLY_REFUNDED, REFUNDED}
ACTIVE_STATUSES = {PENDING, AUTHORIZED, SUCCEEDED, PARTIALLY_REFUNDED}   # money is in flight, held or taken
TERMINAL_STATUSES = {FAILED, EXPIRED, CANCELLED, REFUNDED}               # nothing moves out of these


@dataclass
class RailPayment:
    """What a rail says about one payment (a receipt)."""
    rail: str
    rail_ref: str                          # rail-side id: TBC payId / Solana reference
    status: str                            # normalised, see above
    raw_status: str                        # exactly as the rail reports it
    amount_tetri: int | None               # None = the rail's amount could not be read
    captured_tetri: int | None = None
    returned_tetri: int | None = None      # released + refunded, as the rail reports it
    currency: str | None = None
    reference: str | None = None           # our own key echoed by the rail (order id)
    approval_url: str | None = None        # where the payer completes the payment (TBC)
    tx: dict | None = None                 # on-chain details (Solana)
    error: str | None = None
    raw: dict = field(default_factory=dict)

    def public(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k != "raw" and v is not None}


class RailError(Exception):
    """A rail call failed. `sent` says whether the request may have reached the rail:
    a create that may have been sent is never repeated."""

    def __init__(self, message: str, *, code: str = "RAIL_ERROR", http_status: int | None = None,
                 body: dict | None = None, sent: bool = True):
        super().__init__(message)
        self.code = code
        self.http_status = http_status
        self.body = body
        self.sent = sent


class RailUnavailable(RailError):
    def __init__(self, message: str):
        super().__init__(message, code="RAIL_UNAVAILABLE", sent=False)


class NullRail:
    """Stands in for a rail that is not configured. It sends nothing and refuses to answer about
    payments (an empty receipt would be a lie the settlement could act on)."""

    supports_hold = False

    def __init__(self, name: str, reason: str):
        self.name = name
        self.reason = reason

    def available(self) -> tuple[bool, str]:
        return False, self.reason

    def info(self) -> dict:
        return {"name": self.name, "available": False, "reason": self.reason, "simulated": False, "supports": {}}

    async def _refuse(self, *_a, **_k):
        raise RailUnavailable(f"{self.name} rail is unavailable: {self.reason}")

    pay = hold = capture = cancel = refund = status = test_connection = _refuse
