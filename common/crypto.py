"""Small signing helpers shared by Mtsveli and the TPay mock.

HMAC-SHA256 over canonical JSON. This imitates AP2 verifiable credentials
without heavy crypto. Keys live in ./secrets and are never given to the agent.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRETS_DIR = ROOT / "secrets"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(obj) -> str:
    if isinstance(obj, (bytes, bytearray)):
        return hashlib.sha256(obj).hexdigest()
    if isinstance(obj, str):
        return hashlib.sha256(obj.encode()).hexdigest()
    return hashlib.sha256(canonical(obj)).hexdigest()


def hmac_hex(key: str, data) -> str:
    raw = data if isinstance(data, (bytes, bytearray)) else (data.encode() if isinstance(data, str) else canonical(data))
    return hmac.new(key.encode(), raw, hashlib.sha256).hexdigest()


def verify_hmac(key: str, data, signature: str | None) -> bool:
    return hmac.compare_digest(hmac_hex(key, data), signature or "")


def load_key(name: str) -> str:
    """Load (or create on first use) a secret key from ./secrets/<name>.key."""
    SECRETS_DIR.mkdir(exist_ok=True)
    path = SECRETS_DIR / f"{name}.key"
    if not path.exists():
        path.write_text(secrets.token_hex(32))
        os.chmod(path, 0o600)
    return path.read_text().strip()


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(5)}"


def now() -> float:
    return time.time()
