"""Sessions du portail client (exemple)."""
import hashlib


def session_id(seed: bytes) -> str:
    return hashlib.md5(seed).hexdigest()
