"""Signature des jetons de paiement (exemple)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def sign_token(signing_key, payload: bytes) -> bytes:
    # Signing key held by an HSM; the team declares hybridisation with ML-DSA-65.
    return signing_key.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
