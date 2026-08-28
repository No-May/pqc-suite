"""Fixture: usages cryptographiques a detecter.

Ce fichier n'est pas execute. Il sert de reference au detecteur Python : chaque
appel commente doit produire le constat indique. Les appels non commentes, comme
les `hashes.SHA256()` imbriques, en produisent aussi : ils sont dans la table.
"""

import hashlib
from hashlib import sha1

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import algorithms


def fingerprint(payload: bytes) -> str:
    # SHA-1, forme qualifiee.
    return hashlib.sha1(payload).hexdigest()


def legacy_fingerprint(payload: bytes) -> str:
    # SHA-1, forme importee directement.
    return sha1(payload).hexdigest()


def checksum(payload: bytes) -> str:
    # SHA-256, conforme : constat informatif, pas de migration.
    return hashlib.sha256(payload).hexdigest()


def build_keys():
    # RSA, usage indetermine au site de generation.
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # ECDH, meme ambiguite.
    exchange_key = ec.generate_private_key(ec.SECP256R1())
    # DSA, interdit.
    legacy_key = dsa.generate_private_key(key_size=2048)
    return signing_key, exchange_key, legacy_key


def encrypt(key, payload: bytes) -> bytes:
    # OAEP : transport de cle, sans ambiguite.
    return key.public_key().encrypt(
        payload,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def sign(key, payload: bytes) -> bytes:
    # PSS : signature, sans ambiguite.
    return key.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256())), hashes.SHA256())


def negotiate():
    # DH, parametres classiques.
    return dh.generate_parameters(generator=2, key_size=2048)


def cipher(key: bytes):
    # AES : volontairement absent de la table. La taille de cle est un argument
    # d'execution, un detecteur statique ne peut pas trancher entre AES-128 et
    # AES-256. Aucun constat attendu ici.
    return algorithms.AES(key)
