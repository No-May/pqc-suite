"""Fixture: aucun usage cryptographique.

Le detecteur doit rendre une liste vide. Les noms choisis ici ressemblent a des
appels crypto sans en etre : c'est ce qu'une correspondance par motif textuel
signalerait a tort.
"""

import json


class Digest:
    def sha1(self) -> str:
        return "not a hash"


def summarise(records):
    payload = {"rsa": len(records), "padding": "none", "hashes": ["a", "b"]}
    return json.dumps(payload)


def report(digest: Digest) -> str:
    # Methode d'un objet local, pas hashlib.sha1.
    return digest.sha1()
