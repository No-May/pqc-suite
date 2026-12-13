import hashlib
import jwt
import oqs
from Crypto.PublicKey import RSA
from Crypto.Cipher import DES3
from cryptography.hazmat.primitives.asymmetric import rsa, x25519

hashlib.md5(b"x")
rsa.generate_private_key(public_exponent=65537, key_size=1024)
rsa.generate_private_key(public_exponent=65537, key_size=bits)
x25519.X25519PrivateKey.generate()
RSA.generate(3072)
DES3.new(k, DES3.MODE_CBC)
jwt.encode({}, "k", algorithm="RS256")
jwt.encode({}, "k", algorithm="HS256")
jwt.encode({}, "k", algorithm=alg)
oqs.KeyEncapsulation("Kyber768")
oqs.Signature("ML-DSA-87")
