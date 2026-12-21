"""Cryptographic primitives (SRS §11.1), matching src/core/primitives.ts.

Raw 32-byte keys everywhere: Ed25519 private key = seed, X25519 private key = scalar bytes.
"""
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

_RAW = serialization.Encoding.Raw
_PUB = serialization.PublicFormat.Raw
_PRIV = serialization.PrivateFormat.Raw
_NOENC = serialization.NoEncryption()

AEAD_TAG_LEN = 16
AEAD_NONCE_LEN = 12


def random_bytes(n):
    return os.urandom(n)


def ed25519_generate():
    k = Ed25519PrivateKey.generate()
    return k.private_bytes(_RAW, _PRIV, _NOENC), k.public_key().public_bytes(_RAW, _PUB)


def ed25519_public_from_private(priv):
    return Ed25519PrivateKey.from_private_bytes(bytes(priv)).public_key().public_bytes(_RAW, _PUB)


def ed25519_sign(priv, msg):
    return Ed25519PrivateKey.from_private_bytes(bytes(priv)).sign(bytes(msg))


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(pub)).verify(bytes(sig), bytes(msg))
        return True
    except (InvalidSignature, ValueError):
        return False


def x25519_generate():
    k = X25519PrivateKey.generate()
    return k.private_bytes(_RAW, _PRIV, _NOENC), k.public_key().public_bytes(_RAW, _PUB)


def x25519_public_from_private(priv):
    return X25519PrivateKey.from_private_bytes(bytes(priv)).public_key().public_bytes(_RAW, _PUB)


def x25519(priv, pub):
    shared = X25519PrivateKey.from_private_bytes(bytes(priv)).exchange(X25519PublicKey.from_public_bytes(bytes(pub)))
    if shared == bytes(32):
        raise ValueError('X25519: low-order public key')
    return shared


def sha256(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hmac_sha256(key, *parts):
    h = hmac.new(bytes(key), digestmod=hashlib.sha256)
    for p in parts:
        h.update(p)
    return h.digest()


def hkdf_extract(salt, ikm):
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk, info, length):
    if length > 255 * 32:
        raise ValueError('HKDF: length too large')
    out, t, i = b'', b'', 1
    while len(out) < length:
        t = hmac_sha256(prk, t, info, bytes([i]))
        out += t
        i += 1
    return out[:length]


def hkdf(ikm, salt, info, length):
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def _aead(alg, key):
    if alg == 'AES-256-GCM':
        if len(key) != 32:
            raise ValueError('AES-256-GCM needs a 32-byte key')
        return AESGCM(bytes(key))
    if alg == 'ChaCha20-Poly1305':
        return ChaCha20Poly1305(bytes(key))
    raise ValueError('unknown AEAD %s' % alg)


def aead_seal(alg, key, nonce, plaintext, aad):
    return _aead(alg, key).encrypt(bytes(nonce), bytes(plaintext), bytes(aad))


def aead_open(alg, key, nonce, sealed, aad):
    """Returns None on authentication failure, like the TypeScript aeadOpen."""
    if len(sealed) < AEAD_TAG_LEN:
        return None
    try:
        return _aead(alg, key).decrypt(bytes(nonce), bytes(sealed), bytes(aad))
    except InvalidTag:
        return None


def constant_time_equal(a, b):
    return hmac.compare_digest(bytes(a), bytes(b))


def wipe(*bufs):
    """Best effort: zero bytearrays. Python bytes are immutable, so prefer bytearray for secrets."""
    for b in bufs:
        if isinstance(b, bytearray):
            for i in range(len(b)):
                b[i] = 0
