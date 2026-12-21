"""HPKE base mode (RFC 9180): DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM.

Identical to src/core/hpke.ts. `_suite` allows the AES-128-GCM variant used by
the RFC 9180 Appendix A.1 test vectors.
"""
import struct

from .primitives import (aead_open, aead_seal, hkdf_expand, hkdf_extract, x25519, x25519_generate,
                         x25519_public_from_private)

KEM_ID, KDF_ID = 0x0020, 0x0001
_HPKE_V1 = b'HPKE-v1'


def _u16(n):
    return struct.pack('>H', n)


_SUITE_KEM = b'KEM' + _u16(KEM_ID)


def _suite_hpke(aead_id):
    return b'HPKE' + _u16(KEM_ID) + _u16(KDF_ID) + _u16(aead_id)


def _labeled_extract(suite, salt, label, ikm):
    return hkdf_extract(salt, _HPKE_V1 + suite + label + ikm)


def _labeled_expand(suite, prk, label, info, length):
    return hkdf_expand(prk, _u16(length) + _HPKE_V1 + suite + label + info, length)


def _extract_and_expand(dh, kem_context):
    prk = _labeled_extract(_SUITE_KEM, b'', b'eae_prk', dh)
    return _labeled_expand(_SUITE_KEM, prk, b'shared_secret', kem_context, 32)


def _key_schedule(shared, info, aead_id=0x0002, nk=32):
    s = _suite_hpke(aead_id)
    psk_id_hash = _labeled_extract(s, b'', b'psk_id_hash', b'')
    info_hash = _labeled_extract(s, b'', b'info_hash', info)
    ctx = b'\x00' + psk_id_hash + info_hash
    secret = _labeled_extract(s, shared, b'secret', b'')
    return _labeled_expand(s, secret, b'key', ctx, nk), _labeled_expand(s, secret, b'base_nonce', ctx, 12)


def seal_base_with_ephemeral(pk_r, info, aad, pt, sk_e):
    pk_e = x25519_public_from_private(sk_e)
    shared = _extract_and_expand(x25519(sk_e, pk_r), pk_e + bytes(pk_r))
    key, nonce = _key_schedule(shared, info)
    return pk_e, aead_seal('AES-256-GCM', key, nonce, pt, aad)


def seal_base(pk_r, info, aad, pt):
    sk_e, _ = x25519_generate()
    return seal_base_with_ephemeral(pk_r, info, aad, pt, sk_e)


def open_base(sk_r, enc, info, aad, ct):
    """Returns None if the key cannot be unwrapped."""
    try:
        dh = x25519(sk_r, enc)
    except ValueError:
        return None
    shared = _extract_and_expand(dh, bytes(enc) + x25519_public_from_private(sk_r))
    key, nonce = _key_schedule(shared, info)
    return aead_open('AES-256-GCM', key, nonce, ct, aad)
