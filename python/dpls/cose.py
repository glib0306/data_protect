"""Untagged COSE_Sign1 with EdDSA (RFC 9052), identical to src/core/cose.ts."""
from . import cbor
from .errors import DplsErrorCode, fail
from .primitives import ed25519_sign, ed25519_verify

ALG_EDDSA = -8
H_ALG, H_CTY, H_KID = 1, 3, 4

CTY_PERM = 'application/dpls-perm+cbor'
CTY_REQ = 'application/dpls-req+cbor'
CTY_REV = 'application/dpls-rev+cbor'
CTY_CERT = 'application/dpls-cert+cbor'
CTY_MANIFEST = 'application/dpls-manifest+cbor'
CTY_AUDIT = 'application/dpls-audit-checkpoint+cbor'
CTY_DKIT = 'application/dpls-dkit+cbor'
CTY_SALES = 'application/dpls-sales+cbor'
CTY_LEASE = 'application/dpls-lease+cbor'


class Sign1(object):
    __slots__ = ('kid', 'cty', 'payload', 'payload_bytes', 'unprotected', 'protected_bytes', 'signature')

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


def _sig_structure(protected_bytes, payload, external_aad):
    return cbor.encode(['Signature1', protected_bytes, external_aad, payload])


def sign1(cty, payload, kid, signing_key, unprotected=None, external_aad=b''):
    prot = cbor.encode({H_ALG: ALG_EDDSA, H_CTY: cty, H_KID: bytes(kid)})
    payload_bytes = cbor.encode(payload)
    sig = ed25519_sign(signing_key, _sig_structure(prot, payload_bytes, external_aad))
    return cbor.encode([prot, unprotected or {}, payload_bytes, sig])


def parse_sign1(data, expected_cty):
    try:
        arr = cbor.decode(data)
    except (ValueError, TypeError) as e:
        fail(DplsErrorCode.FORMAT_INVALID, 'not deterministic CBOR: %s' % e)
    if not isinstance(arr, list) or len(arr) != 4:
        fail(DplsErrorCode.FORMAT_INVALID, 'not a COSE_Sign1 structure')
    prot, unprot, payload_bytes, sig = arr
    if not (isinstance(prot, bytes) and isinstance(payload_bytes, bytes) and isinstance(sig, bytes)):
        fail(DplsErrorCode.FORMAT_INVALID, 'COSE_Sign1 field types')
    if not isinstance(unprot, dict) or any(not isinstance(k, str) for k in unprot):
        fail(DplsErrorCode.FORMAT_INVALID, 'unprotected header must be a text-keyed map')
    try:
        ph = cbor.decode(prot)
    except ValueError:
        fail(DplsErrorCode.FORMAT_INVALID, 'protected header')
    # TypeScript decodes an int-keyed map to Map; a text-only map would not match. Mirror that.
    if not isinstance(ph, dict) or len(ph) != 3 or all(isinstance(k, str) for k in ph):
        fail(DplsErrorCode.FORMAT_INVALID, 'protected header contents')
    if ph.get(H_ALG) != ALG_EDDSA or isinstance(ph.get(H_ALG), bool):
        fail(DplsErrorCode.FORMAT_INVALID, 'unsupported COSE algorithm')
    cty = ph.get(H_CTY)
    if cty != expected_cty:
        fail(DplsErrorCode.FORMAT_INVALID, 'content type %s where %s expected' % (cty, expected_cty))
    kid = ph.get(H_KID)
    if not isinstance(kid, bytes):
        fail(DplsErrorCode.FORMAT_INVALID, 'missing kid')
    try:
        payload = cbor.decode(payload_bytes)
    except ValueError as e:
        fail(DplsErrorCode.FORMAT_INVALID, 'payload: %s' % e)
    return Sign1(kid=kid, cty=cty, payload=payload, payload_bytes=payload_bytes, unprotected=unprot,
                 protected_bytes=prot, signature=sig)


def verify_sign1(msg, public_key, external_aad=b''):
    if not ed25519_verify(public_key, _sig_structure(msg.protected_bytes, msg.payload_bytes, external_aad), msg.signature):
        fail(DplsErrorCode.SIGNATURE_INVALID, 'signature verification failed')
