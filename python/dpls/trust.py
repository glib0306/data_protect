"""Issuer certificates and the trust chain (SRS §11.2), identical to src/core/trust.ts."""
from .cbor import is_int
from .cose import CTY_CERT, parse_sign1, sign1, verify_sign1
from .errors import DplsErrorCode, fail
from .primitives import sha256


def key_id(public_key):
    """First 16 bytes of SHA-256('dpls-kid-v1' || raw public key) (FR-067)."""
    return sha256(b'dpls-kid-v1', bytes(public_key))[:16]


class TrustAnchor(object):
    def __init__(self, name, public_key):
        self.name = name
        self.public_key = bytes(public_key)


class TrustStore(object):
    def __init__(self, anchors, revoked_key_ids=None):
        self.anchors = list(anchors)
        self.revoked_key_ids = set(revoked_key_ids or ())


def issue_certificate(cert, root_private_key, root_public_key):
    return sign1(CTY_CERT, cert, key_id(root_public_key), root_private_key)


def verify_certificate(cert_bytes, trust, usage, at):
    msg = parse_sign1(cert_bytes, CTY_CERT)
    anchor = next((a for a in trust.anchors if key_id(a.public_key) == msg.kid), None)
    if anchor is None:
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'certificate not signed by a trusted root')
    verify_sign1(msg, anchor.public_key)
    c = msg.payload
    if (not isinstance(c, dict) or c.get('v') != 1 or not isinstance(c.get('issuerId'), str)
            or not isinstance(c.get('publicKey'), bytes) or len(c['publicKey']) != 32
            or not isinstance(c.get('usages'), list) or not is_int(c.get('notBefore')) or not is_int(c.get('notAfter'))):
        fail(DplsErrorCode.FORMAT_INVALID, 'malformed certificate')
    if usage not in c['usages']:
        fail(DplsErrorCode.ISSUER_UNTRUSTED, "certificate not authorised for '%s'" % usage)
    if at < c['notBefore'] or at > c['notAfter']:
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuer certificate outside its validity period')
    if key_id(c['publicKey']).hex() in trust.revoked_key_ids:
        fail(DplsErrorCode.KEY_REVOKED, 'issuer key %s has been revoked' % c['issuerId'])
    return c
