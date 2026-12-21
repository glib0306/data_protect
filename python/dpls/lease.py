"""Site licence leases: the workstation side (same formats as src/core/lease.ts).

A lease is signed by the site licence server's device key and carries the
server's issuer-signed .perm. It is trusted only if that .perm verifies for
the device id derived from the keys that signed the lease, and the lease
names this workstation and has not expired. Data keys are HPKE-wrapped to
this workstation, so plain HTTP on the LAN is enough.
"""
import time

from .cose import CTY_LEASE, parse_sign1, sign1, verify_sign1
from .errors import DplsErrorCode, fail
from .hpke import open_base
from .license import derive_device_id, verify_permission
from .primitives import random_bytes
from .trust import key_id

CTY_LEASE_REQ = 'application/dpls-lease-req+cbor'
SAFE_MAX = 2 ** 53 - 1


def _safe_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and -SAFE_MAX <= v <= SAFE_MAX


def create_lease_request(dev, action, product_id, product_version, user=None, units=None, now=None):
    if action not in ('acquire', 'release', 'usage'):
        raise ValueError('action must be acquire, release or usage')
    r = {
        'v': 1, 'action': action, 'deviceId': dev.device_id, 'signPublic': dev.sign_public, 'kxPublic': dev.kx_public,
        'productId': product_id, 'productVersion': product_version,
        'createdAt': int(time.time()) if now is None else now, 'nonce': random_bytes(16),
    }
    if user:
        r['user'] = user
    if units is not None:
        r['units'] = units
    return sign1(CTY_LEASE_REQ, r, key_id(dev.sign_public), dev.sign_private)


def _lease_info(lease_id, k, client_device_id):
    return ('dpls-lease-v1\0%s\0%s\0%s\0%s' % (lease_id, k['keyId'], k['assetId'], client_device_id)).encode('utf-8')


class VerifiedLease(object):
    def __init__(self, lease, permission, perm_bytes, rev_bytes):
        self.lease, self.permission, self.perm_bytes, self.rev_bytes = lease, permission, perm_bytes, rev_bytes


def verify_lease(data, trust, product_id, product_version, client_device_id, revocations=None, now=None):
    now = int(time.time()) if now is None else now
    msg = parse_sign1(data, CTY_LEASE)
    perm = msg.unprotected.get('dpls.perm')
    srv = msg.unprotected.get('dpls.server')
    rev = msg.unprotected.get('dpls.rev')
    if not isinstance(perm, bytes) or not isinstance(srv, list) or len(srv) != 2 or not all(isinstance(x, bytes) for x in srv):
        fail(DplsErrorCode.LEASE_INVALID, 'lease does not carry the server licence and keys')
    sign_public, kx_public = srv
    if key_id(sign_public) != msg.kid:
        fail(DplsErrorCode.LEASE_INVALID, 'lease kid does not match the server key')
    verify_sign1(msg, sign_public)
    l = msg.payload
    if (not isinstance(l, dict) or l.get('v') != 1 or not isinstance(l.get('leaseId'), str) or not isinstance(l.get('keys'), list)
            or not _safe_int(l.get('expiresAt')) or not _safe_int(l.get('issuedAt'))):
        fail(DplsErrorCode.LEASE_INVALID, 'malformed lease')
    server_device_id = derive_device_id(sign_public, kx_public)
    if l.get('serverDeviceId') != server_device_id:
        fail(DplsErrorCode.LEASE_INVALID, 'lease server id does not match its keys')
    permission = verify_permission(perm, trust, product_id, product_version, server_device_id, now, revocations)
    p = permission.payload
    if p['licenseType'] not in ('network', 'concurrent') or p.get('seats') is None:
        fail(DplsErrorCode.LEASE_INVALID, 'a %s licence without a seat count cannot be shared over the network' % p['licenseType'])
    if l.get('licenseId') != p['licenseId'] or l.get('productId') != p['productId']:
        fail(DplsErrorCode.LEASE_INVALID, 'lease does not match the server licence')
    if l.get('clientDeviceId') != client_device_id:
        fail(DplsErrorCode.LEASE_INVALID, 'lease was issued to another workstation')
    if l['issuedAt'] > now + 300:
        fail(DplsErrorCode.CLOCK_ROLLBACK, 'lease issued in the future: check the clocks')
    if now >= l['expiresAt']:
        fail(DplsErrorCode.LEASE_INVALID, 'lease has expired')
    if not _safe_int(l.get('seatsInUse')) or l['seatsInUse'] > p['seats']:
        fail(DplsErrorCode.LEASE_INVALID, 'server reports more seats in use than licensed')
    return VerifiedLease(l, permission, perm, rev if isinstance(rev, bytes) else None)


def unwrap_lease_key(lease, device_id, kx_private, dek_id):
    k = next((x for x in lease['keys'] if isinstance(x, dict) and x.get('keyId') == dek_id), None)
    if k is None:
        fail(DplsErrorCode.PERMISSION_DENIED, 'lease grants no key %s' % dek_id)
    dek = open_base(kx_private, k['enc'], _lease_info(lease['leaseId'], k, device_id), b'', k['ct'])
    if dek is None or len(dek) != 32:
        fail(DplsErrorCode.DECRYPTION_FAILED, 'could not unwrap the leased key')
    return dek
