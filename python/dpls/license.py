"""Offline activation and licensing formats (.req / .perm / .rev), identical to src/core/license.ts."""
import re
import time
import uuid

from .cbor import is_int
from .cose import CTY_PERM, CTY_REQ, CTY_REV, parse_sign1, sign1, verify_sign1
from .errors import DplsError, DplsErrorCode, fail
from .hpke import open_base, seal_base
from .primitives import ed25519_generate, ed25519_public_from_private, random_bytes, sha256, x25519_generate
from .trust import TrustStore, key_id, verify_certificate

PERM_FORMAT_VERSION = 1
DAY = 86400


def _now():
    return int(time.time())


# ------------------------------------------------------------------ devices

def derive_device_id(sign_public, kx_public):
    return sha256(b'dpls-device-v1', bytes(sign_public), bytes(kx_public))[:16].hex()


class DeviceIdentity(object):
    def __init__(self, sign_private, sign_public, kx_private, kx_public):
        self.sign_private, self.sign_public = bytes(sign_private), bytes(sign_public)
        self.kx_private, self.kx_public = bytes(kx_private), bytes(kx_public)
        self.device_id = derive_device_id(self.sign_public, self.kx_public)


def generate_device_identity():
    s_priv, s_pub = ed25519_generate()
    k_priv, k_pub = x25519_generate()
    return DeviceIdentity(s_priv, s_pub, k_priv, k_pub)


# ------------------------------------------------------------------ .req

def create_activation_request(dev, product_id, product_version, platform, customer_ref=None, hw_hash=None, now=None):
    req = {
        'v': 1, 'deviceId': dev.device_id, 'signPublic': dev.sign_public, 'kxPublic': dev.kx_public,
        'productId': product_id, 'productVersion': product_version, 'platform': platform,
        'createdAt': _now() if now is None else now, 'nonce': random_bytes(16),
    }
    if hw_hash:
        req['hwHash'] = hw_hash
    if customer_ref:
        req['customerRef'] = customer_ref
    return sign1(CTY_REQ, req, key_id(dev.sign_public), dev.sign_private)


def verify_activation_request(data, now=None, max_age_days=30):
    now = _now() if now is None else now
    msg = parse_sign1(data, CTY_REQ)
    r = msg.payload
    if (not isinstance(r, dict) or r.get('v') != 1 or not isinstance(r.get('signPublic'), bytes) or len(r['signPublic']) != 32
            or not isinstance(r.get('kxPublic'), bytes) or len(r['kxPublic']) != 32 or not is_int(r.get('createdAt'))):
        fail(DplsErrorCode.REQUEST_INVALID, 'malformed activation request')
    for f in ('deviceId', 'productId', 'productVersion', 'platform'):
        if not isinstance(r.get(f), str) or not r[f] or len(r[f]) > 200:
            fail(DplsErrorCode.REQUEST_INVALID, 'bad field %s' % f)
    if key_id(r['signPublic']) != msg.kid:
        fail(DplsErrorCode.REQUEST_INVALID, 'kid does not match device key')
    verify_sign1(msg, r['signPublic'])
    if derive_device_id(r['signPublic'], r['kxPublic']) != r['deviceId']:
        fail(DplsErrorCode.REQUEST_INVALID, 'device id does not match device keys')
    if r['createdAt'] > now + DAY:
        fail(DplsErrorCode.REQUEST_INVALID, 'request is dated in the future')
    if now - r['createdAt'] > max_age_days * DAY:
        fail(DplsErrorCode.REQUEST_INVALID, 'request has expired; generate a new one')
    return r


# ------------------------------------------------------------------ .perm

def _wrap_info(license_id, key_id_, asset_id, device_id):
    return ('dpls-perm-v1\x00%s\x00%s\x00%s\x00%s' % (license_id, key_id_, asset_id, device_id)).encode('utf-8')


class IssuerCredentials(object):
    def __init__(self, certificate, cert, private_key):
        self.certificate = bytes(certificate)  # .cert bytes
        self.cert = cert  # parsed payload dict
        self.private_key = bytes(private_key)


def _enforce_constraints(cert, p):
    c = cert.get('constraints')
    if not c:
        return

    def deny(m):
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuer %s not permitted: %s' % (cert['issuerId'], m))

    if c.get('products') is not None and p['productId'] not in c['products']:
        deny('product %s' % p['productId'])
    if c.get('maxDevices') is not None and p['maxDevices'] > c['maxDevices']:
        deny('maxDevices %d > %d' % (p['maxDevices'], c['maxDevices']))
    if c.get('licenseTypes') is not None and p['licenseType'] not in c['licenseTypes']:
        deny('license type %s' % p['licenseType'])
    if c.get('maxValidityDays') is not None:
        if p['notAfter'] is None:
            deny('perpetual licences')
        elif (p['notAfter'] - p['notBefore']) / DAY > c['maxValidityDays']:
            deny('validity exceeds %d days' % c['maxValidityDays'])


def issue_permission(spec, data_keys, issuer, now=None):
    """spec: dict with the PermissionPayload fields except v/issuerId/issuedAt/keys (licenseId optional).
    data_keys: list of dicts {keyId, assetId, key}."""
    now = _now() if now is None else now
    if ed25519_public_from_private(issuer.private_key) != issuer.cert['publicKey']:
        raise ValueError('issuer private key does not match certificate')
    if 'license' not in issuer.cert['usages']:
        raise ValueError('issuer certificate is not authorised to sign licences')
    if len(spec['devices']) > spec['maxDevices']:
        raise ValueError('devices exceed maxDevices')
    if spec['notAfter'] is not None and spec['notAfter'] <= spec['notBefore']:
        raise ValueError('notAfter must be after notBefore')
    _enforce_constraints(issuer.cert, spec)
    license_id = spec.get('licenseId') or str(uuid.uuid4())
    keys = []
    for dev in spec['devices']:
        for dk in data_keys:
            if len(dk['key']) != 32:
                raise ValueError('DEK must be 32 bytes')
            enc, ct = seal_base(dev['kxPublic'], _wrap_info(license_id, dk['keyId'], dk['assetId'], dev['deviceId']), b'', dk['key'])
            keys.append({'keyId': dk['keyId'], 'assetId': dk['assetId'], 'deviceId': dev['deviceId'], 'enc': enc, 'ct': ct})
    payload = dict((k, v) for k, v in spec.items() if v is not None or k == 'notAfter')
    payload.update({'v': PERM_FORMAT_VERSION, 'licenseId': license_id, 'issuerId': issuer.cert['issuerId'], 'issuedAt': now, 'keys': keys})
    data = sign1(CTY_PERM, payload, key_id(issuer.cert['publicKey']), issuer.private_key, {'dpls.cert': issuer.certificate})
    return data, payload


_VER_SPLIT = re.compile(r'[.+-]')
_LEAD = re.compile(r'^\s*([0-9]+)')


def _ver_parts(v):
    out = []
    for x in _VER_SPLIT.split(v)[:3]:
        m = _LEAD.match(x)
        out.append(int(m.group(1)) if m else 0)
    while len(out) < 3:
        out.append(0)
    return out


def compare_versions(a, b):
    pa, pb = _ver_parts(a), _ver_parts(b)
    return 0 if pa == pb else (-1 if pa < pb else 1)


def _assert_permission_shape(p):
    def bad(m):
        fail(DplsErrorCode.FORMAT_INVALID, 'permission payload: %s' % m)

    if not isinstance(p, dict):
        bad('not a map')
    for f in ('licenseId', 'issuerId', 'customerId', 'productId', 'edition', 'licenseType'):
        if not isinstance(p.get(f), str):
            bad(f)
    for f in ('v', 'issuedAt', 'notBefore', 'graceDays', 'maxDevices'):
        if not is_int(p.get(f)):
            bad(f)
    if p.get('notAfter') is not None and not is_int(p.get('notAfter')):
        bad('notAfter')
    if 'notAfter' not in p:
        bad('notAfter')
    for f in ('devices', 'users', 'features', 'datasets', 'geo', 'keys'):
        if not isinstance(p.get(f), list):
            bad(f)
    if not isinstance(p.get('versions'), dict):
        bad('versions')
    if not isinstance(p.get('tables'), dict):
        bad('tables')
    if 'seats' in p and (not is_int(p['seats']) or p['seats'] < 1):
        bad('seats')
    if 'usageLimit' in p and (not is_int(p['usageLimit']) or p['usageLimit'] < 0):
        bad('usageLimit')
    for d in p['devices']:
        if not isinstance(d, dict) or not isinstance(d.get('deviceId'), str) or not isinstance(d.get('kxPublic'), bytes):
            bad('devices[]')
    for k in p['keys']:
        if (not isinstance(k, dict) or not all(isinstance(k.get(f), str) for f in ('keyId', 'assetId', 'deviceId'))
                or not isinstance(k.get('enc'), bytes) or not isinstance(k.get('ct'), bytes)):
            bad('keys[]')


class RevocationState(object):
    def __init__(self, seq=-1, licenses=(), devices=(), issuer_key_ids=()):
        self.seq = seq
        self.licenses = set(licenses)
        self.devices = set(devices)
        self.issuer_key_ids = set(issuer_key_ids)


class VerifiedPermission(object):
    def __init__(self, payload, issuer, status, expires_at):
        self.payload, self.issuer, self.status, self.expires_at = payload, issuer, status, expires_at


def _iso(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts))


def verify_permission(data, trust, product_id, product_version=None, device_id=None, now=None, revocations=None):
    """Everything a client must check before granting access (FR-101, §12.4)."""
    now = _now() if now is None else now
    msg = parse_sign1(data, CTY_PERM)
    cert_bytes = msg.unprotected.get('dpls.cert')
    if not isinstance(cert_bytes, bytes):
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'permission carries no issuer certificate')
    p = msg.payload
    _assert_permission_shape(p)
    if revocations is not None:
        trust = TrustStore(trust.anchors, set(trust.revoked_key_ids) | revocations.issuer_key_ids)
    issuer = verify_certificate(cert_bytes, trust, 'license', p['issuedAt'])
    if key_id(issuer['publicKey']) != msg.kid:
        fail(DplsErrorCode.SIGNATURE_INVALID, 'kid does not match issuer certificate')
    verify_sign1(msg, issuer['publicKey'])

    if p['v'] != PERM_FORMAT_VERSION:
        fail(DplsErrorCode.FORMAT_UNSUPPORTED_VERSION, 'perm v%s' % p['v'])
    if p['issuerId'] != issuer['issuerId']:
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuerId does not match certificate')
    if p['issuedAt'] > now + DAY:
        fail(DplsErrorCode.CLOCK_ROLLBACK, 'licence issued in the future: device clock is behind')
    _enforce_constraints(issuer, p)
    if p['productId'] != product_id:
        fail(DplsErrorCode.PRODUCT_MISMATCH, 'licence is for %s' % p['productId'])
    if product_version:
        vmin, vmax = p['versions'].get('min'), p['versions'].get('max')
        if vmin and compare_versions(product_version, vmin) < 0:
            fail(DplsErrorCode.VERSION_UNSUPPORTED, 'requires >= %s' % vmin)
        if vmax and compare_versions(product_version, vmax) > 0:
            fail(DplsErrorCode.VERSION_UNSUPPORTED, 'licensed up to %s' % vmax)
    if device_id and not any(d['deviceId'] == device_id for d in p['devices']):
        fail(DplsErrorCode.DEVICE_UNAUTHORIZED, 'this device is not authorised by the licence')
    if len(p['devices']) > p['maxDevices']:
        fail(DplsErrorCode.FORMAT_INVALID, 'device list exceeds maxDevices')
    if revocations is not None and p['licenseId'] in revocations.licenses:
        fail(DplsErrorCode.LICENSE_REVOKED, 'licence %s has been revoked' % p['licenseId'])
    if device_id and revocations is not None and device_id in revocations.devices:
        fail(DplsErrorCode.LICENSE_REVOKED, 'this device has been deactivated')
    if now < p['notBefore']:
        fail(DplsErrorCode.LICENSE_NOT_YET_VALID, 'valid from %s' % _iso(p['notBefore']))
    status = 'valid'
    if p['notAfter'] is not None and now > p['notAfter']:
        if now > p['notAfter'] + p['graceDays'] * DAY:
            fail(DplsErrorCode.LICENSE_EXPIRED, 'expired %s' % _iso(p['notAfter']))
        status = 'grace'
    return VerifiedPermission(p, issuer, status, p['notAfter'])


def unwrap_data_key(payload, device_id, kx_private, dek_id):
    w = next((k for k in payload['keys'] if k['keyId'] == dek_id and k['deviceId'] == device_id), None)
    if w is None:
        fail(DplsErrorCode.PERMISSION_DENIED, 'licence grants no key %s for this device' % dek_id)
    dek = open_base(kx_private, w['enc'], _wrap_info(payload['licenseId'], w['keyId'], w['assetId'], w['deviceId']), b'', w['ct'])
    if dek is None or len(dek) != 32:
        fail(DplsErrorCode.DECRYPTION_FAILED, 'could not unwrap data key (wrong device key?)')
    return dek


# ------------------------------------------------------------------ .rev

def issue_revocation_list(seq, issued_at, licenses, devices, issuer_key_ids, issuer):
    if 'revocation' not in issuer.cert['usages']:
        raise ValueError('issuer certificate is not authorised to sign revocations')
    payload = {'v': 1, 'issuerId': issuer.cert['issuerId'], 'seq': seq, 'issuedAt': issued_at,
               'licenses': list(licenses), 'devices': list(devices), 'issuerKeyIds': list(issuer_key_ids)}
    return sign1(CTY_REV, payload, key_id(issuer.cert['publicKey']), issuer.private_key, {'dpls.cert': issuer.certificate})


def import_revocation_list(data, trust, state, now=None):
    """Verify a .rev and merge it into ``state`` (set union; see license.ts).

    Keys already revoked in ``state`` may not sign further lists, constrained
    (distributor) certificates may not sign revocation lists, and an older or
    inflated ``seq`` can neither undo nor shut out anything. Returns ``state``
    itself when nothing changed.
    """
    now = _now() if now is None else now
    msg = parse_sign1(data, CTY_REV)
    cert_bytes = msg.unprotected.get('dpls.cert')
    if not isinstance(cert_bytes, bytes):
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'revocation list carries no certificate')
    r = msg.payload
    at = r.get('issuedAt') if isinstance(r, dict) and is_int(r.get('issuedAt')) else now
    t = TrustStore(trust.anchors, set(trust.revoked_key_ids) | state.issuer_key_ids)
    issuer = verify_certificate(cert_bytes, t, 'revocation', at)
    if issuer.get('constraints'):
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'constrained issuer %s may not sign revocation lists' % issuer['issuerId'])
    if key_id(issuer['publicKey']) != msg.kid:
        fail(DplsErrorCode.SIGNATURE_INVALID, 'kid mismatch')
    verify_sign1(msg, issuer['publicKey'])
    if (r.get('v') != 1 or not is_int(r.get('seq')) or not isinstance(r.get('licenses'), list)
            or not isinstance(r.get('devices'), list) or not isinstance(r.get('issuerKeyIds'), list)
            or not all(isinstance(x, str) for x in r['licenses'] + r['devices'] + r['issuerKeyIds'])):
        fail(DplsErrorCode.FORMAT_INVALID, 'malformed revocation list')
    adds = (not set(r['licenses']) <= state.licenses or not set(r['devices']) <= state.devices
            or not set(r['issuerKeyIds']) <= state.issuer_key_ids)
    if not adds and r['seq'] <= state.seq:
        return state
    return RevocationState(max(state.seq, r['seq']), state.licenses | set(r['licenses']), state.devices | set(r['devices']),
                           state.issuer_key_ids | set(r['issuerKeyIds']))


def revocation_seq(data):
    try:
        r = parse_sign1(data, CTY_REV).payload
        return r['seq'] if isinstance(r, dict) and is_int(r.get('seq')) else -1
    except Exception:
        return -1


def rebuild_revocations(lists, trust, now=None):
    """State from every stored list; lists signed by a key some list revokes are dropped."""
    ordered = sorted(lists, key=revocation_seq)
    revoked = set(trust.revoked_key_ids)
    while True:
        state = RevocationState()
        for b in ordered:
            try:
                state = import_revocation_list(b, TrustStore(trust.anchors, revoked), state, now)
            except DplsError:
                pass
        learned = state.issuer_key_ids - revoked
        if not learned:
            return state
        revoked |= learned
