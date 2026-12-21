"""DPLS Universal SDK, Python edition (SRS §16, FR-200..225).

Same behaviour and the same state folder layout as the Node SDK (src/sdk/client.ts):
  device.cbor        device identity (DPAPI-protected on Windows by default)
  clock.cbor         last trusted time, HMAC'd with a device-derived key (FR-215)
  license.perm       installed permission file
  revocations.rev    newest signed cumulative revocation list
"""
import hashlib
import os
import platform as _platform
import sys
import time

from . import cbor
from .edb import decrypt_file, decrypt_to_bytes, read_edb_header
from .errors import DplsError, DplsErrorCode, fail
from .keystore import load_device, save_device
from .lease import create_lease_request, unwrap_lease_key, verify_lease
from .license import (RevocationState, rebuild_revocations, create_activation_request as _build_request, generate_device_identity,
                      import_revocation_list as _merge_revocations, unwrap_data_key, verify_permission as _verify_perm)
from .pkg import install_package, verify_package as _verify_pkg
from .primitives import constant_time_equal, hkdf, hmac_sha256
from .trust import TrustAnchor, TrustStore, key_id

SDK_VERSION = '1.0.0'


def _platform_name():
    return {'win32': 'win32', 'darwin': 'darwin'}.get(sys.platform, 'linux' if sys.platform.startswith('linux') else sys.platform)


_INSPECT_PRAGMAS = {'table_info', 'table_xinfo', 'table_list', 'index_list', 'index_info', 'index_xinfo', 'foreign_key_list'}
_READ_PRAGMAS = {'user_version', 'application_id', 'schema_version', 'data_version', 'encoding'}


def read_only_authorizer(action, arg1, arg2, db_name, trigger):
    """sqlite3 authorizer for protected product databases, the same rules as the C and Java SDKs: reading only.
    SELECT, reads, functions, recursive CTEs and schema-inspection pragmas are allowed; writes, DDL, ATTACH,
    transactions and every other pragma are refused."""
    import sqlite3
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, getattr(sqlite3, 'SQLITE_RECURSIVE', 33)):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_PRAGMA:
        name = (arg1 or '').lower()
        if name in _INSPECT_PRAGMAS or (arg2 is None and name in _READ_PRAGMAS):
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _atomic_write(path, data):
    tmp = path + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(data)
    os.replace(tmp, path)


class DplsClient(object):
    def __init__(self, state_dir, product_id, product_version, trust_anchors, platform=None, clock_tolerance=86400,
                 key_protection='auto'):
        """trust_anchors: list of TrustAnchor or (name, public_key_bytes)."""
        self.state_dir = state_dir
        self.product_id = product_id
        self.product_version = product_version
        self.platform = platform or _platform_name()
        self.clock_tolerance = clock_tolerance
        self.key_protection = key_protection
        self.anchors = [a if isinstance(a, TrustAnchor) else TrustAnchor(a[0], a[1]) for a in trust_anchors]
        self._device = None
        self._revocations = RevocationState()
        self._perm = None
        self._verified = None
        self._usage = 0
        self._open = {}
        self._lease = None  # (VerifiedLease, server_url, user, monotonic deadline)

    # ------------------------------------------------------------ lifecycle

    @classmethod
    def initialize(cls, state_dir, product_id, product_version, trust_anchors, **kw):
        c = cls(state_dir, product_id, product_version, trust_anchors, **kw)
        os.makedirs(state_dir, exist_ok=True)
        if os.path.exists(c._p('device.cbor')):
            c._device = load_device(c._p('device.cbor'))
        c._revocations = c._load_revocations()
        c._check_clock()
        if os.path.exists(c._p('license.perm')):
            with open(c._p('license.perm'), 'rb') as f:
                c._perm = f.read()
            try:
                c._verified = c._verify(c._perm)
            except DplsError:
                c._verified = None
        return c

    def shutdown(self):
        self._open.clear()
        self._device = None
        self._verified = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.shutdown()

    def _p(self, name):
        return os.path.join(self.state_dir, name)

    def _trust(self):
        return TrustStore(self.anchors)

    # ------------------------------------------------------------ device

    def generate_device_keys(self):
        if self._device:
            return self._device.device_id
        d = generate_device_identity()
        save_device(self._p('device.cbor'), d, self.key_protection)
        self._device = d
        self._check_clock()
        return d.device_id

    @property
    def device_id(self):
        return self._device.device_id if self._device else None

    @property
    def device_public_keys(self):
        d = self._require_device()
        return d.sign_public, d.kx_public

    def _require_device(self):
        if not self._device:
            fail(DplsErrorCode.DEVICE_UNAUTHORIZED, 'no device identity; call generate_device_keys() first')
        return self._device

    def create_activation_request(self, customer_ref=None):
        return _build_request(self._require_device(), self.product_id, self.product_version, self.platform, customer_ref)

    # ------------------------------------------------------------ clock (FR-215)

    def _clock_key(self):
        return hkdf(self._require_device().kx_private, b'dpls-clock', b'v1', 32)

    def _check_clock(self):
        now = int(time.time())
        if not self._device:
            return now
        f = self._p('clock.cbor')
        last = 0
        if os.path.exists(f):
            with open(f, 'rb') as fh:
                s = cbor.decode(fh.read())
            mac = hmac_sha256(self._clock_key(), cbor.encode({'last': s.get('last')}))
            if not isinstance(s.get('mac'), bytes) or not constant_time_equal(mac, s['mac']):
                fail(DplsErrorCode.CLOCK_ROLLBACK, 'clock state has been tampered with')
            last = s['last']
        if now + self.clock_tolerance < last:
            fail(DplsErrorCode.CLOCK_ROLLBACK, 'system clock has been moved backwards')
        newest = max(now, last)
        with open(f, 'wb') as fh:
            fh.write(cbor.encode({'last': newest, 'mac': hmac_sha256(self._clock_key(), cbor.encode({'last': newest}))}))
        return newest

    # ------------------------------------------------------------ licences

    def _verify(self, data):
        now = self._check_clock()
        return _verify_perm(data, self._trust(), self.product_id, self.product_version, self._require_device().device_id,
                            now, self._revocations)

    def verify_permission(self, data):
        return self._verify(data)

    def activate_license(self, data):
        v = self._verify(data)
        cur = self._verified
        if cur and v.payload['issuedAt'] < cur.payload['issuedAt'] and v.payload['licenseId'] != cur.payload['licenseId']:
            fail(DplsErrorCode.FORMAT_INVALID, 'refusing to replace the installed licence with an older one')
        _atomic_write(self._p('license.perm'), data)
        self._perm, self._verified = data, v
        return v

    def import_revocation_list(self, data):
        nxt = _merge_revocations(data, self._trust(), self._revocations)
        if nxt is self._revocations:
            return  # adds nothing new
        d = self._p('revocations.d')
        if not os.path.isdir(d):
            os.makedirs(d, 0o700)
        _atomic_write(os.path.join(d, hashlib.sha256(data).hexdigest()[:32] + '.rev'), data)
        if nxt.seq > self._revocations.seq:
            _atomic_write(self._p('revocations.rev'), data)
        self._revocations = self._load_revocations()
        if self._perm:
            try:
                self._verified = self._verify(self._perm)
            except DplsError:
                self._verified = None
                self._open.clear()

    def _load_revocations(self):
        lists = []
        f = self._p('revocations.rev')
        if os.path.exists(f):
            with open(f, 'rb') as fh:
                lists.append(fh.read())
        d = self._p('revocations.d')
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                if n.endswith('.rev'):
                    with open(os.path.join(d, n), 'rb') as fh:
                        lists.append(fh.read())
        return rebuild_revocations(lists, self._trust())

    def get_license_status(self):
        """Returns (status, error_code): status in unlicensed | valid | grace | expired | revoked | invalid."""
        if not self._perm:
            if self._lease_usable():
                return ('revoked' if self._lease_revoked() else self._lease[0].permission.status), None
            return 'unlicensed', None
        try:
            self._verified = self._verify(self._perm)
            return self._verified.status, None
        except DplsError as e:
            if e.code == DplsErrorCode.LICENSE_EXPIRED:
                return 'expired', e.code
            if e.code == DplsErrorCode.LICENSE_REVOKED:
                return 'revoked', e.code
            return 'invalid', e.code

    def _require_license(self):
        if not self._perm and self._lease_usable():
            if self._lease_revoked():
                fail(DplsErrorCode.LICENSE_REVOKED, 'the site licence or this workstation has been revoked')
            return self._lease[0].permission.payload
        status, code = self.get_license_status()
        if not self._verified or status not in ('valid', 'grace'):
            fail(code or DplsErrorCode.PERMISSION_DENIED, 'no usable licence (%s)' % status)
        return self._verified.payload

    def get_license_info(self):
        p = dict(self._require_license())
        p['deviceCount'] = len(p.pop('devices'))
        p.pop('keys')
        return p

    def check_permission(self, feature=None, table=None, field=None, write=False, dataset=None, region=None, user=None):
        p = self._require_license()
        if feature is not None and feature not in p['features'] and '*' not in p['features']:
            return False
        if dataset is not None and dataset not in p['datasets'] and '*' not in p['datasets']:
            return False
        if region is not None and p['geo'] and region not in p['geo']:
            return False
        if user is not None and p['users'] and user not in p['users']:
            return False
        if table is not None:
            t = p['tables'].get(table) or p['tables'].get('*')
            if not t:
                return False
            if write and t.get('access') != 'read-write':
                return False
            if field is not None and t.get('fields') is not None and field not in t['fields']:
                return False
        return True

    def row_filter(self, table):
        p = self._require_license()
        t = p['tables'].get(table) or p['tables'].get('*')
        return t.get('rowFilter') if t else None

    def consume_usage(self, n=1):
        p = self._require_license()
        limit = p.get('usageLimit')
        if self._lease_mode() and limit is not None:
            fail(DplsErrorCode.PERMISSION_DENIED, 'usage is counted by the site licence server: call report_usage()')
        if limit is not None and self._usage + n > limit:
            fail(DplsErrorCode.PERMISSION_DENIED, 'usage limit reached')
        self._usage += n
        return None if limit is None else limit - self._usage

    # ------------------------------------------------------------ protected content

    def _dek_for(self, edb_path):
        p = self._require_license()
        header, _ = read_edb_header(edb_path)
        if header['keyId'] not in self._open:
            d = self._require_device()
            if self._lease_mode():
                self._open[header['keyId']] = unwrap_lease_key(self._lease[0].lease, d.device_id, d.kx_private, header['keyId'])
            else:
                self._open[header['keyId']] = unwrap_data_key(p, d.device_id, d.kx_private, header['keyId'])
        return self._open[header['keyId']]

    def read_protected_resource(self, edb_path):
        return decrypt_to_bytes(edb_path, self._dek_for(edb_path))

    def decrypt_to_file(self, edb_path, dest):
        return decrypt_file(edb_path, dest, self._dek_for(edb_path))

    def asset_key(self, asset_id):
        p = self._require_license()
        d = self._require_device()
        if self._lease_mode():
            k = next((x for x in self._lease[0].lease['keys'] if x.get('assetId') == asset_id), None)
            if k is None:
                fail(DplsErrorCode.PERMISSION_DENIED, 'lease grants no access to asset %s' % asset_id)
            return unwrap_lease_key(self._lease[0].lease, d.device_id, d.kx_private, k['keyId'])
        w = next((k for k in p['keys'] if k['assetId'] == asset_id and k['deviceId'] == d.device_id), None)
        if w is None:
            fail(DplsErrorCode.PERMISSION_DENIED, 'licence grants no access to asset %s' % asset_id)
        return unwrap_data_key(p, d.device_id, d.kx_private, w['keyId'])

    def open_protected_sqlite(self, db_path, asset_id):
        """Open a SQLCipher product database read-only with the unwrapped key; no plaintext copy is written."""
        import sqlcipher3
        key = self.asset_key(asset_id)
        if not os.path.exists(db_path):
            fail(DplsErrorCode.FORMAT_INVALID, 'no database at %s' % db_path)
        uri = 'file:%s?mode=ro' % os.path.abspath(db_path).replace('\\', '/').replace('?', '%3f').replace('#', '%23')
        con = sqlcipher3.connect(uri, uri=True)
        try:
            con.execute('PRAGMA key = "x\'%s\'"' % key.hex())
            con.execute('SELECT count(*) FROM sqlite_master').fetchone()
            # SQLCipher encrypts only the database file: keep temporary tables and sort spills in memory.
            con.execute('PRAGMA temp_store = MEMORY')
            con.set_authorizer(read_only_authorizer)
        except Exception as e:
            con.close()
            fail(DplsErrorCode.DECRYPTION_FAILED, 'cannot open encrypted database: %s' % e)
        return con

    # ------------------------------------------------------------ site licence server leases

    def _lease_usable(self):
        # Wall clock and a monotonic clock must both agree, so winding the system clock back cannot stretch a lease.
        return (self._lease is not None and int(time.time()) < self._lease[0].lease['expiresAt']
                and time.monotonic() < self._lease[3])

    def _lease_mode(self):
        return not self._perm and self._lease_usable()

    def _lease_revoked(self):
        v = self._lease[0]
        r = self._revocations
        return (v.permission.payload['licenseId'] in r.licenses or v.lease['clientDeviceId'] in r.devices
                or v.lease['serverDeviceId'] in r.devices or key_id(v.permission.issuer['publicKey']).hex() in r.issuer_key_ids)

    def _lease_call(self, server, action, user=None, units=None):
        import json
        import urllib.error
        import urllib.parse
        import urllib.request
        u = urllib.parse.urlsplit(server)
        if u.scheme != 'http' or not u.hostname:
            raise ValueError('licence server URL must be http://host:port (leases are signed and encrypted end to end)')
        body = create_lease_request(self._require_device(), action, self.product_id, self.product_version, user, units)
        req = urllib.request.Request(urllib.parse.urlunsplit(('http', u.netloc, '/v1/lease', '', '')), data=body, method='POST',
                                     headers={'Content-Type': 'application/cbor'})
        # Never go through a proxy: the server is on the LAN.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=15) as res:
                data = res.read(4 * 1024 * 1024 + 1)
                ctype = res.headers.get('Content-Type', '')
        except urllib.error.HTTPError as e:
            code, message = DplsErrorCode.LEASE_INVALID, 'licence server answered %s' % e.code
            try:
                err = json.loads(e.read(65536).decode('utf-8'))['error']
                if isinstance(err.get('code'), str) and err['code'].startswith('DPLS_E_'):
                    code = err['code']
                if isinstance(err.get('message'), str):
                    message = err['message'][:300]
            except Exception:
                pass
            fail(code, message)
        if len(data) > 4 * 1024 * 1024:
            fail(DplsErrorCode.LEASE_INVALID, 'licence server reply too large')
        return data if ctype.startswith('application/cbor') else None

    def _accept_lease(self, data, server, user):
        now = self._check_clock()
        d = self._require_device()
        v = verify_lease(data, self._trust(), self.product_id, self.product_version, d.device_id, self._revocations, now)
        if v.rev_bytes:
            self.import_revocation_list(v.rev_bytes)
        if d.device_id in self._revocations.devices:
            fail(DplsErrorCode.LICENSE_REVOKED, 'this device has been deactivated')
        self._open.clear()
        self._lease = (v, server, user, time.monotonic() + max(0, v.lease['expiresAt'] - now))
        return self.lease_info()

    def acquire_lease(self, server, user=None):
        """Lease a seat from a site licence server, e.g. acquire_lease('http://licence-pc:7450')."""
        data = self._lease_call(server, 'acquire', user=user)
        if not data:
            fail(DplsErrorCode.LEASE_INVALID, 'licence server returned no lease')
        return self._accept_lease(data, server, user)

    def renew_lease(self):
        if not self._lease:
            fail(DplsErrorCode.LEASE_INVALID, 'no lease to renew')
        return self.acquire_lease(self._lease[1], self._lease[2])

    def release_lease(self):
        if not self._lease:
            return
        server = self._lease[1]
        self._open.clear()
        self._lease = None
        self._lease_call(server, 'release')

    def report_usage(self, units=1):
        """Count usage against a usage-limited site licence; returns the units left (None = unlimited)."""
        if not self._lease:
            fail(DplsErrorCode.LEASE_INVALID, 'acquire a lease first')
        _, server, user, _ = self._lease
        self._accept_lease(self._lease_call(server, 'usage', user=user, units=units), server, user)
        return self._lease[0].lease['usageRemaining']

    def lease_info(self):
        if not self._lease:
            return None
        l = self._lease[0].lease
        return {'server': self._lease[1], 'leaseId': l['leaseId'], 'expiresAt': l['expiresAt'], 'seats': l.get('seats'),
                'seatsInUse': l.get('seatsInUse'), 'usageRemaining': l.get('usageRemaining')}

    # ------------------------------------------------------------ packages

    def verify_package(self, path, sdk_version=SDK_VERSION):
        return _verify_pkg(path, self._trust(), self.product_id, sdk_version)

    def apply_update(self, path, install_dir, sdk_version=SDK_VERSION):
        return install_package(path, install_dir, self._trust(), self.product_id, sdk_version)
