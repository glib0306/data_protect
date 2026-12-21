"""Issuer-side operations in Python against a workspace created by the Node Issuer Studio.

Used by test/interop.test.ts to prove both implementations read and write the
same bytes. The vault passphrase comes from DPLS_PASSPHRASE. Prints JSON.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from dpls import cbor  # noqa: E402
from dpls.edb import encrypt_file  # noqa: E402
from dpls.license import IssuerCredentials, issue_permission, verify_activation_request  # noqa: E402
from dpls.pkg import build_package  # noqa: E402
from dpls.trust import TrustAnchor, TrustStore, verify_certificate  # noqa: E402
from dpls.vault import KeyVault  # noqa: E402


def _read(p):
    with open(p, 'rb') as f:
        return f.read()


class Workspace(object):
    def __init__(self, ws):
        self.ws = ws
        with open(os.path.join(ws, 'workspace.json')) as f:
            self.meta = json.load(f)
        self.vault = KeyVault.open(os.path.join(ws, 'vault.cbor'), os.environ['DPLS_PASSPHRASE'])
        with open(os.path.join(ws, 'trust', 'root.pub.hex')) as f:
            self.trust = TrustStore([TrustAnchor('root', bytes.fromhex(f.read().strip()))])
        self.cert_bytes = _read(os.path.join(ws, 'trust', 'issuer.cert'))

    def creds(self, usage, fn):
        cert = verify_certificate(self.cert_bytes, self.trust, usage, int(time.time()))
        return self.vault.with_signing_key(self.meta['issuerKeyId'], lambda priv, pub: fn(IssuerCredentials(self.cert_bytes, cert, priv)))


def main(cmd, a):
    if cmd == 'issue':
        w = Workspace(a['ws'])
        r = verify_activation_request(_read(a['req']))
        now = int(time.time())
        spec = {'customerId': 'C-PY', 'productId': r['productId'], 'edition': 'pro', 'licenseType': 'subscription',
                'notBefore': now - 60, 'notAfter': now + 90 * 86400, 'graceDays': 7,
                'devices': [{'deviceId': r['deviceId'], 'kxPublic': r['kxPublic']}], 'maxDevices': 1, 'users': [],
                'versions': {}, 'features': ['query'], 'tables': {'*': {'access': 'read'}}, 'datasets': [], 'geo': [],
                'offline': {'maxClockSkewHours': 24}}
        dek = w.vault.get_data_key(a['dekId'])
        data, p = w.creds('license', lambda c: issue_permission(spec, [{'keyId': a['dekId'], 'assetId': a['assetId'], 'key': dek}], c))
        with open(a['out'], 'wb') as f:
            f.write(data)
        return {'licenseId': p['licenseId']}
    if cmd == 'encrypt':
        w = Workspace(a['ws'])
        h = encrypt_file(a['src'], a['out'], w.vault.get_data_key(a['dekId']), a['assetId'], a['dekId'], alg=a.get('alg', 'AES-256-GCM'), chunk_size=1000)
        return {'size': h['size']}
    if cmd == 'build-pkg':
        w = Workspace(a['ws'])
        files = [{'path': p, 'name': 'data/' + os.path.basename(p), 'role': 'resource'} for p in a['files']]
        m = w.creds('package', lambda c: build_package('full', a['product'], a['version'], files, a['out'], c))
        return {'packageId': m['packageId']}
    if cmd == 'mgmt-db':
        import sqlcipher3
        w = Workspace(a['ws'])
        con = sqlcipher3.connect(os.path.join(a['ws'], 'dpls.db'))
        con.execute('PRAGMA key = "x\'%s\'"' % w.vault.get_data_key(w.meta['dbKeyId']).hex())
        rows = con.execute('SELECT code FROM products ORDER BY code').fetchall()
        con.close()
        return {'products': [r[0] for r in rows]}
    if cmd == 'lease':
        # Workstation side against a Node site licence server.
        import hashlib
        from dpls.errors import DplsError
        from dpls.sdk import DplsClient
        c = DplsClient.initialize(a['state'], a['product'], a['version'], [('root', bytes.fromhex(a['root']))], key_protection='file')
        c.generate_device_keys()
        info = c.acquire_lease(a['server'], 'py-user')
        out = {'status': c.get_license_status()[0], 'seats': info['seats'], 'seatsInUse': info['seatsInUse'],
               'sha256': hashlib.sha256(c.read_protected_resource(a['edb'])).hexdigest(), 'remaining': c.report_usage(2)}
        try:
            c.report_usage(100)
            out['overLimit'] = None
        except DplsError as e:
            out['overLimit'] = e.code
        c.release_lease()
        out['after'] = c.get_license_status()[0]
        return out
    if cmd == 'reencode':
        return {'identical': [cbor.encode(cbor.decode(_read(p))) == _read(p) for p in a['files']]}
    raise SystemExit('unknown command ' + cmd)


if __name__ == '__main__':
    print(json.dumps(main(sys.argv[1], json.loads(sys.argv[2]))))
