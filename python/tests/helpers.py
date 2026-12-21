import os
import shutil
import tempfile
import time

from dpls.license import IssuerCredentials
from dpls.primitives import ed25519_generate
from dpls.trust import TrustAnchor, TrustStore, issue_certificate, verify_certificate


class Pki(object):
    """A root key and an issuer certificate, like an issuer workspace."""

    def __init__(self, usages=('license', 'revocation', 'package'), constraints=None, issuer_id='acme'):
        self.root_priv, self.root_pub = ed25519_generate()
        self.issuer_priv, self.issuer_pub = ed25519_generate()
        now = int(time.time())
        cert = {'v': 1, 'issuerId': issuer_id, 'name': 'ACME', 'publicKey': self.issuer_pub, 'usages': list(usages),
                'notBefore': now - 86400, 'notAfter': now + 3650 * 86400}
        if constraints:
            cert['constraints'] = constraints
        self.cert_bytes = issue_certificate(cert, self.root_priv, self.root_pub)
        self.anchor = TrustAnchor('root', self.root_pub)
        self.trust = TrustStore([self.anchor])
        self.creds = IssuerCredentials(self.cert_bytes, verify_certificate(self.cert_bytes, self.trust, usages[0], now), self.issuer_priv)


def spec_for(devices, product='agri', **over):
    now = int(time.time())
    s = {'customerId': 'C-1', 'productId': product, 'edition': 'pro', 'licenseType': 'subscription',
         'notBefore': now - 60, 'notAfter': now + 30 * 86400, 'graceDays': 7,
         'devices': [{'deviceId': d.device_id, 'kxPublic': d.kx_public} for d in devices], 'maxDevices': max(1, len(devices)),
         'users': [], 'versions': {'min': '1.0.0'}, 'features': ['export'],
         'tables': {'crops': {'access': 'read', 'fields': ['id', 'name']}}, 'datasets': [], 'geo': ['KE'],
         'offline': {'maxClockSkewHours': 24}}
    s.update(over)
    return s


class TempDir(object):
    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix='dpls-py-')
        return self.path

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)


def read(path):
    with open(path, 'rb') as f:
        return f.read()
