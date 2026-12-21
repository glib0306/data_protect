import os
import time
import unittest

from dpls import DplsClient, DplsError, DplsErrorCode
from dpls.cbor import decode
from dpls.edb import encrypt_file
from dpls.keystore import dpapi_available
from dpls.license import issue_permission, issue_revocation_list, verify_activation_request
from dpls.primitives import random_bytes

from .helpers import Pki, TempDir, read, spec_for, write


class _Dev(object):
    def __init__(self, device_id, kx_public):
        self.device_id, self.kx_public = device_id, kx_public


def _issue(pki, client, req_bytes, keys, **over):
    r = verify_activation_request(req_bytes)
    return issue_permission(spec_for([_Dev(r['deviceId'], r['kxPublic'])], **over), keys, pki.creds)[0]


class SdkTests(unittest.TestCase):
    def test_client_flow_with_dpapi_device_keys(self):
        pki = Pki()
        with TempDir() as d:
            state = os.path.join(d, 'state')
            c = DplsClient.initialize(state, 'agri', '2.0.0', [('root', pki.root_pub)])
            c.generate_device_keys()
            doc = decode(read(os.path.join(state, 'device.cbor')))
            if dpapi_available():
                self.assertEqual(doc['v'], 2)
                self.assertNotIn('kxPrivate', doc)
            dek = random_bytes(32)
            src, edb = os.path.join(d, 'r.txt'), os.path.join(d, 'r.edb')
            write(src, b'hello protected world')
            encrypt_file(src, edb, dek, 'res-1', 'k1')
            perm = _issue(pki, c, c.create_activation_request(), [{'keyId': 'k1', 'assetId': 'res-1', 'key': dek}])
            self.assertEqual(c.activate_license(perm).status, 'valid')
            self.assertTrue(c.check_permission(table='crops', field='name'))
            self.assertFalse(c.check_permission(table='crops', field='cost'))
            self.assertFalse(c.check_permission(table='crops', write=True))
            self.assertTrue(c.check_permission(feature='export', region='KE'))
            self.assertFalse(c.check_permission(region='UG'))
            self.assertEqual(c.read_protected_resource(edb), b'hello protected world')
            c.shutdown()
            # Reopen from disk: the licence and the DPAPI-protected keys load again.
            c2 = DplsClient.initialize(state, 'agri', '2.0.0', [('root', pki.root_pub)])
            self.assertEqual(c2.get_license_status(), ('valid', None))
            rev = issue_revocation_list(1, int(time.time()), [c2.get_license_info()['licenseId']], [], [], pki.creds)
            c2.import_revocation_list(rev)
            self.assertEqual(c2.get_license_status()[0], 'revoked')
            with self.assertRaises(DplsError):
                c2.read_protected_resource(edb)

    def test_clock_rollback_and_tamper(self):
        pki = Pki()
        with TempDir() as d:
            c = DplsClient.initialize(d, 'agri', '2.0.0', [('root', pki.root_pub)], key_protection='file')
            c.generate_device_keys()
            clock = os.path.join(d, 'clock.cbor')
            raw = bytearray(read(clock))
            raw[-1] ^= 1
            write(clock, bytes(raw))
            with self.assertRaises(DplsError) as e:
                DplsClient.initialize(d, 'agri', '2.0.0', [('root', pki.root_pub)])
            self.assertEqual(e.exception.code, DplsErrorCode.CLOCK_ROLLBACK)

    def test_sqlcipher_product(self):
        import sqlcipher3
        pki = Pki()
        with TempDir() as d:
            key = random_bytes(32)
            db = os.path.join(d, 'agri.db')
            con = sqlcipher3.connect(db)
            con.execute('PRAGMA key = "x\'%s\'"' % key.hex())
            con.execute('CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT)')
            con.execute("INSERT INTO crops (name) VALUES ('maize')")
            con.commit()
            con.close()
            self.assertNotIn(b'maize', read(db))
            c = DplsClient.initialize(os.path.join(d, 's'), 'agri', '2.0.0', [('root', pki.root_pub)], key_protection='file')
            c.generate_device_keys()
            c.activate_license(_issue(pki, c, c.create_activation_request(), [{'keyId': 'k', 'assetId': 'agri-db', 'key': key}]))
            h = c.open_protected_sqlite(db, 'agri-db')
            self.assertEqual(h.execute('SELECT name FROM crops').fetchall(), [('maize',)])
            copy = os.path.join(d, 'copy.db')
            for sql in ["INSERT INTO crops (name) VALUES ('x')", 'PRAGMA query_only = 0', 'CREATE TEMP TABLE t AS SELECT * FROM crops',
                        "VACUUM INTO '%s'" % copy, "ATTACH DATABASE '%s' AS x" % copy, 'PRAGMA temp_store = 1']:
                with self.assertRaises(Exception, msg=sql):
                    h.execute(sql)
            self.assertFalse(os.path.exists(copy))
            self.assertEqual(len(h.execute('PRAGMA table_info(crops)').fetchall()), 2)
            h.close()
            with self.assertRaises(DplsError):
                c.open_protected_sqlite(db, 'other-asset')


if __name__ == '__main__':
    unittest.main()
