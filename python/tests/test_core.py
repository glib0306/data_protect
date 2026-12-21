import os
import time
import unittest

from dpls import cbor
from dpls.cose import CTY_PERM, CTY_REV, parse_sign1, sign1, verify_sign1
from dpls.edb import decrypt_file, decrypt_to_bytes, encrypt_file
from dpls.errors import DplsError, DplsErrorCode
from dpls.hpke import open_base, seal_base
from dpls.license import (RevocationState, compare_versions, create_activation_request, generate_device_identity,
                          import_revocation_list, issue_permission, issue_revocation_list, unwrap_data_key,
                          verify_activation_request, verify_permission)
from dpls.pkg import build_package, install_package, safe_relative_name, verify_package
from dpls.primitives import ed25519_generate, random_bytes, x25519_generate
from dpls.vault import KeyVault

from .helpers import Pki, TempDir, read, spec_for, write

FAST_KDF = {'m': 1024, 't': 1, 'p': 1}


class CborTests(unittest.TestCase):
    def test_round_trip_and_canonical_order(self):
        v = {'b': 1, 'a': [1, -1, 23, 24, 255, 256, 65535, 65536, 2 ** 32, -(2 ** 53 - 1)], 'aa': b'\x00', 'z': None, 't': True, 3: 'x'}
        self.assertEqual(cbor.decode(cbor.encode(v)), v)
        self.assertEqual(cbor.encode({'b': 1, 'a': 2}), bytes.fromhex('a2616102616201'))

    def test_rejects_non_canonical_input(self):
        for bad in ['1817', '5f', 'a2616201616101', 'a2616101616102', 'f93c00', 'c11a', '00ff', '6280', '1b0000000000000001',
                    '1b0020000000000000']:
            with self.assertRaises(ValueError, msg=bad):
                cbor.decode(bytes.fromhex(bad))

    def test_rejects_unsafe_values(self):
        for bad in [1.5, 2 ** 53, {(1,): 1}, object()]:
            with self.assertRaises((TypeError, ValueError)):
                cbor.encode(bad)

    def test_fuzz_never_crashes(self):
        base = cbor.encode({'a': [1, b'xy', {'k': 'v'}], 'b': None})
        for i in range(2000):
            b = bytearray(base)
            b[i % len(b)] ^= (i * 7 + 1) & 0xff
            try:
                cbor.decode(bytes(b))
            except ValueError:
                pass


class CoseHpkeTests(unittest.TestCase):
    def test_sign_verify_and_content_type_binding(self):
        priv, pub = ed25519_generate()
        msg = sign1(CTY_PERM, {'x': 1}, b'kid', priv)
        verify_sign1(parse_sign1(msg, CTY_PERM), pub)
        with self.assertRaises(DplsError):
            parse_sign1(msg, CTY_REV)
        _, other = ed25519_generate()
        with self.assertRaises(DplsError) as e:
            verify_sign1(parse_sign1(msg, CTY_PERM), other)
        self.assertEqual(e.exception.code, DplsErrorCode.SIGNATURE_INVALID)

    def test_hpke_round_trip_and_binding(self):
        sk, pk = x25519_generate()
        enc, ct = seal_base(pk, b'info', b'aad', b'k' * 32)
        self.assertEqual(open_base(sk, enc, b'info', b'aad', ct), b'k' * 32)
        self.assertIsNone(open_base(sk, enc, b'other', b'aad', ct))
        sk2, _ = x25519_generate()
        self.assertIsNone(open_base(sk2, enc, b'info', b'aad', ct))
        self.assertIsNone(open_base(sk, bytes(32), b'info', b'aad', ct))  # low-order point


class EdbTests(unittest.TestCase):
    def test_round_trip_tamper_and_truncation(self):
        with TempDir() as d:
            src, out, back = os.path.join(d, 'a.bin'), os.path.join(d, 'a.edb'), os.path.join(d, 'a.out')
            data = random_bytes(100000)
            write(src, data)
            dek = random_bytes(32)
            for alg in ('AES-256-GCM', 'ChaCha20-Poly1305'):
                encrypt_file(src, out, dek, 'asset', 'k1', alg=alg, chunk_size=4096)
                self.assertEqual(decrypt_to_bytes(out, dek), data)
                decrypt_file(out, back, dek)
                self.assertEqual(read(back), data)
                os.unlink(back)
                os.unlink(out)
            encrypt_file(src, out, dek, 'asset', 'k1', chunk_size=4096)
            raw = read(out)
            for name, bad in [('flip', raw[:-100] + bytes([raw[-100] ^ 1]) + raw[-99:]), ('truncate', raw[:-4096 - 16]),
                              ('append', raw + b'x'), ('header', raw[:20] + bytes([raw[20] ^ 1]) + raw[21:])]:
                write(out, bad)
                with self.assertRaises(DplsError, msg=name):
                    decrypt_file(out, back, dek)
                self.assertFalse(os.path.exists(back), name)
            write(out, raw)
            with self.assertRaises(DplsError):
                decrypt_to_bytes(out, random_bytes(32))
            write(src, b'')
            encrypt_file(src, out + '2', dek, 'asset', 'k1')
            self.assertEqual(decrypt_to_bytes(out + '2', dek), b'')


class LicenseTests(unittest.TestCase):
    def test_offline_activation_flow(self):
        pki = Pki()
        dev = generate_device_identity()
        req = verify_activation_request(create_activation_request(dev, 'agri', '2.0.0', 'win32', 'ORDER-1'))
        self.assertEqual(req['deviceId'], dev.device_id)
        dek = random_bytes(32)
        perm, _ = issue_permission(spec_for([dev]), [{'keyId': 'k1', 'assetId': 'a1', 'key': dek}], pki.creds)
        v = verify_permission(perm, pki.trust, 'agri', '2.0.0', dev.device_id)
        self.assertEqual(v.status, 'valid')
        self.assertEqual(unwrap_data_key(v.payload, dev.device_id, dev.kx_private, 'k1'), dek)
        other = generate_device_identity()
        with self.assertRaises(DplsError) as e:
            verify_permission(perm, pki.trust, 'agri', '2.0.0', other.device_id)
        self.assertEqual(e.exception.code, DplsErrorCode.DEVICE_UNAUTHORIZED)
        for kw, code in [({'product_id': 'maps'}, DplsErrorCode.PRODUCT_MISMATCH),
                         ({'product_version': '0.9'}, DplsErrorCode.VERSION_UNSUPPORTED),
                         ({'now': int(time.time()) + 40 * 86400}, DplsErrorCode.LICENSE_EXPIRED)]:
            args = dict(product_id='agri', product_version='2.0.0', device_id=dev.device_id)
            args.update(kw)
            with self.assertRaises(DplsError) as e:
                verify_permission(perm, pki.trust, **args)
            self.assertEqual(e.exception.code, code)
        self.assertEqual(verify_permission(perm, pki.trust, 'agri', now=int(time.time()) + 33 * 86400).status, 'grace')
        with self.assertRaises(DplsError):
            verify_permission(perm, Pki().trust, 'agri')
        tampered = bytearray(perm)
        tampered[len(tampered) // 2] ^= 1
        with self.assertRaises(DplsError):
            verify_permission(bytes(tampered), pki.trust, 'agri')

    def test_revocation_and_replay(self):
        pki = Pki()
        dev = generate_device_identity()
        perm, p = issue_permission(spec_for([dev]), [], pki.creds)
        now = int(time.time())
        rev1 = issue_revocation_list(1, now, [p['licenseId']], [], [], pki.creds)
        rev0 = issue_revocation_list(0, now, [], [], [], pki.creds)
        st = import_revocation_list(rev1, pki.trust, RevocationState())
        self.assertEqual(import_revocation_list(rev0, pki.trust, st).seq, 1)
        with self.assertRaises(DplsError) as e:
            verify_permission(perm, pki.trust, 'agri', device_id=dev.device_id, revocations=st)
        self.assertEqual(e.exception.code, DplsErrorCode.LICENSE_REVOKED)

    def test_revocation_union_revoked_keys_and_constraints(self):
        from dpls.license import IssuerCredentials, rebuild_revocations
        from dpls.trust import issue_certificate, key_id, verify_certificate
        pki = Pki()
        now = int(time.time())

        def second(issuer_id, constraints=None):
            priv, pub = ed25519_generate()
            cert = {'v': 1, 'issuerId': issuer_id, 'name': issuer_id, 'publicKey': pub, 'usages': ['revocation'],
                    'notBefore': now - 86400, 'notAfter': now + 86400}
            if constraints:
                cert['constraints'] = constraints
            cb = issue_certificate(cert, pki.root_priv, pki.root_pub)
            return IssuerCredentials(cb, verify_certificate(cb, pki.trust, 'revocation', now), priv)

        stolen = second('acme-k')
        kid = key_id(stolen.cert['publicKey']).hex()
        bogus = issue_revocation_list(2 ** 53 - 1, now, ['lic-victim'], [], [], stolen)
        genuine = issue_revocation_list(7, now, ['lic-stolen'], [], [kid], pki.creds)
        st = import_revocation_list(bogus, pki.trust, RevocationState())
        st = import_revocation_list(genuine, pki.trust, st)  # lower seq is still merged
        self.assertIn('lic-stolen', st.licenses)
        self.assertIs(import_revocation_list(genuine, pki.trust, st), st)
        with self.assertRaises(DplsError) as e:
            import_revocation_list(issue_revocation_list(9, now, ['x'], [], [], stolen), pki.trust, st)
        self.assertEqual(e.exception.code, DplsErrorCode.KEY_REVOKED)
        rebuilt = rebuild_revocations([bogus, genuine], pki.trust)
        self.assertEqual((rebuilt.seq, 'lic-victim' in rebuilt.licenses, 'lic-stolen' in rebuilt.licenses), (7, False, True))
        dist = second('dist:emea', {'products': ['agri']})
        with self.assertRaises(DplsError) as e:
            import_revocation_list(issue_revocation_list(1, now, [], [], ['00'], dist), pki.trust, RevocationState())
        self.assertEqual(e.exception.code, DplsErrorCode.ISSUER_UNTRUSTED)

    def test_distributor_constraints(self):
        pki = Pki(usages=('license',), constraints={'products': ['agri'], 'maxDevices': 1, 'maxValidityDays': 365})
        dev = generate_device_identity()
        issue_permission(spec_for([dev]), [], pki.creds)
        for over in [{'productId': 'maps'}, {'maxDevices': 2}, {'notAfter': None}]:
            with self.assertRaises(DplsError):
                issue_permission(spec_for([dev], **over), [], pki.creds)

    def test_versions(self):
        self.assertEqual(compare_versions('1.10.0', '1.9.9'), 1)
        self.assertEqual(compare_versions('2.0', '2.0.0'), 0)
        self.assertEqual(compare_versions('1.0.0-rc1', '1.0.1'), -1)


class VaultTests(unittest.TestCase):
    def test_vault_round_trip_and_tamper(self):
        with TempDir() as d:
            f = os.path.join(d, 'vault.cbor')
            v = KeyVault.create(f, 'correct horse battery', FAST_KDF)
            kid, pub = v.generate_signing_key('license-signing', 'lic')
            dek_id = v.generate_data_key('asset')
            v2 = KeyVault.open(f, 'correct horse battery')
            self.assertEqual(v2.public_key(kid), pub)
            self.assertEqual(len(v2.get_data_key(dek_id)), 32)
            self.assertEqual(len(v2.sign(kid, b'm')), 64)
            with self.assertRaises(DplsError):
                KeyVault.open(f, 'wrong passphrase!!')
            raw = bytearray(read(f))
            raw[raw.index(b'active')] ^= 1
            write(f, bytes(raw))
            with self.assertRaises(DplsError):
                KeyVault.open(f, 'correct horse battery')


class PackageTests(unittest.TestCase):
    def test_names(self):
        for n in ['a.edb', 'docs/readme.pdf']:
            self.assertTrue(safe_relative_name(n), n)
        for n in ['../x', '/x', 'C:x', 'a\\b', 'con', 'COM1.txt', 'a/./b', 'x.', 'a//b', '', 'a\x01']:
            self.assertFalse(safe_relative_name(n), n)

    def test_build_verify_install_update_and_rollback(self):
        pki = Pki()
        with TempDir() as d:
            write(os.path.join(d, 'src', 'a.edb'), b'A' * 1000)
            write(os.path.join(d, 'src', 'b.edb'), b'B' * 10)
            files = [{'path': os.path.join(d, 'src', n), 'name': 'data/' + n, 'role': 'resource'} for n in ('a.edb', 'b.edb')]
            full = os.path.join(d, 'p1.pkg')
            build_package('full', 'agri', '1.0.0', files, full, pki.creds)
            m = verify_package(full, pki.trust, 'agri')
            self.assertEqual(len(m['files']), 2)
            inst = os.path.join(d, 'install')
            self.assertEqual(install_package(full, inst, pki.trust, 'agri')['version'], '1.0.0')
            write(os.path.join(d, 'src', 'a.edb'), b'A2')
            upd = os.path.join(d, 'p2.upd')
            build_package('update', 'agri', '1.1.0', files[:1], upd, pki.creds, previous_version='1.0.0', removed=['data/b.edb'])
            st = install_package(upd, inst, pki.trust, 'agri')
            self.assertEqual(st['files'], ['data/a.edb'])
            self.assertEqual(read(os.path.join(inst, 'data', 'a.edb')), b'A2')
            self.assertFalse(os.path.exists(os.path.join(inst, 'data', 'b.edb')))
            with self.assertRaises(DplsError):
                install_package(full, inst, pki.trust, 'agri')  # rollback
            raw = read(upd)
            write(upd, raw[:-1] + bytes([raw[-1] ^ 1]))
            with self.assertRaises(DplsError):
                verify_package(upd, pki.trust, 'agri')
            with self.assertRaises(DplsError):
                verify_package(full, Pki().trust, 'agri')


if __name__ == '__main__':
    unittest.main()
