"""Key vault, file-compatible with src/core/vault.ts (FR-063..077).

{ v, kdf: {alg: 'argon2id', salt, m, t, p}, entries: [...], mac }
Argon2id(passphrase) -> HKDF -> AES-256-GCM entry key + HMAC key over the whole vault.
Private signing keys never leave the vault except through sign()/with_signing_key().
"""
import os
import time

from argon2.low_level import Type, hash_secret_raw

from . import cbor
from .errors import DplsErrorCode, fail
from .primitives import (aead_open, aead_seal, constant_time_equal, ed25519_generate, ed25519_sign, hkdf,
                         hmac_sha256, random_bytes)
from .trust import key_id

DEFAULT_KDF = {'m': 64 * 1024, 't': 3, 'p': 1}


def _derive(passphrase, salt, kdf):
    if len(passphrase) < 12:
        fail(DplsErrorCode.VAULT_BAD_PASSPHRASE, 'vault passphrase must be at least 12 characters')
    raw = hash_secret_raw(passphrase.encode('utf-8'), bytes(salt), time_cost=kdf['t'], memory_cost=kdf['m'],
                          parallelism=kdf['p'], hash_len=32, type=Type.ID, version=19)
    return hkdf(raw, salt, b'dpls-vault-v1 enc', 32), hkdf(raw, salt, b'dpls-vault-v1 mac', 32)


def _entry_aad(e):
    return cbor.encode(['dpls-vault-entry-v1', e['id'], e['kind'], e['publicKey'] if e['publicKey'] is not None else b''])


def _body(salt, kdf, entries):
    return {'v': 1, 'kdf': {'alg': 'argon2id', 'salt': salt, 'm': kdf['m'], 't': kdf['t'], 'p': kdf['p']}, 'entries': entries}


class KeyVault(object):
    def __init__(self, path, salt, kdf, enc, mac, entries):
        self._path, self._salt, self._kdf = path, salt, kdf
        self._enc, self._mac, self._entries = enc, mac, entries

    @classmethod
    def create(cls, path, passphrase, kdf=None):
        if os.path.exists(path):
            raise IOError('vault already exists: %s' % path)
        kdf = dict(kdf or DEFAULT_KDF)
        salt = random_bytes(16)
        enc, mac = _derive(passphrase, salt, kdf)
        v = cls(path, salt, kdf, enc, mac, [])
        v._save()
        return v

    @classmethod
    def open(cls, path, passphrase):
        try:
            with open(path, 'rb') as f:
                doc = cbor.decode(f.read())
        except ValueError as e:
            fail(DplsErrorCode.FORMAT_INVALID, 'vault unreadable: %s' % e)
        if not isinstance(doc, dict) or doc.get('v') != 1 or not isinstance(doc.get('kdf'), dict) or doc['kdf'].get('alg') != 'argon2id':
            fail(DplsErrorCode.FORMAT_UNSUPPORTED_VERSION, 'vault format')
        k = doc['kdf']
        kdf = {'m': k['m'], 't': k['t'], 'p': k['p']}
        enc, mac = _derive(passphrase, k['salt'], kdf)
        expect = hmac_sha256(mac, cbor.encode(_body(k['salt'], kdf, doc['entries'])))
        if not isinstance(doc.get('mac'), bytes) or not constant_time_equal(expect, doc['mac']):
            fail(DplsErrorCode.VAULT_BAD_PASSPHRASE, 'wrong passphrase or vault has been modified')
        return cls(path, k['salt'], kdf, enc, mac, doc['entries'])

    def _unlocked(self):
        if self._enc is None:
            fail(DplsErrorCode.VAULT_LOCKED, 'vault is locked')
        return self._enc, self._mac

    def _save(self):
        _, mac = self._unlocked()
        body = _body(self._salt, self._kdf, self._entries)
        body['mac'] = hmac_sha256(mac, cbor.encode(_body(self._salt, self._kdf, self._entries)))
        tmp = '%s.%s.tmp' % (self._path, random_bytes(4).hex())
        with open(tmp, 'wb') as f:
            f.write(cbor.encode(body))
        os.replace(tmp, self._path)

    def lock(self):
        self._enc = self._mac = None

    def _add(self, kind, label, secret, public_key, expires_at=None, replaces=None):
        enc, _ = self._unlocked()
        kid = key_id(public_key).hex() if public_key else random_bytes(16).hex()
        if any(e['id'] == kid for e in self._entries):
            raise ValueError('key id collision: %s' % kid)
        e = {'id': kid, 'kind': kind, 'label': label, 'publicKey': public_key}
        nonce = random_bytes(12)
        e.update({'createdAt': int(time.time()), 'expiresAt': expires_at, 'status': 'active', 'replaces': replaces,
                  'nonce': nonce, 'sealed': aead_seal('AES-256-GCM', enc, nonce, secret, _entry_aad(e))})
        self._entries.append(e)
        self._save()
        return kid

    def _secret(self, kid):
        enc, _ = self._unlocked()
        e = next((x for x in self._entries if x['id'] == kid), None)
        if e is None:
            fail(DplsErrorCode.KEY_UNKNOWN, 'no key %s' % kid)
        if e['status'] == 'offline':
            fail(DplsErrorCode.KEY_OFFLINE, 'key %s is held offline; sign with it on the offline machine' % kid)
        s = aead_open('AES-256-GCM', enc, e['nonce'], e['sealed'], _entry_aad(e))
        if s is None:
            fail(DplsErrorCode.INTEGRITY_FAILED, 'key %s failed integrity check' % kid)
        return e, s

    @staticmethod
    def _usable(e, for_new_work):
        if e['status'] == 'revoked':
            fail(DplsErrorCode.KEY_REVOKED, 'key %s is revoked' % e['id'])
        if for_new_work and e['status'] == 'retired':
            fail(DplsErrorCode.KEY_REVOKED, 'key %s is retired; use its replacement' % e['id'])
        if for_new_work and e['expiresAt'] is not None and time.time() > e['expiresAt']:
            fail(DplsErrorCode.KEY_REVOKED, 'key %s has expired' % e['id'])

    def generate_signing_key(self, kind, label, expires_at=None):
        priv, pub = ed25519_generate()
        return self._add(kind, label, priv, pub, expires_at), pub

    def generate_data_key(self, label):
        return self._add('dek', label, random_bytes(32), None)

    def sign(self, kid, message):
        e, s = self._secret(kid)
        if e['kind'] == 'dek':
            raise ValueError('cannot sign with a data key')
        self._usable(e, True)
        return ed25519_sign(s, message)

    def with_signing_key(self, kid, fn):
        e, s = self._secret(kid)
        if e['kind'] == 'dek' or not e['publicKey']:
            raise ValueError('not a signing key')
        self._usable(e, True)
        return fn(s, e['publicKey'])

    def get_data_key(self, kid):
        e, s = self._secret(kid)
        if e['kind'] != 'dek':
            raise ValueError('not a data key')
        self._usable(e, False)
        return s

    def public_key(self, kid):
        e = next((x for x in self._entries if x['id'] == kid), None)
        if e is None or not e['publicKey']:
            fail(DplsErrorCode.KEY_UNKNOWN, 'no signing key %s' % kid)
        return e['publicKey']

    def list(self):
        return [{'id': e['id'], 'kind': e['kind'], 'label': e['label'],
                 'publicKey': e['publicKey'].hex() if e['publicKey'] else None, 'status': e['status'],
                 'createdAt': e['createdAt'], 'expiresAt': e['expiresAt'], 'replaces': e['replaces']} for e in self._entries]
