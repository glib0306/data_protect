"""Signed packages (.pkg / .upd), identical to src/core/pkg.ts (FR-185..198)."""
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import time

from .cbor import is_int
from .cose import CTY_MANIFEST, parse_sign1, sign1, verify_sign1
from .errors import DplsErrorCode, fail
from .license import compare_versions
from .primitives import random_bytes
from .trust import key_id, verify_certificate

PKG_MAGIC = b'DPLSPKG\x01'
MAX_MANIFEST = 4 * 1024 * 1024
MAX_FILES = 10000
_BAD_CHARS = re.compile(r'[\\:*?"<>|\x00-\x1f]')
_RESERVED = re.compile(r'^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$', re.IGNORECASE | re.DOTALL)


def safe_relative_name(name):
    if not isinstance(name, str) or not name:
        return False
    if len(name.encode('utf-16-le')) // 2 > 240:  # same limit as JavaScript string length
        return False
    if _BAD_CHARS.search(name) or name.startswith('/'):
        return False
    for seg in name.split('/'):
        if not seg or seg in ('.', '..') or _RESERVED.match(seg) or seg[-1] in '. ':
            return False
    return True


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.digest()


def build_package(kind, product_id, version, files, dest, issuer, previous_version=None, min_sdk_version=None,
                  allow_rollback=False, removed=(), notes=None):
    """files: list of dicts {path, name, role, assetId?}."""
    if 'package' not in issuer.cert['usages']:
        raise ValueError('issuer certificate is not authorised to sign packages')
    if kind == 'update' and not previous_version:
        raise ValueError('an update needs previousVersion')
    if previous_version and compare_versions(version, previous_version) <= 0:
        raise ValueError('version must be newer than previousVersion')
    seen = set()
    for f in files:
        if not safe_relative_name(f['name']):
            raise ValueError('unsafe file name in package: %s' % f['name'])
        if f['name'].lower() in seen:
            raise ValueError('duplicate file name: %s' % f['name'])
        seen.add(f['name'].lower())
    for r in removed:
        if not safe_relative_name(r):
            raise ValueError('unsafe removed name: %s' % r)
    entries = []
    for f in files:
        e = {'name': f['name'], 'size': os.path.getsize(f['path']), 'sha256': _sha256_file(f['path']), 'role': f['role']}
        if f.get('assetId'):
            e['assetId'] = f['assetId']
        entries.append(e)
    m = {'v': 1, 'packageId': random_bytes(16).hex(), 'kind': kind, 'productId': product_id, 'version': version,
         'allowRollback': bool(allow_rollback), 'issuerId': issuer.cert['issuerId'], 'issuedAt': int(time.time()),
         'files': entries, 'removed': list(removed)}
    if previous_version:
        m['previousVersion'] = previous_version
    if min_sdk_version:
        m['minSdkVersion'] = min_sdk_version
    if notes:
        m['notes'] = notes
    signed = sign1(CTY_MANIFEST, m, key_id(issuer.cert['publicKey']), issuer.private_key, {'dpls.cert': issuer.certificate})
    tmp = '%s.%s.partial' % (dest, random_bytes(4).hex())
    try:
        with open(tmp, 'xb') as out:
            out.write(PKG_MAGIC + struct.pack('>I', len(signed)) + signed)
            for f in files:
                with open(f['path'], 'rb') as src:
                    shutil.copyfileobj(src, out, 1 << 20)
            out.flush()
            os.fsync(out.fileno())
        for f, e in zip(files, entries):
            if _sha256_file(f['path']) != e['sha256']:
                raise IOError('%s changed while the package was built' % f['name'])
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return m


def _read_manifest(path):
    with open(path, 'rb') as f:
        head = f.read(12)
        if len(head) != 12 or head[:8] != PKG_MAGIC:
            fail(DplsErrorCode.FORMAT_INVALID, 'not a DPLS package')
        n = struct.unpack('>I', head[8:])[0]
        if n > MAX_MANIFEST:
            fail(DplsErrorCode.FORMAT_INVALID, 'manifest too large')
        mb = f.read(n)
    if len(mb) != n:
        fail(DplsErrorCode.FORMAT_INVALID, 'truncated manifest')
    signed = parse_sign1(mb, CTY_MANIFEST)
    if not isinstance(signed.payload, dict):
        fail(DplsErrorCode.FORMAT_INVALID, 'malformed manifest')
    return signed.payload, signed, 12 + n


def _verify(path, trust, product_id, sdk_version, staging):
    m, signed, offset = _read_manifest(path)
    cert_bytes = signed.unprotected.get('dpls.cert')
    if not isinstance(cert_bytes, bytes):
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'package carries no issuer certificate')
    issuer = verify_certificate(cert_bytes, trust, 'package', m['issuedAt'] if is_int(m.get('issuedAt')) else 0)
    if key_id(issuer['publicKey']) != signed.kid:
        fail(DplsErrorCode.SIGNATURE_INVALID, 'kid does not match certificate')
    verify_sign1(signed, issuer['publicKey'])
    if m.get('v') != 1 or not isinstance(m.get('files'), list) or not isinstance(m.get('removed'), list) or len(m['files']) > MAX_FILES:
        fail(DplsErrorCode.FORMAT_INVALID, 'malformed manifest')
    if m.get('issuerId') != issuer['issuerId']:
        fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuerId does not match certificate')
    if m.get('productId') != product_id:
        fail(DplsErrorCode.PRODUCT_MISMATCH, 'package is for %s' % m.get('productId'))
    if sdk_version and m.get('minSdkVersion') and compare_versions(sdk_version, m['minSdkVersion']) < 0:
        fail(DplsErrorCode.VERSION_UNSUPPORTED, 'package needs SDK >= %s' % m['minSdkVersion'])
    seen, total = set(), 0
    for f in m['files']:
        if not isinstance(f, dict) or not safe_relative_name(f.get('name')) or f['name'].lower() in seen:
            fail(DplsErrorCode.FORMAT_INVALID, 'unsafe or duplicate file name: %s' % (f.get('name') if isinstance(f, dict) else '?'))
        if not is_int(f.get('size')) or f['size'] < 0 or not isinstance(f.get('sha256'), bytes) or len(f['sha256']) != 32:
            fail(DplsErrorCode.FORMAT_INVALID, 'bad entry %s' % f['name'])
        seen.add(f['name'].lower())
        total += f['size']
    for r in m['removed']:
        if not safe_relative_name(r):
            fail(DplsErrorCode.FORMAT_INVALID, 'unsafe removed name: %s' % r)
    if os.path.getsize(path) != offset + total:
        fail(DplsErrorCode.INTEGRITY_FAILED, 'package size does not match its manifest (truncated or padded)')
    with open(path, 'rb') as src:
        src.seek(offset)
        for f in m['files']:
            h = hashlib.sha256()
            out = None
            if staging:
                target = os.path.join(staging, *f['name'].split('/'))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                out = open(target, 'xb')
            try:
                left = f['size']
                while left > 0:
                    b = src.read(min(1 << 20, left))
                    if not b:
                        fail(DplsErrorCode.INTEGRITY_FAILED, 'unexpected end of package')
                    h.update(b)
                    if out:
                        out.write(b)
                    left -= len(b)
            finally:
                if out:
                    out.close()
            if h.digest() != f['sha256']:
                fail(DplsErrorCode.INTEGRITY_FAILED, '%s does not match its signed hash' % f['name'])
    return m


def verify_package(path, trust, product_id, sdk_version=None):
    return _verify(path, trust, product_id, sdk_version, None)


def install_package(path, install_dir, trust, product_id, sdk_version=None):
    """Verify, stage, then swap into install_dir. Same rules and state file as the TypeScript SDK."""
    os.makedirs(install_dir, exist_ok=True)
    state_file = os.path.join(install_dir, '.dpls-install.json')
    current = None
    if os.path.exists(state_file):
        with open(state_file, 'r', encoding='utf-8') as fh:
            current = json.load(fh)
        # The state file says what a full install moves away: a name that escapes the folder is never acted on.
        if (not isinstance(current, dict) or not isinstance(current.get('files'), list) or not isinstance(current.get('version'), str)
                or not all(safe_relative_name(n) for n in current['files'])):
            fail(DplsErrorCode.FORMAT_INVALID, '.dpls-install.json is malformed or lists an unsafe file name')
    preview, _, _ = _read_manifest(path)
    if current:
        if current['packageId'] == preview.get('packageId'):
            fail(DplsErrorCode.FORMAT_INVALID, 'this package is already installed')
        if compare_versions(preview['version'], current['version']) <= 0 and not preview.get('allowRollback'):
            fail(DplsErrorCode.VERSION_UNSUPPORTED, 'refusing to replace %s with %s (rollback not allowed)' % (current['version'], preview['version']))
    if preview.get('kind') == 'update' and (not current or current['version'] != preview.get('previousVersion')):
        fail(DplsErrorCode.VERSION_UNSUPPORTED, 'update applies to %s; installed: %s' % (preview.get('previousVersion'), current['version'] if current else 'nothing'))
    staging = os.path.join(install_dir, '.staging-' + random_bytes(4).hex())
    os.mkdir(staging)
    try:
        m = _verify(path, trust, product_id, sdk_version, staging)
        if m['packageId'] != preview['packageId']:
            fail(DplsErrorCode.INTEGRITY_FAILED, 'package changed during installation')
        backup = os.path.join(install_dir, '.previous-' + random_bytes(4).hex())
        os.mkdir(backup)
        moved = []
        try:
            replace = (current or {}).get('files', []) if m['kind'] == 'full' else list(m['removed']) + [f['name'] for f in m['files']]
            for name in replace:
                p = os.path.join(install_dir, *name.split('/'))
                if not os.path.exists(p):
                    continue
                b = os.path.join(backup, *name.split('/'))
                os.makedirs(os.path.dirname(b), exist_ok=True)
                os.rename(p, b)
                moved.append((b, p))
            for f in m['files']:
                to = os.path.join(install_dir, *f['name'].split('/'))
                os.makedirs(os.path.dirname(to), exist_ok=True)
                os.rename(os.path.join(staging, *f['name'].split('/')), to)
        except BaseException:
            for frm, to in reversed(moved):
                os.rename(frm, to)
            raise
        shutil.rmtree(backup, ignore_errors=True)
        if m['kind'] == 'full':
            files = [f['name'] for f in m['files']]
        else:
            files = [n for n in (current or {}).get('files', []) if n not in m['removed']]
            for f in m['files']:
                if f['name'] not in files:
                    files.append(f['name'])
        state = {'productId': m['productId'], 'version': m['version'], 'packageId': m['packageId'], 'files': files,
                 'installedAt': datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (datetime.datetime.utcnow().microsecond // 1000)}
        with open(state_file + '.tmp', 'w', encoding='utf-8') as fh:
            json.dump(state, fh, indent=2)
        os.replace(state_file + '.tmp', state_file)
        return state
    finally:
        shutil.rmtree(staging, ignore_errors=True)
