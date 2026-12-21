""".edb encrypted container (FR-041..061), identical to src/core/edb.ts.

magic "DPLSEDB\\x01" | u32 header length | CBOR header | STREAM chunks.
Chunk nonce = prefix(7) || u32 BE index || last flag; AAD = magic || length || header.
"""
import hashlib
import os
import struct

from . import cbor
from .cbor import is_int
from .errors import DplsErrorCode, fail
from .primitives import AEAD_TAG_LEN, aead_open, aead_seal, random_bytes

EDB_MAGIC = b'DPLSEDB\x01'
EDB_FORMAT_VERSION = 1
DEFAULT_CHUNK = 1024 * 1024
MAX_CHUNK = 16 * 1024 * 1024
MAX_HEADER = 64 * 1024


def _nonce(prefix, index, last):
    return bytes(prefix) + struct.pack('>I', index) + (b'\x01' if last else b'\x00')


def _hash_file(path):
    h, size = hashlib.sha256(), 0
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(DEFAULT_CHUNK), b''):
            h.update(block)
            size += len(block)
    return size, h.digest()


def atomic_write(dest, writer):
    """Write to a temp file next to dest, fsync, then rename: no half-written outputs (FR-058)."""
    d = os.path.dirname(os.path.abspath(dest))
    tmp = os.path.join(d, '.%s.%s.partial' % (os.path.basename(dest), random_bytes(6).hex()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
    try:
        with os.fdopen(fd, 'wb') as out:
            writer(out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def encrypt_file(src, dest, dek, asset_id, key_id, alg='AES-256-GCM', chunk_size=DEFAULT_CHUNK, meta=None, on_progress=None):
    if os.path.abspath(src) == os.path.abspath(dest):
        raise ValueError('Refusing to overwrite the source file')
    if chunk_size < 1 or chunk_size > MAX_CHUNK:
        raise ValueError('chunk size out of range')
    size, digest = _hash_file(src)
    header = {'v': EDB_FORMAT_VERSION, 'alg': alg, 'keyId': key_id, 'assetId': asset_id, 'chunk': chunk_size,
              'np': random_bytes(7), 'size': size, 'ptSha256': digest}
    if meta:
        header['meta'] = dict(meta)
    hdr = cbor.encode(header)
    aad = EDB_MAGIC + struct.pack('>I', len(hdr)) + hdr
    chunks = max(1, -(-size // chunk_size))

    def write(out):
        out.write(aad)
        done = 0
        with open(src, 'rb') as f:
            for i in range(chunks):
                block = f.read(chunk_size)
                out.write(aead_seal(alg, dek, _nonce(header['np'], i, i == chunks - 1), block, aad))
                done += len(block)
                if on_progress:
                    on_progress(done, size)
        if done != size:
            raise IOError('source file changed during encryption')

    atomic_write(dest, write)
    return header


def read_edb_header(path):
    with open(path, 'rb') as f:
        pre = f.read(12)
        if len(pre) != 12 or pre[:8] != EDB_MAGIC:
            fail(DplsErrorCode.FORMAT_INVALID, 'not a DPLS .edb file')
        n = struct.unpack('>I', pre[8:])[0]
        if n > MAX_HEADER:
            fail(DplsErrorCode.FORMAT_INVALID, 'header too large')
        hdr = f.read(n)
    if len(hdr) != n:
        fail(DplsErrorCode.FORMAT_INVALID, 'truncated header')
    try:
        h = cbor.decode(hdr)
    except ValueError as e:
        fail(DplsErrorCode.FORMAT_INVALID, 'bad header: %s' % e)
    if not isinstance(h, dict) or h.get('v') != EDB_FORMAT_VERSION:
        fail(DplsErrorCode.FORMAT_UNSUPPORTED_VERSION, 'edb version %s' % (h.get('v') if isinstance(h, dict) else '?'))
    if h.get('alg') not in ('AES-256-GCM', 'ChaCha20-Poly1305'):
        fail(DplsErrorCode.FORMAT_INVALID, 'unknown algorithm')
    if not is_int(h.get('chunk')) or h['chunk'] < 1 or h['chunk'] > MAX_CHUNK:
        fail(DplsErrorCode.FORMAT_INVALID, 'bad chunk size')
    if not isinstance(h.get('np'), bytes) or len(h['np']) != 7:
        fail(DplsErrorCode.FORMAT_INVALID, 'bad nonce prefix')
    if not is_int(h.get('size')) or h['size'] < 0:
        fail(DplsErrorCode.FORMAT_INVALID, 'bad size')
    if not isinstance(h.get('keyId'), str) or not isinstance(h.get('ptSha256'), bytes):
        fail(DplsErrorCode.FORMAT_INVALID, 'bad header fields')
    return h, pre + hdr


def _decrypt_stream(src, dek, sink):
    header, aad = read_edb_header(src)
    chunk = header['chunk']
    chunks = max(1, -(-header['size'] // chunk))
    h, total = hashlib.sha256(), 0
    with open(src, 'rb') as f:
        f.seek(len(aad))
        for i in range(chunks):
            last = i == chunks - 1
            want = (header['size'] - chunk * (chunks - 1) if last else chunk) + AEAD_TAG_LEN
            block = f.read(want)
            if len(block) != want:
                fail(DplsErrorCode.INTEGRITY_FAILED, 'truncated ciphertext')
            pt = aead_open(header['alg'], dek, _nonce(header['np'], i, last), block, aad)
            if pt is None:
                fail(DplsErrorCode.DECRYPTION_FAILED, 'chunk %d failed authentication (wrong key or tampered data)' % i)
            h.update(pt)
            total += len(pt)
            if sink:
                sink(pt)
        if f.read(1):
            fail(DplsErrorCode.INTEGRITY_FAILED, 'trailing data after final chunk')
    if total != header['size'] or h.digest() != header['ptSha256']:
        fail(DplsErrorCode.INTEGRITY_FAILED, 'plaintext digest mismatch')
    return header


def decrypt_file(src, dest, dek):
    """Decrypt to dest atomically; dest=None only verifies (FR-055)."""
    if dest is None:
        return _decrypt_stream(src, dek, None)
    result = {}
    atomic_write(dest, lambda out: result.setdefault('h', _decrypt_stream(src, dek, out.write)))
    return result['h']


def decrypt_to_bytes(src, dek, max_bytes=256 * 1024 * 1024):
    header, _ = read_edb_header(src)
    if header['size'] > max_bytes:
        fail(DplsErrorCode.FORMAT_INVALID, 'resource too large for in-memory read')
    out = bytearray()
    try:
        _decrypt_stream(src, dek, out.extend)
    except BaseException:
        for i in range(len(out)):
            out[i] = 0
        raise
    return bytes(out)
