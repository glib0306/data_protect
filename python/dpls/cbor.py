"""Deterministic CBOR (RFC 8949 §4.2.1), byte-for-byte identical to src/core/cbor.ts.

Supported: integers within +/-(2**53 - 1), bytes, str, list, dict (str or int keys),
bool and None. Floats, tags and indefinite lengths are rejected. The decoder
rejects non-shortest lengths, unsorted or duplicate keys and trailing bytes, so
every accepted input has exactly one encoding.
"""
import struct

MAX_DEPTH = 32
MAX_ITEMS = 1000000
MAX_SAFE = 2 ** 53 - 1


class CborDecodeError(ValueError):
    pass


def _head(major, n):
    if not isinstance(n, int) or n < 0 or n > MAX_SAFE:
        raise ValueError('CBOR: length/int out of range')
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 0x100:
        return bytes([m | 24, n])
    if n < 0x10000:
        return bytes([m | 25]) + struct.pack('>H', n)
    if n < 0x100000000:
        return bytes([m | 26]) + struct.pack('>I', n)
    return bytes([m | 27]) + struct.pack('>Q', n)


def encode(value):
    out = []
    _enc(value, out, 0)
    return b''.join(out)


def _enc(v, out, depth):
    if depth > MAX_DEPTH:
        raise ValueError('CBOR: nesting too deep')
    if v is None:
        out.append(b'\xf6')
    elif v is True:
        out.append(b'\xf5')
    elif v is False:
        out.append(b'\xf4')
    elif isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise TypeError('CBOR: only safe integers supported, got %r' % v)
        out.append(_head(0, v) if v >= 0 else _head(1, -1 - v))
    elif isinstance(v, str):
        b = v.encode('utf-8')
        out.append(_head(3, len(b)))
        out.append(b)
    elif isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        out.append(_head(2, len(b)))
        out.append(b)
    elif isinstance(v, (list, tuple)):
        out.append(_head(4, len(v)))
        for item in v:
            _enc(item, out, depth + 1)
    elif isinstance(v, dict):
        entries = []
        for k, val in v.items():
            if isinstance(k, bool) or not isinstance(k, (str, int)):
                raise TypeError('CBOR: map keys must be str or int')
            vparts = []
            _enc(val, vparts, depth + 1)
            entries.append((encode(k), b''.join(vparts)))
        entries.sort(key=lambda e: e[0])
        for i in range(1, len(entries)):
            if entries[i - 1][0] == entries[i][0]:
                raise ValueError('CBOR: duplicate map key')
        out.append(_head(5, len(entries)))
        for kb, vb in entries:
            out.append(kb)
            out.append(vb)
    else:
        raise TypeError('CBOR: unsupported type %s' % type(v).__name__)


def decode(buf):
    buf = bytes(buf)
    st = [0, 0]  # pos, items
    v = _dec(buf, st, 0)
    if st[0] != len(buf):
        raise CborDecodeError('CBOR: trailing bytes')
    return v


def _need(buf, st, n):
    if st[0] + n > len(buf):
        raise CborDecodeError('CBOR: truncated')


def _read_len(buf, st, info):
    if info < 24:
        return info
    if info == 24:
        _need(buf, st, 1)
        n = buf[st[0]]
        st[0] += 1
        if n < 24:
            raise CborDecodeError('CBOR: non-shortest length')
    elif info == 25:
        _need(buf, st, 2)
        n = struct.unpack_from('>H', buf, st[0])[0]
        st[0] += 2
        if n < 0x100:
            raise CborDecodeError('CBOR: non-shortest length')
    elif info == 26:
        _need(buf, st, 4)
        n = struct.unpack_from('>I', buf, st[0])[0]
        st[0] += 4
        if n < 0x10000:
            raise CborDecodeError('CBOR: non-shortest length')
    elif info == 27:
        _need(buf, st, 8)
        n = struct.unpack_from('>Q', buf, st[0])[0]
        st[0] += 8
        if n > MAX_SAFE:
            raise CborDecodeError('CBOR: integer exceeds safe range')
        if n < 0x100000000:
            raise CborDecodeError('CBOR: non-shortest length')
    else:
        raise CborDecodeError('CBOR: indefinite/reserved length not supported')
    return n


def _dec(buf, st, depth):
    if depth > MAX_DEPTH:
        raise CborDecodeError('CBOR: nesting too deep')
    st[1] += 1
    if st[1] > MAX_ITEMS:
        raise CborDecodeError('CBOR: too many items')
    if st[0] >= len(buf):
        raise CborDecodeError('CBOR: truncated')
    ib = buf[st[0]]
    st[0] += 1
    major, info = ib >> 5, ib & 0x1f
    if major == 0:
        return _read_len(buf, st, info)
    if major == 1:
        return -1 - _read_len(buf, st, info)
    if major in (2, 3):
        n = _read_len(buf, st, info)
        if st[0] + n > len(buf):
            raise CborDecodeError('CBOR: truncated string')
        s = buf[st[0]:st[0] + n]
        st[0] += n
        if major == 2:
            return s
        try:
            return s.decode('utf-8')
        except UnicodeDecodeError:
            raise CborDecodeError('CBOR: invalid UTF-8')
    if major == 4:
        n = _read_len(buf, st, info)
        if n > len(buf) - st[0]:
            raise CborDecodeError('CBOR: array length exceeds input')
        return [_dec(buf, st, depth + 1) for _ in range(n)]
    if major == 5:
        n = _read_len(buf, st, info)
        if n * 2 > len(buf) - st[0]:
            raise CborDecodeError('CBOR: map length exceeds input')
        out = {}
        prev = None
        for _ in range(n):
            start = st[0]
            k = _dec(buf, st, depth + 1)
            kb = buf[start:st[0]]
            if isinstance(k, bool) or not isinstance(k, (str, int)):
                raise CborDecodeError('CBOR: unsupported map key type')
            if prev is not None and prev >= kb:
                raise CborDecodeError('CBOR: map keys not in canonical order')
            prev = kb
            out[k] = _dec(buf, st, depth + 1)
        return out
    if major == 7:
        if info == 20:
            return False
        if info == 21:
            return True
        if info == 22:
            return None
        raise CborDecodeError('CBOR: unsupported simple/float value')
    raise CborDecodeError('CBOR: tags not supported')


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and abs(v) <= MAX_SAFE
