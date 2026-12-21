/**
 * Minimal deterministic CBOR (RFC 8949 §4.2.1 "core deterministic encoding").
 *
 * Supported types: unsigned/negative integers (safe-integer range), byte
 * strings (Buffer/Uint8Array), text strings, arrays, maps (plain objects with
 * string keys, or Map with string|number keys), booleans and null.
 * Floats, tags and indefinite lengths are deliberately unsupported: DPLS
 * formats do not need them and rejecting them shrinks the parser attack
 * surface (TEST-007).
 *
 * The decoder is strict: it rejects non-shortest-form lengths, unsorted or
 * duplicate map keys, trailing bytes and excessive nesting, so every accepted
 * input has exactly one byte representation.
 */

export type CborValue =
  | number
  | string
  | boolean
  | null
  | Buffer
  | CborValue[]
  | Map<string | number, CborValue>
  | { [key: string]: CborValue };

const MAX_DEPTH = 32;
const MAX_ITEMS = 1_000_000;

function head(major: number, len: number): Buffer {
  if (!Number.isSafeInteger(len) || len < 0) throw new RangeError('CBOR: length/int out of range');
  const m = major << 5;
  if (len < 24) return Buffer.from([m | len]);
  if (len < 0x100) return Buffer.from([m | 24, len]);
  if (len < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(len, 1);
    return b;
  }
  if (len < 0x100000000) {
    const b = Buffer.alloc(5);
    b[0] = m | 26;
    b.writeUInt32BE(len, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = m | 27;
  b.writeUInt32BE(Math.floor(len / 0x100000000), 1);
  b.writeUInt32BE(len >>> 0, 5);
  return b;
}

function compareBytes(a: Buffer, b: Buffer): number {
  // Deterministic encoding sorts map keys by bytewise lexicographic order of their encodings.
  return Buffer.compare(a, b);
}

export function encode(value: CborValue): Buffer {
  const parts: Buffer[] = [];
  enc(value, parts, 0);
  return Buffer.concat(parts);
}

function enc(v: CborValue, out: Buffer[], depth: number): void {
  if (depth > MAX_DEPTH) throw new RangeError('CBOR: nesting too deep');
  if (v === null) {
    out.push(Buffer.from([0xf6]));
  } else if (v === true) {
    out.push(Buffer.from([0xf5]));
  } else if (v === false) {
    out.push(Buffer.from([0xf4]));
  } else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new TypeError(`CBOR: only safe integers supported, got ${v}`);
    out.push(v >= 0 ? head(0, v) : head(1, -1 - v));
  } else if (typeof v === 'string') {
    const b = Buffer.from(v, 'utf8');
    out.push(head(3, b.length), b);
  } else if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    const b = Buffer.from(v as Uint8Array);
    out.push(head(2, b.length), b);
  } else if (Array.isArray(v)) {
    out.push(head(4, v.length));
    for (const item of v) enc(item, out, depth + 1);
  } else {
    const entries: [string | number, CborValue][] =
      v instanceof Map ? Array.from(v.entries()) : Object.entries(v).filter(([, x]) => x !== undefined);
    const encoded = entries.map(([k, val]) => {
      const kb = encode(k as CborValue);
      const vparts: Buffer[] = [];
      enc(val, vparts, depth + 1);
      return { kb, vb: Buffer.concat(vparts) };
    });
    encoded.sort((a, b) => compareBytes(a.kb, b.kb));
    for (let i = 1; i < encoded.length; i++) {
      if (compareBytes(encoded[i - 1].kb, encoded[i].kb) === 0) throw new Error('CBOR: duplicate map key');
    }
    out.push(head(5, encoded.length));
    for (const e of encoded) out.push(e.kb, e.vb);
  }
}

export class CborDecodeError extends Error {}

/**
 * Decode a single deterministic CBOR item. Maps whose keys are all strings
 * decode to plain objects; maps with any integer key decode to Map.
 */
export function decode(buf: Buffer): CborValue {
  const state = { pos: 0, items: 0 };
  const v = dec(buf, state, 0);
  if (state.pos !== buf.length) throw new CborDecodeError('CBOR: trailing bytes');
  return v;
}

function readLen(buf: Buffer, st: { pos: number }, info: number): number {
  const need = (n: number) => {
    if (st.pos + n > buf.length) throw new CborDecodeError('CBOR: truncated');
  };
  if (info < 24) return info;
  let n: number;
  if (info === 24) {
    need(1);
    n = buf[st.pos];
    st.pos += 1;
    if (n < 24) throw new CborDecodeError('CBOR: non-shortest length');
  } else if (info === 25) {
    need(2);
    n = buf.readUInt16BE(st.pos);
    st.pos += 2;
    if (n < 0x100) throw new CborDecodeError('CBOR: non-shortest length');
  } else if (info === 26) {
    need(4);
    n = buf.readUInt32BE(st.pos);
    st.pos += 4;
    if (n < 0x10000) throw new CborDecodeError('CBOR: non-shortest length');
  } else if (info === 27) {
    need(8);
    const hi = buf.readUInt32BE(st.pos);
    const lo = buf.readUInt32BE(st.pos + 4);
    st.pos += 8;
    n = hi * 0x100000000 + lo;
    if (!Number.isSafeInteger(n)) throw new CborDecodeError('CBOR: integer exceeds safe range');
    if (n < 0x100000000) throw new CborDecodeError('CBOR: non-shortest length');
  } else {
    throw new CborDecodeError('CBOR: indefinite/reserved length not supported');
  }
  return n;
}

function dec(buf: Buffer, st: { pos: number; items: number }, depth: number): CborValue {
  if (depth > MAX_DEPTH) throw new CborDecodeError('CBOR: nesting too deep');
  if (++st.items > MAX_ITEMS) throw new CborDecodeError('CBOR: too many items');
  if (st.pos >= buf.length) throw new CborDecodeError('CBOR: truncated');
  const ib = buf[st.pos++];
  const major = ib >> 5;
  const info = ib & 0x1f;
  switch (major) {
    case 0:
      return readLen(buf, st, info);
    case 1:
      return -1 - readLen(buf, st, info);
    case 2:
    case 3: {
      const len = readLen(buf, st, info);
      if (st.pos + len > buf.length) throw new CborDecodeError('CBOR: truncated string');
      const slice = buf.slice(st.pos, st.pos + len);
      st.pos += len;
      if (major === 2) return Buffer.from(slice);
      const s = slice.toString('utf8');
      if (!Buffer.from(s, 'utf8').equals(slice)) throw new CborDecodeError('CBOR: invalid UTF-8');
      return s;
    }
    case 4: {
      const len = readLen(buf, st, info);
      if (len > buf.length - st.pos) throw new CborDecodeError('CBOR: array length exceeds input');
      const arr: CborValue[] = [];
      for (let i = 0; i < len; i++) arr.push(dec(buf, st, depth + 1));
      return arr;
    }
    case 5: {
      const len = readLen(buf, st, info);
      if (len * 2 > buf.length - st.pos) throw new CborDecodeError('CBOR: map length exceeds input');
      const entries: [string | number, CborValue][] = [];
      let prevKey: Buffer | null = null;
      let allString = true;
      for (let i = 0; i < len; i++) {
        const kStart = st.pos;
        const k = dec(buf, st, depth + 1);
        const kBytes = buf.slice(kStart, st.pos);
        if (typeof k !== 'string' && typeof k !== 'number') throw new CborDecodeError('CBOR: unsupported map key type');
        if (typeof k !== 'string') allString = false;
        if (prevKey && Buffer.compare(prevKey, kBytes) >= 0) throw new CborDecodeError('CBOR: map keys not in canonical order');
        prevKey = kBytes;
        entries.push([k, dec(buf, st, depth + 1)]);
      }
      if (allString) {
        const obj: { [k: string]: CborValue } = Object.create(null);
        for (const [k, v] of entries) obj[k as string] = v;
        return obj;
      }
      return new Map(entries);
    }
    case 7:
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new CborDecodeError('CBOR: unsupported simple/float value');
    default:
      throw new CborDecodeError('CBOR: tags not supported');
  }
}
