package com.dpls.sdk;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Deterministic CBOR (RFC 8949 §4.2.1), byte-for-byte identical to src/core/cbor.ts.
 *
 * Java types: Long (integers within +/-(2^53 - 1)), byte[], String, List, Map
 * (String or Long keys), Boolean and null. Floats, tags and indefinite lengths
 * are rejected; the decoder rejects non-shortest lengths, unsorted or duplicate
 * map keys and trailing bytes.
 */
public final class Cbor {
    static final long MAX_SAFE = (1L << 53) - 1;
    private static final int MAX_DEPTH = 32;
    private static final int MAX_ITEMS = 1_000_000;

    private Cbor() {}

    // ------------------------------------------------------------ encode

    public static byte[] encode(Object v) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        enc(v, out, 0);
        return out.toByteArray();
    }

    private static void head(ByteArrayOutputStream out, int major, long n) {
        if (n < 0 || n > MAX_SAFE) throw new IllegalArgumentException("CBOR: length/int out of range");
        int m = major << 5;
        if (n < 24) out.write(m | (int) n);
        else if (n < 0x100) { out.write(m | 24); out.write((int) n); }
        else if (n < 0x10000) { out.write(m | 25); for (int s = 8; s >= 0; s -= 8) out.write((int) (n >>> s) & 0xff); }
        else if (n < 0x100000000L) { out.write(m | 26); for (int s = 24; s >= 0; s -= 8) out.write((int) (n >>> s) & 0xff); }
        else { out.write(m | 27); for (int s = 56; s >= 0; s -= 8) out.write((int) (n >>> s) & 0xff); }
    }

    @SuppressWarnings("unchecked")
    private static void enc(Object v, ByteArrayOutputStream out, int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("CBOR: nesting too deep");
        if (v == null) out.write(0xf6);
        else if (v instanceof Boolean) out.write((Boolean) v ? 0xf5 : 0xf4);
        else if (v instanceof Long || v instanceof Integer) {
            long n = ((Number) v).longValue();
            if (Math.abs(n) > MAX_SAFE) throw new IllegalArgumentException("CBOR: only safe integers are supported");
            if (n >= 0) head(out, 0, n); else head(out, 1, -1 - n);
        } else if (v instanceof String) {
            byte[] b = ((String) v).getBytes(StandardCharsets.UTF_8);
            head(out, 3, b.length);
            out.write(b, 0, b.length);
        } else if (v instanceof byte[]) {
            byte[] b = (byte[]) v;
            head(out, 2, b.length);
            out.write(b, 0, b.length);
        } else if (v instanceof Collection) {
            Collection<Object> c = (Collection<Object>) v;
            head(out, 4, c.size());
            for (Object item : c) enc(item, out, depth + 1);
        } else if (v instanceof Map) {
            TreeMap<byte[], byte[]> sorted = new TreeMap<>(Bytes::compare);
            for (Map.Entry<Object, Object> e : ((Map<Object, Object>) v).entrySet()) {
                Object k = e.getKey();
                if (!(k instanceof String || k instanceof Long || k instanceof Integer)) throw new IllegalArgumentException("CBOR: map keys must be String or Long");
                ByteArrayOutputStream vb = new ByteArrayOutputStream();
                enc(e.getValue(), vb, depth + 1);
                if (sorted.put(encode(k), vb.toByteArray()) != null) throw new IllegalArgumentException("CBOR: duplicate map key");
            }
            head(out, 5, sorted.size());
            for (Map.Entry<byte[], byte[]> e : sorted.entrySet()) {
                out.write(e.getKey(), 0, e.getKey().length);
                out.write(e.getValue(), 0, e.getValue().length);
            }
        } else throw new IllegalArgumentException("CBOR: unsupported type " + v.getClass().getName());
    }

    // ------------------------------------------------------------ decode

    public static Object decode(byte[] buf) {
        int[] st = {0, 0};
        Object v = dec(buf, st, 0);
        if (st[0] != buf.length) throw new IllegalArgumentException("CBOR: trailing bytes");
        return v;
    }

    private static void need(byte[] buf, int[] st, long n) {
        if (st[0] + n > buf.length) throw new IllegalArgumentException("CBOR: truncated");
    }

    private static long readLen(byte[] buf, int[] st, int info) {
        if (info < 24) return info;
        long n;
        if (info == 24) {
            need(buf, st, 1);
            n = buf[st[0]++] & 0xff;
            if (n < 24) throw new IllegalArgumentException("CBOR: non-shortest length");
        } else if (info == 25) {
            need(buf, st, 2);
            n = ((buf[st[0]] & 0xff) << 8) | (buf[st[0] + 1] & 0xff);
            st[0] += 2;
            if (n < 0x100) throw new IllegalArgumentException("CBOR: non-shortest length");
        } else if (info == 26) {
            need(buf, st, 4);
            n = 0;
            for (int i = 0; i < 4; i++) n = (n << 8) | (buf[st[0] + i] & 0xff);
            st[0] += 4;
            if (n < 0x10000) throw new IllegalArgumentException("CBOR: non-shortest length");
        } else if (info == 27) {
            need(buf, st, 8);
            n = 0;
            for (int i = 0; i < 8; i++) n = (n << 8) | (buf[st[0] + i] & 0xff);
            st[0] += 8;
            if (n < 0 || n > MAX_SAFE) throw new IllegalArgumentException("CBOR: integer exceeds safe range");
            if (n < 0x100000000L) throw new IllegalArgumentException("CBOR: non-shortest length");
        } else throw new IllegalArgumentException("CBOR: indefinite/reserved length not supported");
        return n;
    }

    private static Object dec(byte[] buf, int[] st, int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("CBOR: nesting too deep");
        if (++st[1] > MAX_ITEMS) throw new IllegalArgumentException("CBOR: too many items");
        need(buf, st, 1);
        int ib = buf[st[0]++] & 0xff;
        int major = ib >>> 5, info = ib & 0x1f;
        switch (major) {
            case 0:
                return readLen(buf, st, info);
            case 1:
                return -1 - readLen(buf, st, info);
            case 2:
            case 3: {
                long n = readLen(buf, st, info);
                if (st[0] + n > buf.length) throw new IllegalArgumentException("CBOR: truncated string");
                byte[] s = new byte[(int) n];
                System.arraycopy(buf, st[0], s, 0, (int) n);
                st[0] += (int) n;
                if (major == 2) return s;
                java.nio.charset.CharsetDecoder d = StandardCharsets.UTF_8.newDecoder();
                try {
                    return d.decode(java.nio.ByteBuffer.wrap(s)).toString();
                } catch (java.nio.charset.CharacterCodingException e) {
                    throw new IllegalArgumentException("CBOR: invalid UTF-8");
                }
            }
            case 4: {
                long n = readLen(buf, st, info);
                if (n > buf.length - st[0]) throw new IllegalArgumentException("CBOR: array length exceeds input");
                List<Object> out = new ArrayList<>((int) n);
                for (long i = 0; i < n; i++) out.add(dec(buf, st, depth + 1));
                return out;
            }
            case 5: {
                long n = readLen(buf, st, info);
                if (n * 2 > buf.length - st[0]) throw new IllegalArgumentException("CBOR: map length exceeds input");
                Map<Object, Object> out = new LinkedHashMap<>();
                byte[] prev = null;
                for (long i = 0; i < n; i++) {
                    int start = st[0];
                    Object k = dec(buf, st, depth + 1);
                    byte[] kb = java.util.Arrays.copyOfRange(buf, start, st[0]);
                    if (!(k instanceof String || k instanceof Long)) throw new IllegalArgumentException("CBOR: unsupported map key type");
                    if (prev != null && Bytes.compare(prev, kb) >= 0) throw new IllegalArgumentException("CBOR: map keys not in canonical order");
                    prev = kb;
                    out.put(k, dec(buf, st, depth + 1));
                }
                return out;
            }
            case 7:
                if (info == 20) return Boolean.FALSE;
                if (info == 21) return Boolean.TRUE;
                if (info == 22) return null;
                throw new IllegalArgumentException("CBOR: unsupported simple/float value");
            default:
                throw new IllegalArgumentException("CBOR: tags not supported");
        }
    }

    // ------------------------------------------------------------ typed access helpers

    static boolean isInt(Object v) {
        return v instanceof Long;
    }

    @SuppressWarnings("unchecked")
    static Map<Object, Object> map(Object v, String what) {
        if (!(v instanceof Map)) DplsException.fail(DplsException.FORMAT_INVALID, what + " is not a map");
        return (Map<Object, Object>) v;
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object v, String what) {
        if (!(v instanceof List)) DplsException.fail(DplsException.FORMAT_INVALID, what + " is not a list");
        return (List<Object>) v;
    }

    static String str(Map<Object, Object> m, String k) {
        Object v = m.get(k);
        if (!(v instanceof String)) DplsException.fail(DplsException.FORMAT_INVALID, "field " + k);
        return (String) v;
    }

    static long num(Map<Object, Object> m, String k) {
        Object v = m.get(k);
        if (!(v instanceof Long)) DplsException.fail(DplsException.FORMAT_INVALID, "field " + k);
        return (Long) v;
    }

    static byte[] bytes(Map<Object, Object> m, String k) {
        Object v = m.get(k);
        if (!(v instanceof byte[])) DplsException.fail(DplsException.FORMAT_INVALID, "field " + k);
        return (byte[]) v;
    }
}
