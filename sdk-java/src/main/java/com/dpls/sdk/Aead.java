package com.dpls.sdk;

import java.math.BigInteger;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM and ChaCha20-Poly1305 (16-byte tag appended), as used by .edb and HPKE.
 *
 * Java 8 runtimes before 8u161 refuse 256-bit AES keys unless the "unlimited
 * strength" policy files are installed, and ChaCha20-Poly1305 arrived in Java 11.
 * AES-GCM therefore uses the JDK when its policy allows 256-bit keys (AES-NI,
 * constant time) and falls back to the pure-Java implementation below; the
 * fallback uses table look-ups and is not hardened against cache-timing attacks
 * by other code on the same machine.
 */
final class Aead {
    static final int TAG = 16;
    private static final boolean JDK_AES256 = jdkAes256();

    private Aead() {}

    private static boolean jdkAes256() {
        try {
            return Cipher.getMaxAllowedKeyLength("AES") >= 256 && !"1".equals(System.getProperty("dpls.pureJavaAes"));
        } catch (Exception e) {
            return false;
        }
    }

    static byte[] seal(String alg, byte[] key, byte[] nonce, byte[] pt, byte[] aad) {
        if ("AES-256-GCM".equals(alg)) return gcm(true, key, nonce, pt, aad);
        if ("ChaCha20-Poly1305".equals(alg)) return chachaSeal(key, nonce, pt, aad);
        throw new IllegalArgumentException("unknown AEAD " + alg);
    }

    /** Returns null when authentication fails. */
    static byte[] open(String alg, byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        if (sealed.length < TAG) return null;
        if ("AES-256-GCM".equals(alg)) return gcm(false, key, nonce, sealed, aad);
        if ("ChaCha20-Poly1305".equals(alg)) return chachaOpen(key, nonce, sealed, aad);
        throw new IllegalArgumentException("unknown AEAD " + alg);
    }

    // ================================================================ AES-256-GCM

    private static byte[] gcm(boolean encrypt, byte[] key, byte[] nonce, byte[] in, byte[] aad) {
        if (key.length != 32 || nonce.length != 12) throw new IllegalArgumentException("AES-256-GCM needs a 32-byte key and 12-byte nonce");
        if (JDK_AES256) {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
                c.updateAAD(aad);
                return c.doFinal(in);
            } catch (javax.crypto.AEADBadTagException e) {
                return null;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
        Aes aes = new Aes(key);
        byte[] h = new byte[16];
        aes.encryptBlock(new byte[16], 0, h, 0);
        byte[] j0 = new byte[16];
        System.arraycopy(nonce, 0, j0, 0, 12);
        j0[15] = 1;
        if (encrypt) {
            byte[] ct = ctr(aes, j0, in, 0, in.length);
            byte[] tag = gcmTag(aes, h, j0, aad, ct);
            return Bytes.concat(ct, tag);
        }
        int n = in.length - TAG;
        byte[] ct = Arrays.copyOf(in, n);
        byte[] tag = gcmTag(aes, h, j0, aad, ct);
        if (!Bytes.ctEqual(tag, Arrays.copyOfRange(in, n, in.length))) return null;
        return ctr(aes, j0, ct, 0, n);
    }

    private static byte[] ctr(Aes aes, byte[] j0, byte[] in, int off, int len) {
        byte[] out = new byte[len];
        byte[] counter = j0.clone();
        byte[] ks = new byte[16];
        for (int i = 0; i < len; i += 16) {
            inc32(counter);
            aes.encryptBlock(counter, 0, ks, 0);
            int n = Math.min(16, len - i);
            for (int j = 0; j < n; j++) out[i + j] = (byte) (in[off + i + j] ^ ks[j]);
        }
        return out;
    }

    private static void inc32(byte[] c) {
        for (int i = 15; i >= 12; i--) if (++c[i] != 0) break;
    }

    private static byte[] gcmTag(Aes aes, byte[] h, byte[] j0, byte[] aad, byte[] ct) {
        Ghash g = new Ghash(h);
        g.update(aad);
        g.update(ct);
        byte[] lens = new byte[16];
        put64(lens, 0, (long) aad.length * 8);
        put64(lens, 8, (long) ct.length * 8);
        g.update(lens);
        byte[] s = new byte[16];
        put64(s, 0, g.zh);
        put64(s, 8, g.zl);
        byte[] ek = new byte[16];
        aes.encryptBlock(j0, 0, ek, 0);
        for (int i = 0; i < 16; i++) s[i] ^= ek[i];
        return s;
    }

    /** GHASH with Shoup's 4-bit tables (as in mbed TLS gcm_mult): y = (y ^ block) * H per 16-byte block, zero-padded. */
    static final class Ghash {
        private static final long[] LAST4 = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0, 0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};
        private final long[] hh = new long[16], hl = new long[16];
        long zh, zl;

        Ghash(byte[] h) {
            long vh = be64(h, 0), vl = be64(h, 8);
            hl[8] = vl;
            hh[8] = vh;
            for (int i = 4; i > 0; i >>= 1) {
                long t = (vl & 1) != 0 ? 0xe1000000L << 32 : 0;
                vl = (vh << 63) | (vl >>> 1);
                vh = (vh >>> 1) ^ t;
                hl[i] = vl;
                hh[i] = vh;
            }
            for (int i = 2; i <= 8; i <<= 1) {
                for (int j = 1; j < i; j++) {
                    hh[i + j] = hh[i] ^ hh[j];
                    hl[i + j] = hl[i] ^ hl[j];
                }
            }
        }

        void update(byte[] data) {
            byte[] x = new byte[16];
            for (int off = 0; off < data.length; off += 16) {
                int n = Math.min(16, data.length - off);
                put64(x, 0, zh);
                put64(x, 8, zl);
                for (int i = 0; i < n; i++) x[i] ^= data[off + i];
                mult(x);
            }
        }

        private void mult(byte[] x) {
            int lo = x[15] & 0xf;
            long h = hh[lo], l = hl[lo];
            for (int i = 15; i >= 0; i--) {
                lo = x[i] & 0xf;
                int hi = (x[i] >>> 4) & 0xf;
                if (i != 15) {
                    int rem = (int) (l & 0xf);
                    l = (h << 60) | (l >>> 4);
                    h = (h >>> 4) ^ (LAST4[rem] << 48);
                    h ^= hh[lo];
                    l ^= hl[lo];
                }
                int rem = (int) (l & 0xf);
                l = (h << 60) | (l >>> 4);
                h = (h >>> 4) ^ (LAST4[rem] << 48);
                h ^= hh[hi];
                l ^= hl[hi];
            }
            zh = h;
            zl = l;
        }
    }

    private static long be64(byte[] b, int o) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[o + i] & 0xff);
        return v;
    }

    private static void put64(byte[] b, int o, long v) {
        for (int i = 7; i >= 0; i--) {
            b[o + i] = (byte) v;
            v >>>= 8;
        }
    }

    /** AES-256 encryption direction only (all GCM/CTR needs), 32-bit T-table form. */
    static final class Aes {
        private static final int[] SBOX = new int[256];
        private static final int[] TE0 = new int[256], TE1 = new int[256], TE2 = new int[256], TE3 = new int[256];

        static {
            int p = 1, q = 1;
            do {
                p = (p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1B : 0)) & 0xff;
                q ^= q << 1;
                q ^= q << 2;
                q ^= q << 4;
                q &= 0xff;
                if ((q & 0x80) != 0) q ^= 0x09;
                int x = q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4);
                SBOX[p] = (x ^ 0x63) & 0xff;
            } while (p != 1);
            SBOX[0] = 0x63;
            for (int i = 0; i < 256; i++) {
                int s = SBOX[i], s2 = xtime(s), s3 = s2 ^ s;
                int t = (s2 << 24) | (s << 16) | (s << 8) | s3;
                TE0[i] = t;
                TE1[i] = (t >>> 8) | (t << 24);
                TE2[i] = (t >>> 16) | (t << 16);
                TE3[i] = (t >>> 24) | (t << 8);
            }
        }

        private static int rotl8(int x, int s) {
            return ((x << s) | (x >>> (8 - s))) & 0xff;
        }

        private static int xtime(int a) {
            return ((a << 1) ^ ((a & 0x80) != 0 ? 0x1b : 0)) & 0xff;
        }

        private static int subWord(int w) {
            return (SBOX[(w >>> 24) & 0xff] << 24) | (SBOX[(w >>> 16) & 0xff] << 16) | (SBOX[(w >>> 8) & 0xff] << 8) | SBOX[w & 0xff];
        }

        private final int[] w = new int[60];

        Aes(byte[] key) {
            if (key.length != 32) throw new IllegalArgumentException("AES-256 key must be 32 bytes");
            for (int i = 0; i < 8; i++) w[i] = word(key, 4 * i);
            int rcon = 1;
            for (int i = 8; i < 60; i++) {
                int t = w[i - 1];
                if (i % 8 == 0) {
                    t = subWord((t << 8) | (t >>> 24)) ^ (rcon << 24);
                    rcon = xtime(rcon);
                } else if (i % 8 == 4) t = subWord(t);
                w[i] = w[i - 8] ^ t;
            }
        }

        private static int word(byte[] b, int o) {
            return ((b[o] & 0xff) << 24) | ((b[o + 1] & 0xff) << 16) | ((b[o + 2] & 0xff) << 8) | (b[o + 3] & 0xff);
        }

        private static void put(byte[] b, int o, int v) {
            b[o] = (byte) (v >>> 24);
            b[o + 1] = (byte) (v >>> 16);
            b[o + 2] = (byte) (v >>> 8);
            b[o + 3] = (byte) v;
        }

        void encryptBlock(byte[] in, int inOff, byte[] out, int outOff) {
            int s0 = word(in, inOff) ^ w[0], s1 = word(in, inOff + 4) ^ w[1], s2 = word(in, inOff + 8) ^ w[2], s3 = word(in, inOff + 12) ^ w[3];
            int k = 4;
            for (int round = 1; round < 14; round++) {
                int t0 = TE0[s0 >>> 24] ^ TE1[(s1 >>> 16) & 0xff] ^ TE2[(s2 >>> 8) & 0xff] ^ TE3[s3 & 0xff] ^ w[k];
                int t1 = TE0[s1 >>> 24] ^ TE1[(s2 >>> 16) & 0xff] ^ TE2[(s3 >>> 8) & 0xff] ^ TE3[s0 & 0xff] ^ w[k + 1];
                int t2 = TE0[s2 >>> 24] ^ TE1[(s3 >>> 16) & 0xff] ^ TE2[(s0 >>> 8) & 0xff] ^ TE3[s1 & 0xff] ^ w[k + 2];
                int t3 = TE0[s3 >>> 24] ^ TE1[(s0 >>> 16) & 0xff] ^ TE2[(s1 >>> 8) & 0xff] ^ TE3[s2 & 0xff] ^ w[k + 3];
                s0 = t0;
                s1 = t1;
                s2 = t2;
                s3 = t3;
                k += 4;
            }
            put(out, outOff, ((SBOX[s0 >>> 24] << 24) | (SBOX[(s1 >>> 16) & 0xff] << 16) | (SBOX[(s2 >>> 8) & 0xff] << 8) | SBOX[s3 & 0xff]) ^ w[56]);
            put(out, outOff + 4, ((SBOX[s1 >>> 24] << 24) | (SBOX[(s2 >>> 16) & 0xff] << 16) | (SBOX[(s3 >>> 8) & 0xff] << 8) | SBOX[s0 & 0xff]) ^ w[57]);
            put(out, outOff + 8, ((SBOX[s2 >>> 24] << 24) | (SBOX[(s3 >>> 16) & 0xff] << 16) | (SBOX[(s0 >>> 8) & 0xff] << 8) | SBOX[s1 & 0xff]) ^ w[58]);
            put(out, outOff + 12, ((SBOX[s3 >>> 24] << 24) | (SBOX[(s0 >>> 16) & 0xff] << 16) | (SBOX[(s1 >>> 8) & 0xff] << 8) | SBOX[s2 & 0xff]) ^ w[59]);
        }
    }

    // ================================================================ ChaCha20-Poly1305 (RFC 8439)

    private static int rotl(int x, int n) {
        return (x << n) | (x >>> (32 - n));
    }

    private static int le32(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8) | ((b[o + 2] & 0xff) << 16) | ((b[o + 3] & 0xff) << 24);
    }

    static void chachaBlock(byte[] key, int counter, byte[] nonce, byte[] out) {
        int[] st = new int[16];
        st[0] = 0x61707865;
        st[1] = 0x3320646e;
        st[2] = 0x79622d32;
        st[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) st[4 + i] = le32(key, 4 * i);
        st[12] = counter;
        for (int i = 0; i < 3; i++) st[13 + i] = le32(nonce, 4 * i);
        int[] x = st.clone();
        for (int i = 0; i < 10; i++) {
            qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
            qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            int v = x[i] + st[i];
            out[4 * i] = (byte) v;
            out[4 * i + 1] = (byte) (v >>> 8);
            out[4 * i + 2] = (byte) (v >>> 16);
            out[4 * i + 3] = (byte) (v >>> 24);
        }
    }

    private static void qr(int[] x, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
    }

    private static byte[] chachaXor(byte[] key, byte[] nonce, byte[] in, int off, int len) {
        byte[] out = new byte[len];
        byte[] ks = new byte[64];
        for (int i = 0, ctr = 1; i < len; i += 64, ctr++) {
            chachaBlock(key, ctr, nonce, ks);
            int n = Math.min(64, len - i);
            for (int j = 0; j < n; j++) out[i + j] = (byte) (in[off + i + j] ^ ks[j]);
        }
        return out;
    }

    private static final BigInteger P1305 = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
    private static final BigInteger MASK128 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);
    private static final BigInteger CLAMP = new BigInteger("0ffffffc0ffffffc0ffffffc0fffffff", 16);

    private static BigInteger leInt(byte[] b, int off, int len) {
        byte[] be = new byte[len + 1];
        for (int i = 0; i < len; i++) be[len - i] = b[off + i];
        return new BigInteger(be);
    }

    static byte[] poly1305(byte[] otk, byte[] msg) {
        BigInteger r = leInt(otk, 0, 16).and(CLAMP);
        BigInteger s = leInt(otk, 16, 16);
        BigInteger acc = BigInteger.ZERO;
        for (int i = 0; i < msg.length; i += 16) {
            int n = Math.min(16, msg.length - i);
            byte[] blk = new byte[n + 1];
            System.arraycopy(msg, i, blk, 0, n);
            blk[n] = 1;
            acc = acc.add(leInt(blk, 0, n + 1)).multiply(r).mod(P1305);
        }
        byte[] be = acc.add(s).and(MASK128).toByteArray();
        byte[] tag = new byte[16];
        for (int i = 0; i < 16 && i < be.length; i++) tag[i] = be[be.length - 1 - i];
        return tag;
    }

    private static byte[] chachaTag(byte[] key, byte[] nonce, byte[] aad, byte[] ct) {
        byte[] blk = new byte[64];
        chachaBlock(key, 0, nonce, blk);
        byte[] otk = Arrays.copyOf(blk, 32);
        int pa = (16 - aad.length % 16) % 16, pc = (16 - ct.length % 16) % 16;
        byte[] mac = new byte[aad.length + pa + ct.length + pc + 16];
        System.arraycopy(aad, 0, mac, 0, aad.length);
        System.arraycopy(ct, 0, mac, aad.length + pa, ct.length);
        long al = aad.length, cl = ct.length;
        int o = mac.length - 16;
        for (int i = 0; i < 8; i++) {
            mac[o + i] = (byte) (al >>> (8 * i));
            mac[o + 8 + i] = (byte) (cl >>> (8 * i));
        }
        byte[] tag = poly1305(otk, mac);
        Bytes.wipe(otk, blk);
        return tag;
    }

    private static byte[] chachaSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad) {
        if (key.length != 32 || nonce.length != 12) throw new IllegalArgumentException("ChaCha20-Poly1305 needs a 32-byte key and 12-byte nonce");
        byte[] ct = chachaXor(key, nonce, pt, 0, pt.length);
        return Bytes.concat(ct, chachaTag(key, nonce, aad, ct));
    }

    private static byte[] chachaOpen(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        if (key.length != 32 || nonce.length != 12) throw new IllegalArgumentException("ChaCha20-Poly1305 needs a 32-byte key and 12-byte nonce");
        int n = sealed.length - TAG;
        byte[] ct = Arrays.copyOf(sealed, n);
        if (!Bytes.ctEqual(chachaTag(key, nonce, aad, ct), Arrays.copyOfRange(sealed, n, sealed.length))) return null;
        return chachaXor(key, nonce, ct, 0, n);
    }
}
