package com.dpls.sdk;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Ed25519 (RFC 8032, pure EdDSA) and X25519 (RFC 7748) in plain Java, because
 * Java 8 has neither. Straight ports of the RFC reference algorithms over
 * BigInteger: correct and dependency-free, but not constant time. They handle a
 * few signatures and key agreements per licence check, never bulk data.
 */
final class Curve25519 {
    private Curve25519() {}

    private static final BigInteger TWO = BigInteger.valueOf(2);
    static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D = BigInteger.valueOf(-121665).multiply(inv(BigInteger.valueOf(121666))).mod(P);
    private static final BigInteger SQRT_M1 = BigInteger.valueOf(2).modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    private static final BigInteger[] G;

    static {
        BigInteger gy = BigInteger.valueOf(4).multiply(inv(BigInteger.valueOf(5))).mod(P);
        BigInteger gx = recoverX(gy, 0);
        G = new BigInteger[] {gx, gy, BigInteger.ONE, gx.multiply(gy).mod(P)};
    }

    private static BigInteger inv(BigInteger x) {
        return x.modPow(P.subtract(TWO), P);
    }

    private static BigInteger le(byte[] b) {
        byte[] be = new byte[b.length + 1];
        for (int i = 0; i < b.length; i++) be[b.length - i] = b[i];
        return new BigInteger(be);
    }

    private static byte[] le32(BigInteger x) {
        byte[] be = x.toByteArray();
        byte[] out = new byte[32];
        for (int i = 0; i < 32 && i < be.length; i++) out[i] = be[be.length - 1 - i];
        return out;
    }

    // ---------------------------------------------------------------- Ed25519

    private static BigInteger[] add(BigInteger[] p, BigInteger[] q) {
        BigInteger a = p[1].subtract(p[0]).multiply(q[1].subtract(q[0])).mod(P);
        BigInteger b = p[1].add(p[0]).multiply(q[1].add(q[0])).mod(P);
        BigInteger c = p[3].multiply(TWO).multiply(D).multiply(q[3]).mod(P);
        BigInteger d = p[2].multiply(TWO).multiply(q[2]).mod(P);
        BigInteger e = b.subtract(a), f = d.subtract(c), g = d.add(c), h = b.add(a);
        return new BigInteger[] {e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P)};
    }

    private static BigInteger[] mul(BigInteger s, BigInteger[] p) {
        BigInteger[] q = {BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
        for (int i = s.bitLength() - 1; i >= 0; i--) {
            q = add(q, q);
            if (s.testBit(i)) q = add(q, p);
        }
        return q;
    }

    private static boolean equal(BigInteger[] p, BigInteger[] q) {
        return p[0].multiply(q[2]).subtract(q[0].multiply(p[2])).mod(P).signum() == 0
            && p[1].multiply(q[2]).subtract(q[1].multiply(p[2])).mod(P).signum() == 0;
    }

    private static BigInteger recoverX(BigInteger y, int sign) {
        if (y.compareTo(P) >= 0) return null;
        BigInteger y2 = y.multiply(y);
        BigInteger x2 = y2.subtract(BigInteger.ONE).multiply(inv(D.multiply(y2).add(BigInteger.ONE))).mod(P);
        if (x2.signum() == 0) return sign != 0 ? null : BigInteger.ZERO;
        BigInteger x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) x = x.multiply(SQRT_M1).mod(P);
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) return null;
        if ((x.testBit(0) ? 1 : 0) != sign) x = P.subtract(x);
        return x;
    }

    private static byte[] compress(BigInteger[] p) {
        BigInteger zi = inv(p[2]);
        BigInteger x = p[0].multiply(zi).mod(P), y = p[1].multiply(zi).mod(P);
        return le32(x.testBit(0) ? y.setBit(255) : y);
    }

    private static BigInteger[] decompress(byte[] s) {
        if (s.length != 32) return null;
        BigInteger y = le(s);
        int sign = y.testBit(255) ? 1 : 0;
        y = y.clearBit(255);
        BigInteger x = recoverX(y, sign);
        if (x == null) return null;
        return new BigInteger[] {x, y, BigInteger.ONE, x.multiply(y).mod(P)};
    }

    private static BigInteger[] expand(byte[] seed) {
        byte[] h = Bytes.sha512(seed);
        BigInteger a = le(Arrays.copyOf(h, 32));
        a = a.and(BigInteger.ONE.shiftLeft(254).subtract(BigInteger.valueOf(8))).setBit(254);
        return new BigInteger[] {a, le(Arrays.copyOfRange(h, 32, 64))};
    }

    private static BigInteger hashModL(byte[]... parts) {
        return le(Bytes.sha512(parts)).mod(L);
    }

    static byte[] edPublic(byte[] seed) {
        return compress(mul(expand(seed)[0], G));
    }

    static byte[] edSign(byte[] seed, byte[] msg) {
        byte[] h = Bytes.sha512(seed);
        BigInteger a = expand(seed)[0];
        byte[] prefix = Arrays.copyOfRange(h, 32, 64);
        byte[] pub = compress(mul(a, G));
        BigInteger r = hashModL(prefix, msg);
        byte[] rs = compress(mul(r, G));
        BigInteger k = hashModL(rs, pub, msg);
        BigInteger s = r.add(k.multiply(a)).mod(L);
        Bytes.wipe(h, prefix);
        return Bytes.concat(rs, le32(s));
    }

    static boolean edVerify(byte[] pub, byte[] msg, byte[] sig) {
        if (pub.length != 32 || sig.length != 64) return false;
        BigInteger[] a = decompress(pub);
        if (a == null) return false;
        byte[] rs = Arrays.copyOf(sig, 32);
        BigInteger[] r = decompress(rs);
        if (r == null) return false;
        BigInteger s = le(Arrays.copyOfRange(sig, 32, 64));
        if (s.compareTo(L) >= 0) return false;
        BigInteger k = hashModL(rs, pub, msg);
        return equal(mul(s, G), add(r, mul(k, a)));
    }

    // ---------------------------------------------------------------- X25519

    private static final BigInteger A24 = BigInteger.valueOf(121665);

    static byte[] x25519(byte[] scalar, byte[] u) {
        if (scalar.length != 32 || u.length != 32) throw new IllegalArgumentException("X25519 inputs must be 32 bytes");
        byte[] k = scalar.clone();
        k[0] &= (byte) 248;
        k[31] &= 127;
        k[31] |= 64;
        BigInteger kk = le(k);
        byte[] uu = u.clone();
        uu[31] &= 127;
        BigInteger x1 = le(uu).mod(P), x2 = BigInteger.ONE, z2 = BigInteger.ZERO, x3 = x1, z3 = BigInteger.ONE;
        int swap = 0;
        for (int t = 254; t >= 0; t--) {
            int kt = kk.testBit(t) ? 1 : 0;
            swap ^= kt;
            if (swap != 0) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = kt;
            BigInteger a = x2.add(z2), aa = a.multiply(a).mod(P), b = x2.subtract(z2), bb = b.multiply(b).mod(P), e = aa.subtract(bb);
            BigInteger c = x3.add(z3), d = x3.subtract(z3), da = d.multiply(a).mod(P), cb = c.multiply(b).mod(P);
            BigInteger s1 = da.add(cb), s2 = da.subtract(cb);
            x3 = s1.multiply(s1).mod(P);
            z3 = x1.multiply(s2.multiply(s2)).mod(P);
            x2 = aa.multiply(bb).mod(P);
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P);
        }
        if (swap != 0) {
            x2 = x3;
            z2 = z3;
        }
        byte[] out = le32(x2.multiply(inv(z2)).mod(P));
        Bytes.wipe(k);
        boolean zero = true;
        for (byte x : out) zero &= x == 0;
        if (zero) throw new IllegalArgumentException("X25519: low-order public key");
        return out;
    }

    private static final byte[] BASE = new byte[32];

    static {
        BASE[0] = 9;
    }

    static byte[] xPublic(byte[] priv) {
        return x25519(priv, BASE);
    }
}
