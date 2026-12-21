package com.dpls.sdk;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Byte helpers plus the hash primitives the JDK provides without key-length policy limits. */
final class Bytes {
    private static final SecureRandom RNG = rng();

    /** The OS generator where available: Java 8's default SHA1PRNG self-seeding can stall for seconds on first use. */
    private static SecureRandom rng() {
        for (String alg : new String[] {"Windows-PRNG", "NativePRNGNonBlocking"}) {
            try {
                return SecureRandom.getInstance(alg);
            } catch (NoSuchAlgorithmException e) {
                // try the next one
            }
        }
        return new SecureRandom();
    }

    private Bytes() {}

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] u16(int n) {
        return new byte[] {(byte) (n >>> 8), (byte) n};
    }

    static byte[] u32(long n) {
        return new byte[] {(byte) (n >>> 24), (byte) (n >>> 16), (byte) (n >>> 8), (byte) n};
    }

    static int compare(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int x = (a[i] & 0xff) - (b[i] & 0xff);
            if (x != 0) return x;
        }
        return a.length - b.length;
    }

    static boolean ctEqual(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    static byte[] unhex(String s) {
        s = s.trim();
        if (s.length() % 2 != 0) throw new IllegalArgumentException("odd hex length");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static void wipe(byte[]... bufs) {
        for (byte[] b : bufs) if (b != null) Arrays.fill(b, (byte) 0);
    }

    static MessageDigest digest(String alg) {
        try {
            return MessageDigest.getInstance(alg);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] sha256(byte[]... parts) {
        MessageDigest d = digest("SHA-256");
        for (byte[] p : parts) d.update(p);
        return d.digest();
    }

    static byte[] sha512(byte[]... parts) {
        MessageDigest d = digest("SHA-512");
        for (byte[] p : parts) d.update(p);
        return d.digest();
    }

    static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            // HMAC keys are not limited by the JCE policy files; an empty key is replaced by one zero byte (same result per RFC 2104).
            m.init(new SecretKeySpec(key.length == 0 ? new byte[1] : key, "HmacSHA256"));
            for (byte[] p : parts) m.update(p);
            return m.doFinal();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        return hmacSha256(salt.length == 0 ? new byte[32] : salt, ikm);
    }

    static byte[] hkdfExpand(byte[] prk, byte[] info, int length) {
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int o = 0;
        for (int i = 1; o < length; i++) {
            t = hmacSha256(prk, t, info, new byte[] {(byte) i});
            int n = Math.min(t.length, length - o);
            System.arraycopy(t, 0, out, o, n);
            o += n;
        }
        return out;
    }

    static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int length) {
        return hkdfExpand(hkdfExtract(salt, ikm), info, length);
    }
}
