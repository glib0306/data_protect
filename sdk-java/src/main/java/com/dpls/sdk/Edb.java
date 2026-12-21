package com.dpls.sdk;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Map;

/**
 * .edb container reader (identical to src/core/edb.ts):
 * magic "DPLSEDB\x01" | u32 header length | CBOR header | STREAM chunks.
 * Chunk nonce = np(7) || u32 BE index || last flag; AAD = magic || length || header.
 */
final class Edb {
    private static final byte[] MAGIC = {'D', 'P', 'L', 'S', 'E', 'D', 'B', 1};
    private static final int MAX_CHUNK = 16 * 1024 * 1024;
    private static final int MAX_HEADER = 64 * 1024;

    private Edb() {}

    static final class Header {
        String alg;
        String keyId;
        String assetId;
        int chunk;
        byte[] np;
        long size;
        byte[] ptSha256;
        byte[] aad;
    }

    static Header readHeader(File f) throws IOException {
        try (RandomAccessFile in = new RandomAccessFile(f, "r")) {
            byte[] pre = new byte[12];
            if (in.read(pre) != 12) DplsException.fail(DplsException.FORMAT_INVALID, "not a DPLS .edb file");
            for (int i = 0; i < 8; i++) if (pre[i] != MAGIC[i]) DplsException.fail(DplsException.FORMAT_INVALID, "not a DPLS .edb file");
            long n = ((pre[8] & 0xffL) << 24) | ((pre[9] & 0xff) << 16) | ((pre[10] & 0xff) << 8) | (pre[11] & 0xff);
            if (n > MAX_HEADER) DplsException.fail(DplsException.FORMAT_INVALID, "header too large");
            byte[] hdr = new byte[(int) n];
            in.readFully(hdr);
            Map<Object, Object> h;
            try {
                h = Cbor.map(Cbor.decode(hdr), "edb header");
            } catch (IllegalArgumentException e) {
                throw new DplsException(DplsException.FORMAT_INVALID, "bad header: " + e.getMessage());
            }
            if (!Long.valueOf(1).equals(h.get("v"))) DplsException.fail(DplsException.FORMAT_UNSUPPORTED_VERSION, "edb version " + h.get("v"));
            Header out = new Header();
            out.alg = Cbor.str(h, "alg");
            if (!out.alg.equals("AES-256-GCM") && !out.alg.equals("ChaCha20-Poly1305")) DplsException.fail(DplsException.FORMAT_INVALID, "unknown algorithm");
            long chunk = Cbor.num(h, "chunk");
            if (chunk < 1 || chunk > MAX_CHUNK) DplsException.fail(DplsException.FORMAT_INVALID, "bad chunk size");
            out.chunk = (int) chunk;
            out.np = Cbor.bytes(h, "np");
            if (out.np.length != 7) DplsException.fail(DplsException.FORMAT_INVALID, "bad nonce prefix");
            out.size = Cbor.num(h, "size");
            if (out.size < 0) DplsException.fail(DplsException.FORMAT_INVALID, "bad size");
            out.keyId = Cbor.str(h, "keyId");
            out.assetId = h.get("assetId") instanceof String ? (String) h.get("assetId") : null;
            out.ptSha256 = Cbor.bytes(h, "ptSha256");
            out.aad = Bytes.concat(pre, hdr);
            return out;
        }
    }

    private static byte[] nonce(byte[] np, long index, boolean last) {
        return Bytes.concat(np, Bytes.u32(index), new byte[] {(byte) (last ? 1 : 0)});
    }

    /** Decrypts and authenticates every chunk, writing plaintext to sink (may be null to verify only). */
    static Header decrypt(File src, byte[] dek, OutputStream sink) throws IOException {
        Header h = readHeader(src);
        long chunks = Math.max(1, (h.size + h.chunk - 1) / h.chunk);
        MessageDigest sha = Bytes.digest("SHA-256");
        long total = 0;
        try (RandomAccessFile in = new RandomAccessFile(src, "r")) {
            in.seek(h.aad.length);
            for (long i = 0; i < chunks; i++) {
                boolean last = i == chunks - 1;
                int want = (int) (last ? h.size - (long) h.chunk * (chunks - 1) : h.chunk) + Aead.TAG;
                byte[] block = new byte[want];
                try {
                    in.readFully(block);
                } catch (java.io.EOFException e) {
                    throw new DplsException(DplsException.INTEGRITY_FAILED, "truncated ciphertext");
                }
                byte[] pt = Aead.open(h.alg, dek, nonce(h.np, i, last), block, h.aad);
                if (pt == null) DplsException.fail(DplsException.DECRYPTION_FAILED, "chunk " + i + " failed authentication (wrong key or tampered data)");
                sha.update(pt);
                total += pt.length;
                if (sink != null) sink.write(pt);
                Bytes.wipe(pt);
            }
            if (in.read() != -1) DplsException.fail(DplsException.INTEGRITY_FAILED, "trailing data after final chunk");
        }
        if (total != h.size || !Bytes.ctEqual(sha.digest(), h.ptSha256)) DplsException.fail(DplsException.INTEGRITY_FAILED, "plaintext digest mismatch");
        return h;
    }

    static byte[] decryptToBytes(File src, byte[] dek, long maxBytes) throws IOException {
        Header h = readHeader(src);
        if (h.size > maxBytes) DplsException.fail(DplsException.FORMAT_INVALID, "resource too large for in-memory read");
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) h.size);
        decrypt(src, dek, out);
        return out.toByteArray();
    }

    /** Write to a temp file next to dest, then rename: no half-written output on failure (FR-058). */
    static Header decryptToFile(File src, File dest, byte[] dek) throws IOException {
        File dir = dest.getAbsoluteFile().getParentFile();
        File tmp = new File(dir, "." + dest.getName() + "." + Bytes.hex(Bytes.random(6)) + ".partial");
        boolean ok = false;
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            Header h = decrypt(src, dek, out);
            out.getFD().sync();
            ok = true;
            return h;
        } finally {
            if (ok) Files.move(tmp.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            else tmp.delete();
        }
    }
}
