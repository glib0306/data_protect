package com.dpls.sdk;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Signed product packages (.pkg full installs, .upd updates), identical to src/core/pkg.ts and python/dpls/pkg.py
 * (FR-185..199): verification of the issuer chain, the manifest signature and every file hash, and a staged
 * installation that leaves the previous installation untouched when anything fails.
 *
 * File: "DPLSPKG\x01" · u32 big-endian manifest length · COSE_Sign1 manifest · the files' bytes in manifest order.
 * The install folder keeps .dpls-install.json, the same state file as the Node and Python SDKs.
 */
final class Pkg {
    private Pkg() {}

    static final String CTY_MANIFEST = "application/dpls-manifest+cbor";
    private static final byte[] MAGIC = {'D', 'P', 'L', 'S', 'P', 'K', 'G', 1};
    private static final int MAX_MANIFEST = 4 * 1024 * 1024;
    private static final int MAX_FILES = 10000;
    private static final int MAX_STATE = 16 * 1024 * 1024;
    static final String STATE_FILE = ".dpls-install.json";
    private static final Pattern BAD_CHARS = Pattern.compile("[\\\\:*?\"<>|\\x00-\\x1f]");
    private static final Pattern RESERVED = Pattern.compile("^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\..*)?$", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    /** Relative, '/'-separated, no '.', '..', empty or Windows-reserved segments, no trailing dot or space. */
    static boolean safeRelativeName(Object o) {
        if (!(o instanceof String)) return false;
        String name = (String) o;
        if (name.isEmpty() || name.length() > 240 || BAD_CHARS.matcher(name).find() || name.startsWith("/")) return false;
        for (String seg : name.split("/", -1)) {
            if (seg.isEmpty() || seg.equals(".") || seg.equals("..") || RESERVED.matcher(seg).matches()) return false;
            char last = seg.charAt(seg.length() - 1);
            if (last == '.' || last == ' ') return false;
        }
        return true;
    }

    private static String lower(String s) {
        return s.toLowerCase(Locale.ROOT);
    }

    private static File under(File dir, String name) {
        File f = dir;
        for (String seg : name.split("/")) f = new File(f, seg);
        return f;
    }

    // ================================================================ reading and verifying

    private static final class Head {
        Map<Object, Object> manifest;
        Formats.Sign1 signed;
        long offset;
    }

    private static int readFully(InputStream in, byte[] b, int off, int len) throws IOException {
        int done = 0;
        while (done < len) {
            int n = in.read(b, off + done, len - done);
            if (n < 0) break;
            done += n;
        }
        return done;
    }

    private static Head readHead(InputStream in) throws IOException {
        byte[] head = new byte[12];
        if (readFully(in, head, 0, 12) != 12 || !Arrays.equals(Arrays.copyOf(head, 8), MAGIC)) DplsException.fail(DplsException.FORMAT_INVALID, "not a DPLS package");
        long n = ((head[8] & 0xffL) << 24) | ((head[9] & 0xff) << 16) | ((head[10] & 0xff) << 8) | (head[11] & 0xff);
        if (n > MAX_MANIFEST) DplsException.fail(DplsException.FORMAT_INVALID, "manifest too large");
        byte[] mb = new byte[(int) n];
        if (readFully(in, mb, 0, mb.length) != mb.length) DplsException.fail(DplsException.FORMAT_INVALID, "truncated manifest");
        Head h = new Head();
        h.signed = Formats.parseSign1(mb, CTY_MANIFEST);
        if (!(h.signed.payload instanceof Map)) DplsException.fail(DplsException.FORMAT_INVALID, "malformed manifest");
        h.manifest = Cbor.map(h.signed.payload, "manifest");
        h.offset = 12 + n;
        return h;
    }

    /** Signature and manifest checks only (no file bytes are read). */
    private static Map<Object, Object> checkManifest(Head h, List<byte[]> anchors, Set<String> revokedKeyIds, String productId, String sdkVersion) {
        Map<Object, Object> m = h.manifest;
        Object certBytes = h.signed.unprotected.get("dpls.cert");
        if (!(certBytes instanceof byte[])) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "package carries no issuer certificate");
        long at = Cbor.isInt(m.get("issuedAt")) ? (Long) m.get("issuedAt") : 0;
        Map<Object, Object> issuer = Formats.verifyCertificate((byte[]) certBytes, anchors, revokedKeyIds, "package", at);
        if (!Arrays.equals(Formats.keyId((byte[]) issuer.get("publicKey")), h.signed.kid)) DplsException.fail(DplsException.SIGNATURE_INVALID, "kid does not match certificate");
        Formats.verifySign1(h.signed, (byte[]) issuer.get("publicKey"));

        if (!Long.valueOf(1).equals(m.get("v")) || !(m.get("files") instanceof List) || !(m.get("removed") instanceof List) || ((List<?>) m.get("files")).size() > MAX_FILES
            || !(m.get("packageId") instanceof String) || !(m.get("version") instanceof String) || !("full".equals(m.get("kind")) || "update".equals(m.get("kind")))
            || (m.containsKey("previousVersion") && !(m.get("previousVersion") instanceof String)) || (m.containsKey("minSdkVersion") && !(m.get("minSdkVersion") instanceof String)))
            DplsException.fail(DplsException.FORMAT_INVALID, "malformed manifest");
        if (!issuer.get("issuerId").equals(m.get("issuerId"))) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "issuerId does not match certificate");
        if (!productId.equals(m.get("productId"))) DplsException.fail(DplsException.PRODUCT_MISMATCH, "package is for " + m.get("productId"));
        if (sdkVersion != null && m.get("minSdkVersion") != null && Formats.compareVersions(sdkVersion, (String) m.get("minSdkVersion")) < 0)
            DplsException.fail(DplsException.VERSION_UNSUPPORTED, "package needs SDK >= " + m.get("minSdkVersion"));
        Set<String> seen = new HashSet<>();
        for (Object o : (List<?>) m.get("files")) {
            Map<?, ?> f = o instanceof Map ? (Map<?, ?>) o : null;
            Object name = f == null ? null : f.get("name");
            if (!safeRelativeName(name) || !seen.add(lower((String) name))) DplsException.fail(DplsException.FORMAT_INVALID, "unsafe or duplicate file name: " + name);
            Object size = f.get("size"), sha = f.get("sha256");
            if (!Cbor.isInt(size) || (Long) size < 0 || !(sha instanceof byte[]) || ((byte[]) sha).length != 32) DplsException.fail(DplsException.FORMAT_INVALID, "bad entry " + name);
        }
        for (Object r : (List<?>) m.get("removed")) if (!safeRelativeName(r)) DplsException.fail(DplsException.FORMAT_INVALID, "unsafe removed name: " + r);
        return m;
    }

    /** Verifies the whole package; with staging != null also extracts every file into it. */
    private static Map<Object, Object> verify(File pkg, List<byte[]> anchors, Set<String> revokedKeyIds, String productId, String sdkVersion, File staging) throws IOException {
        try (InputStream in = new BufferedInputStream(new FileInputStream(pkg), 1 << 16)) {
            Head h = readHead(in);
            Map<Object, Object> m = checkManifest(h, anchors, revokedKeyIds, productId, sdkVersion);
            long total = 0;
            try {
                for (Object o : (List<?>) m.get("files")) total = Math.addExact(total, (Long) ((Map<?, ?>) o).get("size"));
                total = Math.addExact(total, h.offset);
            } catch (ArithmeticException e) {
                total = -1;
            }
            if (pkg.length() != total) DplsException.fail(DplsException.INTEGRITY_FAILED, "package size does not match its manifest (truncated or padded)");
            byte[] buf = new byte[1 << 20];
            for (Object o : (List<?>) m.get("files")) {
                Map<?, ?> f = (Map<?, ?>) o;
                String name = (String) f.get("name");
                MessageDigest md = Bytes.digest("SHA-256");
                OutputStream out = null;
                if (staging != null) {
                    File target = under(staging, name);
                    Files.createDirectories(target.getParentFile().toPath());
                    out = Files.newOutputStream(target.toPath(), java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE);
                }
                try {
                    for (long left = (Long) f.get("size"); left > 0; ) {
                        int n = in.read(buf, 0, (int) Math.min(buf.length, left));
                        if (n <= 0) DplsException.fail(DplsException.INTEGRITY_FAILED, "unexpected end of package");
                        md.update(buf, 0, n);
                        if (out != null) out.write(buf, 0, n);
                        left -= n;
                    }
                } finally {
                    if (out != null) out.close();
                }
                if (!MessageDigest.isEqual(md.digest(), (byte[]) f.get("sha256"))) DplsException.fail(DplsException.INTEGRITY_FAILED, name + " does not match its signed hash");
            }
            if (in.read() != -1) DplsException.fail(DplsException.INTEGRITY_FAILED, "package size does not match its manifest (truncated or padded)");
            return m;
        }
    }

    static Map<Object, Object> verifyPackage(File pkg, List<byte[]> anchors, Set<String> revokedKeyIds, String productId, String sdkVersion) throws IOException {
        return verify(pkg, anchors, revokedKeyIds, productId, sdkVersion, null);
    }

    // ================================================================ installing

    /** .dpls-install.json: {productId, version, packageId, files[], installedAt}. */
    static final class InstallState {
        String productId, version, packageId, installedAt;
        List<String> files = new ArrayList<>();

        Map<String, Object> toMap() {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("productId", productId);
            o.put("version", version);
            o.put("packageId", packageId);
            o.put("files", new ArrayList<>(files));
            o.put("installedAt", installedAt);
            return o;
        }
    }

    private static InstallState readState(File stateFile) throws IOException {
        if (!stateFile.exists()) return null;
        if (stateFile.length() > MAX_STATE) DplsException.fail(DplsException.FORMAT_INVALID, STATE_FILE + " is too large");
        Object o;
        try {
            o = Json.parse(new String(Files.readAllBytes(stateFile.toPath()), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new DplsException(DplsException.FORMAT_INVALID, STATE_FILE + " is not valid JSON: " + e.getMessage());
        }
        Map<?, ?> m = o instanceof Map ? (Map<?, ?>) o : null;
        if (m == null || !(m.get("version") instanceof String) || !(m.get("packageId") instanceof String) || !(m.get("files") instanceof List))
            DplsException.fail(DplsException.FORMAT_INVALID, STATE_FILE + " is malformed");
        InstallState s = new InstallState();
        s.productId = m.get("productId") instanceof String ? (String) m.get("productId") : null;
        s.version = (String) m.get("version");
        s.packageId = (String) m.get("packageId");
        s.installedAt = m.get("installedAt") instanceof String ? (String) m.get("installedAt") : null;
        for (Object n : (List<?>) m.get("files")) {
            // The state file lists what a full install removes: a name that escapes the folder is never acted on.
            if (!safeRelativeName(n)) DplsException.fail(DplsException.FORMAT_INVALID, STATE_FILE + " lists an unsafe file name: " + n);
            s.files.add((String) n);
        }
        return s;
    }

    private static void rmrf(File f) {
        if (f == null || !f.exists() && !Files.isSymbolicLink(f.toPath())) return;
        if (f.isDirectory() && !Files.isSymbolicLink(f.toPath())) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) rmrf(k);
        }
        // best effort, like the other SDKs' cleanup of their temporary folders
        if (!f.delete()) f.deleteOnExit();
    }

    private static String hex4() {
        return Bytes.hex(Bytes.random(4));
    }

    /**
     * Verify, stage, then swap into installDir. Updates must start from the installed version; versions may not go
     * backwards unless the manifest allows rollback; on failure the previous installation is restored.
     */
    static InstallState installPackage(File pkg, File installDir, List<byte[]> anchors, Set<String> revokedKeyIds, String productId, String sdkVersion) throws IOException {
        Files.createDirectories(installDir.toPath());
        File stateFile = new File(installDir, STATE_FILE);
        InstallState current = readState(stateFile);
        Map<Object, Object> preview;
        try (InputStream in = new BufferedInputStream(new FileInputStream(pkg), 1 << 16)) {
            preview = readHead(in).manifest; // cheap checks before anything is copied
        }
        Object pv = preview.get("version");
        if (current != null) {
            if (current.packageId.equals(preview.get("packageId"))) DplsException.fail(DplsException.FORMAT_INVALID, "this package is already installed");
            if (!(pv instanceof String) || Formats.compareVersions((String) pv, current.version) <= 0 && !Boolean.TRUE.equals(preview.get("allowRollback")))
                DplsException.fail(DplsException.VERSION_UNSUPPORTED, "refusing to replace " + current.version + " with " + pv + " (rollback not allowed)");
        }
        if ("update".equals(preview.get("kind")) && (current == null || !current.version.equals(preview.get("previousVersion"))))
            DplsException.fail(DplsException.VERSION_UNSUPPORTED, "update applies to " + preview.get("previousVersion") + "; installed: " + (current == null ? "nothing" : current.version));

        File staging = new File(installDir, ".staging-" + hex4());
        Files.createDirectory(staging.toPath());
        try {
            Map<Object, Object> m = verify(pkg, anchors, revokedKeyIds, productId, sdkVersion, staging);
            if (!m.get("packageId").equals(preview.get("packageId"))) DplsException.fail(DplsException.INTEGRITY_FAILED, "package changed during installation");
            boolean full = "full".equals(m.get("kind"));
            List<String> newNames = new ArrayList<>();
            for (Object o : (List<?>) m.get("files")) newNames.add((String) ((Map<?, ?>) o).get("name"));
            List<String> removed = new ArrayList<>();
            for (Object o : (List<?>) m.get("removed")) removed.add((String) o);

            // Everything replaced or removed goes to a backup folder first, including an untracked file a new one would
            // overwrite, so a failure can put the folder back exactly as it was.
            Set<String> replace = new LinkedHashSet<>(full && current != null ? current.files : full ? new ArrayList<String>() : removed);
            replace.addAll(newNames);
            File backup = new File(installDir, ".previous-" + hex4());
            Files.createDirectory(backup.toPath());
            List<File[]> moved = new ArrayList<>();
            List<File> placed = new ArrayList<>();
            try {
                for (String name : replace) {
                    File p = under(installDir, name);
                    if (!p.exists() || p.isDirectory()) continue;
                    File b = under(backup, name);
                    Files.createDirectories(b.getParentFile().toPath());
                    Files.move(p.toPath(), b.toPath());
                    moved.add(new File[] {b, p});
                }
                for (String name : newNames) {
                    File to = under(installDir, name);
                    Files.createDirectories(to.getParentFile().toPath());
                    Files.move(under(staging, name).toPath(), to.toPath());
                    placed.add(to);
                }
            } catch (IOException | RuntimeException e) {
                for (int i = placed.size() - 1; i >= 0; i--) placed.get(i).delete();
                boolean restored = true;
                for (int i = moved.size() - 1; i >= 0; i--) {
                    try {
                        Files.move(moved.get(i)[0].toPath(), moved.get(i)[1].toPath(), StandardCopyOption.REPLACE_EXISTING);
                    } catch (IOException ignored) {
                        restored = false; // keep restoring the rest; the backup folder then stays for this file
                    }
                }
                if (restored) rmrf(backup);
                throw e;
            }
            rmrf(backup);

            InstallState s = new InstallState();
            s.productId = (String) m.get("productId");
            s.version = (String) m.get("version");
            s.packageId = (String) m.get("packageId");
            if (full) {
                s.files.addAll(newNames);
            } else {
                Set<String> files = new LinkedHashSet<>();
                if (current != null) for (String n : current.files) if (!removed.contains(n)) files.add(n);
                files.addAll(newNames);
                s.files.addAll(files);
            }
            s.installedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS).toString();
            if (s.installedAt.length() == 20) s.installedAt = s.installedAt.substring(0, 19) + ".000Z"; // same shape as JavaScript's toISOString
            File tmp = new File(installDir, STATE_FILE + ".tmp");
            try (FileOutputStream o = new FileOutputStream(tmp)) {
                o.write(Json.write(s.toMap(), "").getBytes(StandardCharsets.UTF_8));
                o.getFD().sync();
            }
            Files.move(tmp.toPath(), stateFile.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            return s;
        } finally {
            rmrf(staging);
        }
    }

    // ================================================================ minimal JSON for the state file

    static final class Json {
        private final String s;
        private int i;

        private Json(String s) {
            this.s = s;
        }

        static Object parse(String text) {
            Json j = new Json(text);
            j.ws();
            Object v = j.value(0);
            j.ws();
            if (j.i != text.length()) throw new IllegalArgumentException("trailing characters");
            return v;
        }

        private void ws() {
            while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
        }

        private char peek() {
            if (i >= s.length()) throw new IllegalArgumentException("unexpected end");
            return s.charAt(i);
        }

        private void expect(char c) {
            if (peek() != c) throw new IllegalArgumentException("expected '" + c + "' at " + i);
            i++;
        }

        private Object value(int depth) {
            if (depth > 32) throw new IllegalArgumentException("nested too deeply");
            char c = peek();
            if (c == '{') {
                Map<String, Object> m = new LinkedHashMap<>();
                i++;
                ws();
                if (peek() == '}') {
                    i++;
                    return m;
                }
                while (true) {
                    ws();
                    String k = string();
                    ws();
                    expect(':');
                    ws();
                    m.put(k, value(depth + 1));
                    ws();
                    if (peek() == ',') {
                        i++;
                        continue;
                    }
                    expect('}');
                    return m;
                }
            }
            if (c == '[') {
                List<Object> a = new ArrayList<>();
                i++;
                ws();
                if (peek() == ']') {
                    i++;
                    return a;
                }
                while (true) {
                    ws();
                    a.add(value(depth + 1));
                    ws();
                    if (peek() == ',') {
                        i++;
                        continue;
                    }
                    expect(']');
                    return a;
                }
            }
            if (c == '"') return string();
            if (s.startsWith("true", i)) {
                i += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i)) {
                i += 5;
                return Boolean.FALSE;
            }
            if (s.startsWith("null", i)) {
                i += 4;
                return null;
            }
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (start == i) throw new IllegalArgumentException("unexpected character at " + i);
            try {
                return Double.valueOf(s.substring(start, i));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("bad number at " + start);
            }
        }

        private String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = peek();
                i++;
                if (c == '"') return b.toString();
                if (c < 0x20) throw new IllegalArgumentException("control character in string");
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                char e = peek();
                i++;
                switch (e) {
                    case '"': case '\\': case '/': b.append(e); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u':
                        if (i + 4 > s.length()) throw new IllegalArgumentException("bad escape");
                        try {
                            b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        } catch (NumberFormatException x) {
                            throw new IllegalArgumentException("bad escape");
                        }
                        i += 4;
                        break;
                    default:
                        throw new IllegalArgumentException("bad escape");
                }
            }
        }

        static String quote(String v) {
            StringBuilder b = new StringBuilder("\"");
            for (char ch : v.toCharArray()) {
                if (ch == '"' || ch == '\\') b.append('\\').append(ch);
                else if (ch == '\n') b.append("\\n");
                else if (ch == '\r') b.append("\\r");
                else if (ch == '\t') b.append("\\t");
                else if (ch < 0x20) b.append(String.format("\\u%04x", (int) ch));
                else b.append(ch);
            }
            return b.append('"').toString();
        }

        /** Two-space indentation, like JSON.stringify(state, null, 2). Strings, lists and maps of those only. */
        static String write(Object v, String ind) {
            if (v == null) return "null";
            if (v instanceof String) return quote((String) v);
            String in2 = ind + "  ";
            if (v instanceof List) {
                List<?> l = (List<?>) v;
                if (l.isEmpty()) return "[]";
                StringBuilder b = new StringBuilder("[\n");
                for (int k = 0; k < l.size(); k++) b.append(in2).append(write(l.get(k), in2)).append(k + 1 < l.size() ? ",\n" : "\n");
                return b.append(ind).append(']').toString();
            }
            if (v instanceof Map) {
                Map<?, ?> m = (Map<?, ?>) v;
                if (m.isEmpty()) return "{}";
                StringBuilder b = new StringBuilder("{\n");
                int k = 0;
                for (Map.Entry<?, ?> e : m.entrySet())
                    b.append(in2).append(quote(String.valueOf(e.getKey()))).append(": ").append(write(e.getValue(), in2)).append(++k < m.size() ? ",\n" : "\n");
                return b.append(ind).append('}').toString();
            }
            return String.valueOf(v);
        }
    }
}
