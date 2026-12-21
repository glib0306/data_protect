package com.dpls.sdk;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * java -jar dpls-sdk.jar COMMAND --state DIR --product CODE --root root.pub.hex [--version V] [--key-protection auto|dpapi|tpm|android-keystore|file]
 *   device-init | request --out FILE.req [--customer-ref REF] | activate --perm FILE.perm | status
 *   import-rev --rev FILE.rev | check [--feature F] [--table T] [--field F] | decrypt --in FILE.edb --out FILE
 *   status, check and decrypt accept --lease-server http://HOST:7450 [--user NAME] to borrow a seat from a
 *   site licence server for that one command; usage --lease-server URL --units N reports usage to it.
 *   query --db FILE.db --asset ID --sql "SELECT ..."   (needs the native library dpls_jni; rows as a JSON array)
 *   verify-pkg --pkg FILE [--sdk-version V] | install-pkg --pkg FILE --dir INSTALL_DIR [--sdk-version V]
 * java -jar dpls-sdk.jar selftest       known-answer tests of every primitive
 * java -jar dpls-sdk.jar batch FILE     one command line per line (tab-separated), one JVM start
 * Output is one JSON object; errors go to stderr with the DPLS error code and exit status 1.
 */
public final class Main {
    private Main() {}

    public static void main(String[] argv) {
        try {
            System.out.println(run(argv));
        } catch (DplsException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        } catch (Exception e) {
            System.err.println("error: " + e.getMessage());
            System.exit(1);
        }
    }

    static String run(String[] argv) throws Exception {
        if (argv.length == 0) return usage();
        String cmd = argv[0];
        if (cmd.equals("batch") && argv.length == 2) {
            // One JVM for several commands: each line of the file is one command line, arguments separated by tabs.
            StringBuilder out = new StringBuilder();
            for (String line : Files.readAllLines(new File(argv[1]).toPath(), StandardCharsets.UTF_8)) {
                if (line.trim().isEmpty()) continue;
                try {
                    out.append(run(line.split("\t"))).append('\n');
                } catch (DplsException e) {
                    out.append("{\"error\":").append(json(e.getCode())).append(",\"message\":").append(json(e.getMessage())).append("}\n");
                }
            }
            return out.toString().trim();
        }
        Map<String, String> a = new HashMap<>();
        for (int i = 1; i < argv.length; i++) {
            if (!argv[i].startsWith("--")) throw new IllegalArgumentException("unexpected argument " + argv[i]);
            String k = argv[i].substring(2);
            a.put(k, i + 1 < argv.length && !argv[i + 1].startsWith("--") ? argv[++i] : "true");
        }
        if (cmd.equals("selftest")) return SelfTest.run();
        try (DplsClient c = DplsClient.initialize(new File(need(a, "state")), need(a, "product"), a.getOrDefault("version", "1.0.0"),
            Collections.singletonList(Bytes.unhex(new String(Files.readAllBytes(new File(need(a, "root")).toPath()), StandardCharsets.US_ASCII))),
            a.getOrDefault("key-protection", "auto"))) {
            String server = a.get("lease-server");
            if (server == null || server.equals("true")) {
                if (cmd.equals("usage")) throw new IllegalArgumentException("missing --lease-server");
                return command(c, cmd, a);
            }
            c.acquireLease(server, a.get("user"));
            try {
                if (cmd.equals("usage")) {
                    long left = c.reportUsage(Long.parseLong(need(a, "units")));
                    return "{\"usageRemaining\":" + (left < 0 ? "null" : String.valueOf(left)) + "}";
                }
                return command(c, cmd, a);
            } finally {
                try {
                    c.releaseLease();
                } catch (Exception e) {
                    // the seat frees itself when the lease expires
                }
            }
        }
    }

    private static String command(DplsClient c, String cmd, Map<String, String> a) throws Exception {
        {
            switch (cmd) {
                case "device-init":
                    return "{\"deviceId\":\"" + c.generateDeviceKeys() + "\"}";
                case "request": {
                    Files.write(new File(need(a, "out")).toPath(), c.createActivationRequest(a.get("customer-ref")));
                    return "{\"deviceId\":\"" + c.getDeviceId() + "\",\"request\":" + json(need(a, "out")) + "}";
                }
                case "activate": {
                    String st = c.activateLicense(Files.readAllBytes(new File(need(a, "perm")).toPath()));
                    return "{\"status\":\"" + st + "\",\"licenseId\":" + json(String.valueOf(c.getLicenseInfo().get("licenseId"))) + "}";
                }
                case "status": {
                    String st = c.getLicenseStatus();
                    if (!st.equals("valid") && !st.equals("grace")) return "{\"status\":\"" + st + "\"}";
                    Map<String, Object> info = c.getLicenseInfo();
                    return "{\"status\":\"" + st + "\",\"licenseId\":" + json(String.valueOf(info.get("licenseId"))) + ",\"edition\":" + json(String.valueOf(info.get("edition")))
                        + ",\"notAfter\":" + info.get("notAfter") + ",\"features\":" + jsonList(info.get("features")) + "}";
                }
                case "import-rev":
                    c.importRevocationList(Files.readAllBytes(new File(need(a, "rev")).toPath()));
                    return "{\"status\":\"" + c.getLicenseStatus() + "\"}";
                case "check":
                    return "{\"allowed\":" + c.checkPermission(a.get("feature"), a.get("table"), a.get("field"), a.containsKey("write")) + "}";
                case "decrypt":
                    c.decryptToFile(new File(need(a, "in")), new File(need(a, "out")));
                    return "{\"decrypted\":" + json(need(a, "out")) + "}";
                case "query": {
                    // Rows as a JSON array of objects, as the Node and C CLIs print them (blobs as {"type":"Buffer","data":[...]}).
                    StringBuilder b = new StringBuilder("[");
                    try (ProtectedDatabase db = c.openProtectedSqlite(new File(need(a, "db")), need(a, "asset"))) {
                        for (Map<String, Object> row : db.query(need(a, "sql"))) {
                            b.append(b.length() > 1 ? ",{" : "{");
                            boolean first = true;
                            for (Map.Entry<String, Object> e : row.entrySet()) {
                                b.append(first ? "" : ",").append(json(e.getKey())).append(':').append(jsonValue(e.getValue()));
                                first = false;
                            }
                            b.append('}');
                        }
                    }
                    return b.append(']').toString();
                }
                case "verify-pkg": {
                    Map<Object, Object> m = c.verifyPackage(new File(need(a, "pkg")), a.get("sdk-version"));
                    java.util.List<Object> names = new java.util.ArrayList<>();
                    for (Object f : (java.util.List<?>) m.get("files")) names.add(((Map<?, ?>) f).get("name"));
                    return "{\"packageId\":" + json((String) m.get("packageId")) + ",\"kind\":" + json((String) m.get("kind")) + ",\"version\":" + json((String) m.get("version"))
                        + ",\"files\":" + jsonList(names) + "}";
                }
                case "install-pkg": {
                    Map<String, Object> st = c.applyUpdate(new File(need(a, "pkg")), new File(need(a, "dir")), a.get("sdk-version"));
                    return "{\"productId\":" + json(String.valueOf(st.get("productId"))) + ",\"version\":" + json((String) st.get("version")) + ",\"packageId\":" + json((String) st.get("packageId"))
                        + ",\"files\":" + jsonList(st.get("files")) + ",\"installedAt\":" + json((String) st.get("installedAt")) + "}";
                }
                default:
                    return usage();
            }
        }
    }

    private static String need(Map<String, String> a, String k) {
        String v = a.get(k);
        if (v == null || v.equals("true")) throw new IllegalArgumentException("missing --" + k);
        return v;
    }

    static String json(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char ch : s.toCharArray()) {
            if (ch == '"' || ch == '\\') b.append('\\').append(ch);
            else if (ch < 0x20 || ch > 0x7e) b.append(String.format("\\u%04x", (int) ch)); // ASCII output: exact in any console encoding
            else b.append(ch);
        }
        return b.append('"').toString();
    }

    private static String jsonValue(Object v) {
        if (v == null) return "null";
        if (v instanceof String) return json((String) v);
        if (v instanceof Double) {
            double d = (Double) v;
            return Double.isNaN(d) || Double.isInfinite(d) ? "null" : Double.toString(d);
        }
        if (v instanceof byte[]) {
            StringBuilder b = new StringBuilder("{\"type\":\"Buffer\",\"data\":[");
            byte[] x = (byte[]) v;
            for (int i = 0; i < x.length; i++) b.append(i == 0 ? "" : ",").append(x[i] & 0xff);
            return b.append("]}").toString();
        }
        return String.valueOf(v);
    }

    private static String jsonList(Object o) {
        StringBuilder b = new StringBuilder("[");
        if (o instanceof java.util.List) for (Object x : (java.util.List<?>) o) b.append(b.length() > 1 ? "," : "").append(json(String.valueOf(x)));
        return b.append(']').toString();
    }

    private static String usage() {
        return "{\"usage\":\"device-init | request --out F | activate --perm F | status | import-rev --rev F | check [--feature F --table T --field F] | decrypt --in F --out F | query --db F --asset ID --sql Q | usage --units N | verify-pkg --pkg F | install-pkg --pkg F --dir D | selftest; "
            + "common: --state DIR --product CODE --root root.pub.hex [--version V] [--key-protection auto|dpapi|tpm|android-keystore|file] [--sdk-version V] [--lease-server http://HOST:7450 [--user NAME]]\"}";
    }

    /** Known-answer tests (FIPS-197, GCM spec test cases, RFC 8439, RFC 8032, RFC 7748). */
    static final class SelfTest {
        private static void eq(String name, byte[] got, String want) {
            if (!Bytes.hex(got).equals(want)) throw new IllegalStateException("selftest " + name + " failed: " + Bytes.hex(got));
        }

        static String run() {
            byte[] k = Bytes.unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
            byte[] out = new byte[16];
            new Aead.Aes(k).encryptBlock(Bytes.unhex("00112233445566778899aabbccddeeff"), 0, out, 0);
            eq("AES-256 FIPS-197 C.3", out, "8ea2b7ca516745bfeafc49904b496089");
            String prop = System.getProperty("dpls.pureJavaAes");
            eq("AES-256-GCM TC14", Aead.seal("AES-256-GCM", new byte[32], new byte[12], new byte[16], new byte[0]), "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
            eq("AES-256-GCM TC13", Aead.seal("AES-256-GCM", new byte[32], new byte[12], new byte[0], new byte[0]), "530f8afbc74536b9a963b4f1c4cb738b");
            byte[] sealed = Aead.seal("AES-256-GCM", k, Arrays.copyOf(k, 12), Bytes.ascii("round trip with aad"), Bytes.ascii("aad"));
            if (!"round trip with aad".equals(new String(Aead.open("AES-256-GCM", k, Arrays.copyOf(k, 12), sealed, Bytes.ascii("aad")), StandardCharsets.UTF_8))) throw new IllegalStateException("GCM round trip");
            sealed[3] ^= 1;
            if (Aead.open("AES-256-GCM", k, Arrays.copyOf(k, 12), sealed, Bytes.ascii("aad")) != null) throw new IllegalStateException("GCM accepted a forgery");

            eq("Poly1305 RFC 8439 2.5.2", Aead.poly1305(Bytes.unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"), Bytes.ascii("Cryptographic Forum Research Group")), "a8061dc1305136c6c22b8baf0c0127a9");
            byte[] ck = Bytes.unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
            byte[] cn = Bytes.unhex("070000004041424344454647");
            byte[] aad = Bytes.unhex("50515253c0c1c2c3c4c5c6c7");
            byte[] pt = Bytes.ascii("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
            byte[] ct = Aead.seal("ChaCha20-Poly1305", ck, cn, pt, aad);
            eq("ChaCha20-Poly1305 RFC 8439 2.8.2 ct", Arrays.copyOf(ct, 16), "d31a8d34648e60db7b86afbc53ef7ec2");
            eq("ChaCha20-Poly1305 RFC 8439 2.8.2 tag", Arrays.copyOfRange(ct, ct.length - 16, ct.length), "1ae10b594f09e26a7e902ecbd0600691");
            if (!Arrays.equals(Aead.open("ChaCha20-Poly1305", ck, cn, ct, aad), pt)) throw new IllegalStateException("ChaCha20-Poly1305 round trip");

            byte[] seed = Bytes.unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
            eq("Ed25519 RFC 8032 test 1 public", Curve25519.edPublic(seed), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            byte[] sig = Curve25519.edSign(seed, new byte[0]);
            eq("Ed25519 RFC 8032 test 1 signature", sig, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
            if (!Curve25519.edVerify(Curve25519.edPublic(seed), new byte[0], sig)) throw new IllegalStateException("Ed25519 verify");
            sig[10] ^= 1;
            if (Curve25519.edVerify(Curve25519.edPublic(seed), new byte[0], sig)) throw new IllegalStateException("Ed25519 accepted a forgery");

            eq("X25519 RFC 7748 5.2", Curve25519.x25519(Bytes.unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                Bytes.unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
            eq("X25519 RFC 7748 6.1 public", Curve25519.xPublic(Bytes.unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")),
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
            return "{\"selftest\":\"ok\",\"aesGcm\":\"" + (prop == null && javaxAes256() ? "jdk" : "pure-java") + "\"}";
        }

        private static boolean javaxAes256() {
            try {
                return javax.crypto.Cipher.getMaxAllowedKeyLength("AES") >= 256;
            } catch (Exception e) {
                return false;
            }
        }
    }
}
