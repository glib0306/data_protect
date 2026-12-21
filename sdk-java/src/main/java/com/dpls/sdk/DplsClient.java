package com.dpls.sdk;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * DPLS Universal SDK, Java edition (SRS §16). Same behaviour and state folder
 * layout as the Node and Python SDKs, so the three can share one folder:
 *   device.cbor      device identity (DPAPI-protected on Windows by default)
 *   clock.cbor       last trusted time, HMAC'd with a device-derived key (FR-215)
 *   license.perm     installed permission file
 *   revocations.rev  newest signed cumulative revocation list
 *
 * Java 8 or later, no dependencies. Scope: device keys, activation requests,
 * licence verification and entitlements, revocation lists, .edb
 * decryption and seats leased from a site licence server
 * ({@link #acquireLease}). SQLCipher products need a SQLCipher JDBC driver:
 * use {@link #assetKey} to obtain the raw key for it.
 */
public final class DplsClient implements AutoCloseable {
    private final File stateDir;
    private final String productId;
    private final String productVersion;
    private final List<byte[]> anchors;
    private final String keyProtection;
    private final long clockTolerance;
    private DeviceIdentity device;
    private Formats.RevocationState revocations = new Formats.RevocationState();
    private byte[] perm;
    private Formats.VerifiedPermission verified;
    private long usage;
    private final Map<String, byte[]> open = new HashMap<>();
    private ActiveLease lease;

    private static final class ActiveLease {
        Formats.VerifiedLease v;
        String server;
        String user;
        long monoDeadline; // System.nanoTime() after which the lease is no longer used
    }

    private DplsClient(File stateDir, String productId, String productVersion, List<byte[]> anchors, String keyProtection, long clockTolerance) {
        this.stateDir = stateDir;
        this.productId = productId;
        this.productVersion = productVersion;
        this.anchors = anchors;
        this.keyProtection = keyProtection;
        this.clockTolerance = clockTolerance;
    }

    /**
     * @param trustAnchors raw 32-byte root public keys (trust/root.pub.hex of the issuer)
     * @param keyProtection "auto" (DPAPI on Windows, the Android Keystore on Android), "dpapi", "tpm", "android-keystore" or "file"
     */
    public static DplsClient initialize(File stateDir, String productId, String productVersion, List<byte[]> trustAnchors, String keyProtection) throws IOException {
        DplsClient c = new DplsClient(stateDir, productId, productVersion, new ArrayList<>(trustAnchors), keyProtection, 86400);
        if (!stateDir.isDirectory() && !stateDir.mkdirs()) throw new IOException("cannot create " + stateDir);
        if (c.f("device.cbor").exists()) c.device = DeviceIdentity.load(c.f("device.cbor"));
        c.revocations = c.loadRevocations();
        c.checkClock();
        if (c.f("license.perm").exists()) {
            c.perm = Files.readAllBytes(c.f("license.perm").toPath());
            try {
                c.verified = c.verify(c.perm);
            } catch (DplsException e) {
                c.verified = null;
            }
        }
        return c;
    }

    public static DplsClient initialize(File stateDir, String productId, String productVersion, List<byte[]> trustAnchors) throws IOException {
        return initialize(stateDir, productId, productVersion, trustAnchors, "auto");
    }

    @Override
    public void close() {
        wipeOpen();
        lease = null;
        if (device != null) device.wipe();
        device = null;
        verified = null;
    }

    private File f(String name) {
        return new File(stateDir, name);
    }

    private static void atomicWrite(File dest, byte[] data) throws IOException {
        File tmp = new File(dest.getPath() + ".tmp");
        Files.write(tmp.toPath(), data);
        Files.move(tmp.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    // ------------------------------------------------------------ device

    public String generateDeviceKeys() throws IOException {
        if (device != null) return device.deviceId;
        DeviceIdentity d = DeviceIdentity.generate();
        d.save(f("device.cbor"), keyProtection);
        device = d;
        checkClock();
        return d.deviceId;
    }

    public String getDeviceId() {
        return device == null ? null : device.deviceId;
    }

    private DeviceIdentity requireDevice() {
        if (device == null) DplsException.fail(DplsException.DEVICE_UNAUTHORIZED, "no device identity; call generateDeviceKeys() first");
        return device;
    }

    public byte[] createActivationRequest(String customerRef) {
        String os = System.getProperty("os.name", "").toLowerCase();
        String platform = DeviceIdentity.androidAvailable() ? "android" : os.startsWith("windows") ? "win32" : os.startsWith("mac") ? "darwin" : os.startsWith("linux") ? "linux" : os;
        return Formats.createActivationRequest(requireDevice(), productId, productVersion, platform, customerRef, System.currentTimeMillis() / 1000);
    }

    // ------------------------------------------------------------ clock (FR-215)

    private byte[] clockKey() {
        return Bytes.hkdf(requireDevice().kxPrivate, Bytes.ascii("dpls-clock"), Bytes.ascii("v1"), 32);
    }

    private static byte[] lastDoc(long last) {
        Map<Object, Object> m = new LinkedHashMap<>();
        m.put("last", last);
        return Cbor.encode(m);
    }

    private long checkClock() throws IOException {
        long now = System.currentTimeMillis() / 1000;
        if (device == null) return now;
        File cf = f("clock.cbor");
        long last = 0;
        if (cf.exists()) {
            Map<Object, Object> s = Cbor.map(Cbor.decode(Files.readAllBytes(cf.toPath())), "clock.cbor");
            Object mac = s.get("mac");
            if (!(s.get("last") instanceof Long) || !(mac instanceof byte[]) || !Bytes.ctEqual(Bytes.hmacSha256(clockKey(), lastDoc((Long) s.get("last"))), (byte[]) mac))
                DplsException.fail(DplsException.CLOCK_ROLLBACK, "clock state has been tampered with");
            last = (Long) s.get("last");
        }
        if (now + clockTolerance < last) DplsException.fail(DplsException.CLOCK_ROLLBACK, "system clock has been moved backwards");
        long newest = Math.max(now, last);
        Map<Object, Object> doc = new LinkedHashMap<>();
        doc.put("last", newest);
        doc.put("mac", Bytes.hmacSha256(clockKey(), lastDoc(newest)));
        atomicWrite(cf, Cbor.encode(doc));
        return newest;
    }

    // ------------------------------------------------------------ licences

    private Formats.VerifiedPermission verify(byte[] data) throws IOException {
        long now = checkClock();
        return Formats.verifyPermission(data, anchors, productId, productVersion, requireDevice().deviceId, now, revocations);
    }

    /** Verify and install a .perm; returns its status ("valid" or "grace"). */
    public String activateLicense(byte[] data) throws IOException {
        Formats.VerifiedPermission v = verify(data);
        if (verified != null && (Long) v.payload.get("issuedAt") < (Long) verified.payload.get("issuedAt") && !v.payload.get("licenseId").equals(verified.payload.get("licenseId")))
            DplsException.fail(DplsException.FORMAT_INVALID, "refusing to replace the installed licence with an older one");
        atomicWrite(f("license.perm"), data);
        perm = data;
        verified = v;
        return v.status;
    }

    public void importRevocationList(byte[] data) throws IOException {
        Formats.RevocationState next = Formats.importRevocationList(data, anchors, new java.util.HashSet<String>(), revocations, System.currentTimeMillis() / 1000);
        if (next == revocations) return; // adds nothing new
        File dir = f("revocations.d");
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("cannot create " + dir);
        atomicWrite(new File(dir, Bytes.hex(Bytes.sha256(data)).substring(0, 32) + ".rev"), data);
        if (next.seq > revocations.seq) atomicWrite(f("revocations.rev"), data);
        revocations = loadRevocations();
        if (perm != null) {
            try {
                verified = verify(perm);
            } catch (DplsException e) {
                verified = null;
                for (byte[] k : open.values()) Bytes.wipe(k);
                open.clear();
            }
        }
    }

    private Formats.RevocationState loadRevocations() throws IOException {
        java.util.List<byte[]> lists = new java.util.ArrayList<byte[]>();
        File rf = f("revocations.rev");
        if (rf.exists()) lists.add(Files.readAllBytes(rf.toPath()));
        File dir = f("revocations.d");
        String[] names = dir.isDirectory() ? dir.list() : null;
        if (names != null) {
            java.util.Arrays.sort(names);
            for (String n : names) if (n.endsWith(".rev")) lists.add(Files.readAllBytes(new File(dir, n).toPath()));
        }
        return Formats.rebuildRevocations(lists, anchors, System.currentTimeMillis() / 1000);
    }

    /** unlicensed | valid | grace | expired | revoked | invalid (a lease counts when no local licence is installed) */
    public String getLicenseStatus() throws IOException {
        if (perm == null) {
            if (leaseUsable()) return leaseRevoked() ? "revoked" : lease.v.permission.status;
            return "unlicensed";
        }
        try {
            verified = verify(perm);
            return verified.status;
        } catch (DplsException e) {
            verified = null;
            if (DplsException.LICENSE_EXPIRED.equals(e.getCode())) return "expired";
            if (DplsException.LICENSE_REVOKED.equals(e.getCode())) return "revoked";
            return "invalid";
        }
    }

    private Map<Object, Object> requireLicense() throws IOException {
        if (perm == null && leaseUsable()) {
            if (leaseRevoked()) DplsException.fail(DplsException.LICENSE_REVOKED, "the site licence or this workstation has been revoked");
            return lease.v.permission.payload;
        }
        if (perm == null) DplsException.fail(DplsException.PERMISSION_DENIED, "no usable licence (unlicensed)");
        Formats.VerifiedPermission v = verify(perm); // throws the precise reason
        verified = v;
        return v.payload;
    }

    /** The licence terms without key material: licenseId, edition, licenseType, notAfter, features, tables ... */
    public Map<String, Object> getLicenseInfo() throws IOException {
        Map<Object, Object> p = requireLicense();
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<Object, Object> e : p.entrySet()) {
            String k = String.valueOf(e.getKey());
            if (k.equals("keys")) continue;
            if (k.equals("devices")) out.put("deviceCount", (long) ((List<?>) e.getValue()).size());
            else out.put(k, e.getValue());
        }
        return Collections.unmodifiableMap(out);
    }

    /** Pass null for checks that do not apply. */
    public boolean checkPermission(String feature, String table, String field, boolean write) throws IOException {
        Map<Object, Object> p = requireLicense();
        List<?> features = (List<?>) p.get("features");
        if (feature != null && !features.contains(feature) && !features.contains("*")) return false;
        if (table != null) {
            Map<?, ?> tables = (Map<?, ?>) p.get("tables");
            Object t = tables.containsKey(table) ? tables.get(table) : tables.get("*");
            if (!(t instanceof Map)) return false;
            Map<?, ?> tp = (Map<?, ?>) t;
            if (write && !"read-write".equals(tp.get("access"))) return false;
            if (field != null && tp.get("fields") instanceof List && !((List<?>) tp.get("fields")).contains(field)) return false;
        }
        return true;
    }

    /** SQL row filter the licence imposes on a table, or null. */
    public String rowFilter(String table) throws IOException {
        Map<?, ?> tables = (Map<?, ?>) requireLicense().get("tables");
        Object t = tables.containsKey(table) ? tables.get(table) : tables.get("*");
        return t instanceof Map && ((Map<?, ?>) t).get("rowFilter") instanceof String ? (String) ((Map<?, ?>) t).get("rowFilter") : null;
    }

    /** Usage-limited licences (FR-094); local counting only. Returns the units left, or -1 when unlimited. */
    public long consumeUsage(long n) throws IOException {
        Object limit = requireLicense().get("usageLimit");
        if (leaseMode() && limit instanceof Long) DplsException.fail(DplsException.PERMISSION_DENIED, "usage is counted by the site licence server: call reportUsage()");
        if (!(limit instanceof Long)) {
            usage += n;
            return -1;
        }
        if (usage + n > (Long) limit) DplsException.fail(DplsException.PERMISSION_DENIED, "usage limit reached");
        usage += n;
        return (Long) limit - usage;
    }

    // ------------------------------------------------------------ protected content

    private byte[] dekFor(File edb) throws IOException {
        Map<Object, Object> p = requireLicense();
        Edb.Header h = Edb.readHeader(edb);
        byte[] dek = open.get(h.keyId);
        if (dek == null) {
            dek = leaseMode() ? Formats.unwrapLeaseKey(lease.v.lease, requireDevice(), h.keyId) : Formats.unwrapDataKey(p, requireDevice(), h.keyId);
            open.put(h.keyId, dek);
        }
        return dek;
    }

    /** Authenticated in-memory decryption of a small .edb (up to 256 MiB). */
    public byte[] readProtectedResource(File edb) throws IOException {
        return Edb.decryptToBytes(edb, dekFor(edb), 256L * 1024 * 1024);
    }

    /** Decrypt a .edb of any size to dest (written atomically; nothing is left behind on failure). */
    public void decryptToFile(File edb, File dest) throws IOException {
        Edb.decryptToFile(edb, dest, dekFor(edb));
    }

    /**
     * Opens a SQLCipher product database in place, read-only, with the licensed key: no plaintext copy is written.
     * Needs the optional native library dpls_jni (see {@link ProtectedDatabase}). Close the result when done.
     * A database encrypted for another asset, or one that is not encrypted, gives DPLS_E_DECRYPTION_FAILED.
     */
    public ProtectedDatabase openProtectedSqlite(File db, String assetId) throws IOException {
        byte[] key = assetKey(assetId);
        try {
            return ProtectedDatabase.open(db, key);
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }
    }

    /** Raw 32-byte key of a licensed asset, e.g. for a SQLCipher driver (PRAGMA key = "x'hex'"). Wipe it after use. */
    public byte[] assetKey(String assetId) throws IOException {
        Map<Object, Object> p = requireLicense();
        DeviceIdentity d = requireDevice();
        if (leaseMode()) {
            for (Object o : (List<?>) lease.v.lease.get("keys")) {
                Map<?, ?> k = (Map<?, ?>) o;
                if (assetId.equals(k.get("assetId"))) return Formats.unwrapLeaseKey(lease.v.lease, d, (String) k.get("keyId"));
            }
            throw new DplsException(DplsException.PERMISSION_DENIED, "lease grants no access to asset " + assetId);
        }
        for (Object o : (List<?>) p.get("keys")) {
            Map<?, ?> k = (Map<?, ?>) o;
            if (assetId.equals(k.get("assetId")) && d.deviceId.equals(k.get("deviceId"))) return Formats.unwrapDataKey(p, d, (String) k.get("keyId"));
        }
        throw new DplsException(DplsException.PERMISSION_DENIED, "licence grants no access to asset " + assetId);
    }

    private void wipeOpen() {
        for (byte[] k : open.values()) Bytes.wipe(k);
        open.clear();
    }

    // ------------------------------------------------------------ site licence server leases (FR-085/086/094)

    private boolean leaseUsable() {
        // Both clocks must agree: the wall clock against the lease's expiry, and a monotonic clock started when the
        // lease arrived, so setting the system clock back cannot stretch a lease.
        return lease != null && System.currentTimeMillis() / 1000 < (Long) lease.v.lease.get("expiresAt") && System.nanoTime() - lease.monoDeadline < 0;
    }

    private boolean leaseMode() {
        return perm == null && leaseUsable();
    }

    private boolean leaseRevoked() {
        Map<Object, Object> l = lease.v.lease;
        return revocations.licenses.contains(lease.v.permission.payload.get("licenseId")) || revocations.devices.contains(l.get("clientDeviceId"))
            || revocations.devices.contains(l.get("serverDeviceId")) || revocations.issuerKeyIds.contains(Bytes.hex(Formats.keyId((byte[]) lease.v.permission.issuer.get("publicKey"))));
    }

    private static final java.util.regex.Pattern ERR_CODE = java.util.regex.Pattern.compile("\"code\"\\s*:\\s*\"(DPLS_E_[A-Z_]+)\"");
    private static final java.util.regex.Pattern ERR_MSG = java.util.regex.Pattern.compile("\"message\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

    private static byte[] readLimited(java.io.InputStream in, int max) throws IOException {
        if (in == null) return new byte[0];
        try (java.io.InputStream is = in) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) {
                if (out.size() + n > max) DplsException.fail(DplsException.LEASE_INVALID, "licence server reply too large");
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    /** POST a signed lease request to SERVER/v1/lease; returns the CBOR reply, or null when the server sent none. */
    private byte[] leaseCall(String server, String action, String user, Long units) throws IOException {
        java.net.URL base = new java.net.URL(server);
        if (!"http".equals(base.getProtocol()) || base.getHost().isEmpty())
            throw new IllegalArgumentException("licence server URL must be http://host:port (leases are signed and encrypted end to end)");
        byte[] body = Formats.createLeaseRequest(requireDevice(), action, productId, productVersion, user, units, System.currentTimeMillis() / 1000);
        java.net.URL url = new java.net.URL("http", base.getHost(), base.getPort(), "/v1/lease");
        // Never through a proxy: the server is on the LAN.
        java.net.HttpURLConnection h = (java.net.HttpURLConnection) url.openConnection(java.net.Proxy.NO_PROXY);
        try {
            h.setConnectTimeout(15000);
            h.setReadTimeout(15000);
            h.setInstanceFollowRedirects(false);
            h.setRequestMethod("POST");
            h.setDoOutput(true);
            h.setRequestProperty("Content-Type", "application/cbor");
            h.setFixedLengthStreamingMode(body.length);
            try (java.io.OutputStream os = h.getOutputStream()) {
                os.write(body);
            }
            int status = h.getResponseCode();
            if (status != 200) {
                String text = new String(readLimited(h.getErrorStream(), 65536), java.nio.charset.StandardCharsets.UTF_8);
                String code = DplsException.LEASE_INVALID;
                String message = "licence server answered " + status;
                java.util.regex.Matcher mc = ERR_CODE.matcher(text);
                if (mc.find()) code = mc.group(1);
                java.util.regex.Matcher mm = ERR_MSG.matcher(text);
                if (mm.find()) {
                    String msg = mm.group(1).replaceAll("\\\\(.)", "$1");
                    message = msg.length() > 300 ? msg.substring(0, 300) : msg;
                }
                throw new DplsException(code, message);
            }
            byte[] data = readLimited(h.getInputStream(), 4 * 1024 * 1024);
            String type = h.getContentType();
            return type != null && type.startsWith("application/cbor") ? data : null;
        } finally {
            h.disconnect();
        }
    }

    private Map<String, Object> acceptLease(byte[] data, String server, String user) throws IOException {
        long now = checkClock();
        DeviceIdentity d = requireDevice();
        Formats.VerifiedLease v = Formats.verifyLease(data, anchors, productId, productVersion, d.deviceId, revocations, now);
        // The server forwards the newest signed revocation list: apply it here too.
        if (v.revBytes != null) importRevocationList(v.revBytes);
        if (revocations.devices.contains(d.deviceId)) DplsException.fail(DplsException.LICENSE_REVOKED, "this device has been deactivated");
        wipeOpen();
        ActiveLease a = new ActiveLease();
        a.v = v;
        a.server = server;
        a.user = user;
        a.monoDeadline = System.nanoTime() + Math.max(0, (Long) v.lease.get("expiresAt") - now) * 1_000_000_000L;
        lease = a;
        return leaseInfo();
    }

    /** Lease a seat from a site licence server, e.g. acquireLease("http://licence-pc:7450", "alice"); user may be null. */
    public Map<String, Object> acquireLease(String server, String user) throws IOException {
        byte[] data = leaseCall(server, "acquire", user, null);
        if (data == null) DplsException.fail(DplsException.LEASE_INVALID, "licence server returned no lease");
        return acceptLease(data, server, user);
    }

    /** Extend the current lease; call it well before leaseInfo().get("expiresAt") (for example every third of the lease time). */
    public Map<String, Object> renewLease() throws IOException {
        if (lease == null) DplsException.fail(DplsException.LEASE_INVALID, "no lease to renew");
        return acquireLease(lease.server, lease.user);
    }

    /** Give the seat back (call on application exit). */
    public void releaseLease() throws IOException {
        if (lease == null) return;
        String server = lease.server;
        wipeOpen();
        lease = null;
        leaseCall(server, "release", null, null);
    }

    /** Count usage against a usage-limited site licence; returns the units left, or -1 when unlimited. */
    public long reportUsage(long units) throws IOException {
        if (lease == null) DplsException.fail(DplsException.LEASE_INVALID, "acquire a lease first");
        String server = lease.server;
        String user = lease.user;
        byte[] data = leaseCall(server, "usage", user, units);
        if (data == null) DplsException.fail(DplsException.LEASE_INVALID, "licence server returned no lease");
        acceptLease(data, server, user);
        Object left = lease.v.lease.get("usageRemaining");
        return left instanceof Long ? (Long) left : -1;
    }

    /** server, leaseId, expiresAt, seats, seatsInUse, usageRemaining; null without a lease. */
    public Map<String, Object> leaseInfo() {
        if (lease == null) return null;
        Map<Object, Object> l = lease.v.lease;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("server", lease.server);
        out.put("leaseId", l.get("leaseId"));
        out.put("expiresAt", l.get("expiresAt"));
        out.put("seats", l.get("seats"));
        out.put("seatsInUse", l.get("seatsInUse"));
        out.put("usageRemaining", l.get("usageRemaining"));
        return Collections.unmodifiableMap(out);
    }

    // ------------------------------------------------------------ packages (§16.2 verifyPackage / applyUpdate)

    /**
     * Verifies a .pkg/.upd: issuer chain, signature, product, SDK compatibility (when sdkVersion is not null) and every
     * file hash. Returns the manifest: packageId, kind, productId, version, previousVersion, files [{name, size,
     * sha256, role, assetId}], removed, issuedAt, notes.
     */
    public Map<Object, Object> verifyPackage(File pkg, String sdkVersion) throws IOException {
        return Collections.unmodifiableMap(Pkg.verifyPackage(pkg, anchors, revocations.issuerKeyIds, productId, sdkVersion));
    }

    /**
     * Installs a full package or applies an update into installDir: everything is verified and staged first, versions
     * may not go backwards unless the package allows it, and a failure leaves the previous installation as it was.
     * Returns the new .dpls-install.json: productId, version, packageId, files, installedAt.
     */
    public Map<String, Object> applyUpdate(File pkg, File installDir, String sdkVersion) throws IOException {
        return Collections.unmodifiableMap(Pkg.installPackage(pkg, installDir, anchors, revocations.issuerKeyIds, productId, sdkVersion).toMap());
    }
}
