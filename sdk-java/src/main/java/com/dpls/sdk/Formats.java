package com.dpls.sdk;

import java.util.Arrays;
import java.util.Comparator;
import java.util.Collections;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The signed DPLS formats, identical to src/core/{cose,trust,hpke,license}.ts:
 * untagged COSE_Sign1 with EdDSA, issuer certificates, HPKE base mode
 * (X25519 / HKDF-SHA256 / AES-256-GCM), activation requests, permission files
 * and revocation lists.
 */
final class Formats {
    private Formats() {}

    static final String CTY_PERM = "application/dpls-perm+cbor";
    static final String CTY_REQ = "application/dpls-req+cbor";
    static final String CTY_REV = "application/dpls-rev+cbor";
    static final String CTY_CERT = "application/dpls-cert+cbor";
    static final long DAY = 86400;

    // ================================================================ COSE_Sign1

    static final class Sign1 {
        byte[] kid;
        String cty;
        Object payload;
        byte[] payloadBytes;
        Map<Object, Object> unprotected;
        byte[] protectedBytes;
        byte[] signature;
    }

    private static byte[] sigStructure(byte[] prot, byte[] payload) {
        return Cbor.encode(Arrays.asList("Signature1", prot, new byte[0], payload));
    }

    static byte[] sign1(String cty, Object payload, byte[] kid, byte[] signingKey) {
        Map<Object, Object> ph = new LinkedHashMap<>();
        ph.put(1L, -8L);
        ph.put(3L, cty);
        ph.put(4L, kid);
        byte[] prot = Cbor.encode(ph);
        byte[] pb = Cbor.encode(payload);
        byte[] sig = Curve25519.edSign(signingKey, sigStructure(prot, pb));
        return Cbor.encode(Arrays.asList(prot, new LinkedHashMap<>(), pb, sig));
    }

    static Sign1 parseSign1(byte[] data, String expectedCty) {
        Object arr;
        try {
            arr = Cbor.decode(data);
        } catch (IllegalArgumentException e) {
            throw new DplsException(DplsException.FORMAT_INVALID, "not deterministic CBOR: " + e.getMessage());
        }
        if (!(arr instanceof List) || ((List<?>) arr).size() != 4) DplsException.fail(DplsException.FORMAT_INVALID, "not a COSE_Sign1 structure");
        List<?> a = (List<?>) arr;
        if (!(a.get(0) instanceof byte[] && a.get(2) instanceof byte[] && a.get(3) instanceof byte[])) DplsException.fail(DplsException.FORMAT_INVALID, "COSE_Sign1 field types");
        if (!(a.get(1) instanceof Map)) DplsException.fail(DplsException.FORMAT_INVALID, "unprotected header must be a map");
        Sign1 m = new Sign1();
        m.protectedBytes = (byte[]) a.get(0);
        m.payloadBytes = (byte[]) a.get(2);
        m.signature = (byte[]) a.get(3);
        m.unprotected = Cbor.map(a.get(1), "unprotected header");
        for (Object k : m.unprotected.keySet()) if (!(k instanceof String)) DplsException.fail(DplsException.FORMAT_INVALID, "unprotected header must be a text-keyed map");
        Map<Object, Object> ph;
        try {
            ph = Cbor.map(Cbor.decode(m.protectedBytes), "protected header");
        } catch (IllegalArgumentException e) {
            throw new DplsException(DplsException.FORMAT_INVALID, "protected header");
        }
        if (ph.size() != 3 || !Long.valueOf(-8).equals(ph.get(1L))) DplsException.fail(DplsException.FORMAT_INVALID, "unsupported COSE algorithm");
        if (!expectedCty.equals(ph.get(3L))) DplsException.fail(DplsException.FORMAT_INVALID, "content type " + ph.get(3L) + " where " + expectedCty + " expected");
        if (!(ph.get(4L) instanceof byte[])) DplsException.fail(DplsException.FORMAT_INVALID, "missing kid");
        m.cty = expectedCty;
        m.kid = (byte[]) ph.get(4L);
        try {
            m.payload = Cbor.decode(m.payloadBytes);
        } catch (IllegalArgumentException e) {
            throw new DplsException(DplsException.FORMAT_INVALID, "payload: " + e.getMessage());
        }
        return m;
    }

    static void verifySign1(Sign1 m, byte[] publicKey) {
        if (!Curve25519.edVerify(publicKey, sigStructure(m.protectedBytes, m.payloadBytes), m.signature))
            DplsException.fail(DplsException.SIGNATURE_INVALID, "signature verification failed");
    }

    // ================================================================ trust

    static byte[] keyId(byte[] publicKey) {
        return Arrays.copyOf(Bytes.sha256(Bytes.ascii("dpls-kid-v1"), publicKey), 16);
    }

    static Map<Object, Object> verifyCertificate(byte[] certBytes, List<byte[]> anchors, Set<String> revokedKeyIds, String usage, long at) {
        Sign1 m = parseSign1(certBytes, CTY_CERT);
        byte[] anchor = null;
        for (byte[] a : anchors) if (Arrays.equals(keyId(a), m.kid)) anchor = a;
        if (anchor == null) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "certificate not signed by a trusted root");
        verifySign1(m, anchor);
        Map<Object, Object> c = Cbor.map(m.payload, "certificate");
        Object pk = c.get("publicKey");
        if (!Long.valueOf(1).equals(c.get("v")) || !(c.get("issuerId") instanceof String) || !(pk instanceof byte[]) || ((byte[]) pk).length != 32
            || !(c.get("usages") instanceof List) || !Cbor.isInt(c.get("notBefore")) || !Cbor.isInt(c.get("notAfter")))
            DplsException.fail(DplsException.FORMAT_INVALID, "malformed certificate");
        if (!((List<?>) c.get("usages")).contains(usage)) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "certificate not authorised for '" + usage + "'");
        if (at < (Long) c.get("notBefore") || at > (Long) c.get("notAfter")) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "issuer certificate outside its validity period");
        if (revokedKeyIds.contains(Bytes.hex(keyId((byte[]) pk)))) DplsException.fail(DplsException.KEY_REVOKED, "issuer key " + c.get("issuerId") + " has been revoked");
        return c;
    }

    // ================================================================ HPKE base mode (RFC 9180), open only

    private static final byte[] HPKE_V1 = Bytes.ascii("HPKE-v1");
    private static final byte[] SUITE_KEM = Bytes.concat(Bytes.ascii("KEM"), Bytes.u16(0x0020));
    private static final byte[] SUITE_HPKE = Bytes.concat(Bytes.ascii("HPKE"), Bytes.u16(0x0020), Bytes.u16(0x0001), Bytes.u16(0x0002));

    private static byte[] labeledExtract(byte[] suite, byte[] salt, String label, byte[] ikm) {
        return Bytes.hkdfExtract(salt, Bytes.concat(HPKE_V1, suite, Bytes.ascii(label), ikm));
    }

    private static byte[] labeledExpand(byte[] suite, byte[] prk, String label, byte[] info, int len) {
        return Bytes.hkdfExpand(prk, Bytes.concat(Bytes.u16(len), HPKE_V1, suite, Bytes.ascii(label), info), len);
    }

    /** Returns null when the key cannot be unwrapped. */
    static byte[] hpkeOpen(byte[] skR, byte[] enc, byte[] info, byte[] aad, byte[] ct) {
        byte[] dh;
        try {
            dh = Curve25519.x25519(skR, enc);
        } catch (IllegalArgumentException e) {
            return null;
        }
        byte[] kemContext = Bytes.concat(enc, Curve25519.xPublic(skR));
        byte[] shared = labeledExpand(SUITE_KEM, labeledExtract(SUITE_KEM, new byte[0], "eae_prk", dh), "shared_secret", kemContext, 32);
        byte[] ctx = Bytes.concat(new byte[] {0}, labeledExtract(SUITE_HPKE, new byte[0], "psk_id_hash", new byte[0]), labeledExtract(SUITE_HPKE, new byte[0], "info_hash", info));
        byte[] secret = labeledExtract(SUITE_HPKE, shared, "secret", new byte[0]);
        byte[] key = labeledExpand(SUITE_HPKE, secret, "key", ctx, 32);
        byte[] nonce = labeledExpand(SUITE_HPKE, secret, "base_nonce", ctx, 12);
        byte[] pt = Aead.open("AES-256-GCM", key, nonce, ct, aad);
        Bytes.wipe(dh, shared, secret, key);
        return pt;
    }

    // ================================================================ devices and activation requests

    static String deriveDeviceId(byte[] signPublic, byte[] kxPublic) {
        return Bytes.hex(Arrays.copyOf(Bytes.sha256(Bytes.ascii("dpls-device-v1"), signPublic, kxPublic), 16));
    }

    static byte[] createActivationRequest(DeviceIdentity d, String productId, String productVersion, String platform, String customerRef, long now) {
        Map<Object, Object> r = new LinkedHashMap<>();
        r.put("v", 1L);
        r.put("deviceId", d.deviceId);
        r.put("signPublic", d.signPublic);
        r.put("kxPublic", d.kxPublic);
        r.put("productId", productId);
        r.put("productVersion", productVersion);
        r.put("platform", platform);
        r.put("createdAt", now);
        r.put("nonce", Bytes.random(16));
        if (customerRef != null && !customerRef.isEmpty()) r.put("customerRef", customerRef);
        return sign1(CTY_REQ, r, keyId(d.signPublic), d.signPrivate);
    }

    // ================================================================ versions

    private static final Pattern VER_SPLIT = Pattern.compile("[.+-]");
    private static final Pattern LEAD = Pattern.compile("^\\s*([0-9]+)");

    private static long[] verParts(String v) {
        String[] parts = VER_SPLIT.split(v, -1);
        long[] out = new long[3];
        for (int i = 0; i < 3 && i < parts.length; i++) {
            Matcher m = LEAD.matcher(parts[i]);
            out[i] = m.find() ? Long.parseLong(m.group(1).length() > 15 ? m.group(1).substring(0, 15) : m.group(1)) : 0;
        }
        return out;
    }

    static int compareVersions(String a, String b) {
        long[] pa = verParts(a), pb = verParts(b);
        for (int i = 0; i < 3; i++) if (pa[i] != pb[i]) return pa[i] < pb[i] ? -1 : 1;
        return 0;
    }

    // ================================================================ .perm

    static final class RevocationState {
        long seq = -1;
        final Set<String> licenses = new HashSet<>();
        final Set<String> devices = new HashSet<>();
        final Set<String> issuerKeyIds = new HashSet<>();
    }

    static final class VerifiedPermission {
        Map<Object, Object> payload;
        Map<Object, Object> issuer;
        String status; // valid | grace
        Long expiresAt;
    }

    private static void shape(Map<Object, Object> p) {
        for (String f : new String[] {"licenseId", "issuerId", "customerId", "productId", "edition", "licenseType"})
            if (!(p.get(f) instanceof String)) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: " + f);
        for (String f : new String[] {"v", "issuedAt", "notBefore", "graceDays", "maxDevices"})
            if (!Cbor.isInt(p.get(f))) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: " + f);
        if (!p.containsKey("notAfter") || (p.get("notAfter") != null && !Cbor.isInt(p.get("notAfter")))) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: notAfter");
        for (String f : new String[] {"devices", "users", "features", "datasets", "geo", "keys"})
            if (!(p.get(f) instanceof List)) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: " + f);
        if (!(p.get("versions") instanceof Map) || !(p.get("tables") instanceof Map)) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: versions/tables");
        if (p.containsKey("seats") && (!Cbor.isInt(p.get("seats")) || (Long) p.get("seats") < 1)) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: seats");
        if (p.containsKey("usageLimit") && (!Cbor.isInt(p.get("usageLimit")) || (Long) p.get("usageLimit") < 0)) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: usageLimit");
        for (Object d : (List<?>) p.get("devices")) {
            if (!(d instanceof Map) || !(((Map<?, ?>) d).get("deviceId") instanceof String) || !(((Map<?, ?>) d).get("kxPublic") instanceof byte[]))
                DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: devices[]");
        }
        for (Object k : (List<?>) p.get("keys")) {
            if (!(k instanceof Map)) DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: keys[]");
            Map<?, ?> m = (Map<?, ?>) k;
            if (!(m.get("keyId") instanceof String && m.get("assetId") instanceof String && m.get("deviceId") instanceof String && m.get("enc") instanceof byte[] && m.get("ct") instanceof byte[]))
                DplsException.fail(DplsException.FORMAT_INVALID, "permission payload: keys[]");
        }
    }

    private static void constraints(Map<Object, Object> cert, Map<Object, Object> p) {
        if (!(cert.get("constraints") instanceof Map)) return;
        Map<?, ?> c = (Map<?, ?>) cert.get("constraints");
        String who = "issuer " + cert.get("issuerId") + " not permitted: ";
        if (c.get("products") instanceof List && !((List<?>) c.get("products")).contains(p.get("productId"))) DplsException.fail(DplsException.ISSUER_UNTRUSTED, who + "product " + p.get("productId"));
        if (c.get("maxDevices") instanceof Long && (Long) p.get("maxDevices") > (Long) c.get("maxDevices")) DplsException.fail(DplsException.ISSUER_UNTRUSTED, who + "maxDevices");
        if (c.get("licenseTypes") instanceof List && !((List<?>) c.get("licenseTypes")).contains(p.get("licenseType"))) DplsException.fail(DplsException.ISSUER_UNTRUSTED, who + "license type " + p.get("licenseType"));
        if (c.get("maxValidityDays") instanceof Long) {
            if (p.get("notAfter") == null) DplsException.fail(DplsException.ISSUER_UNTRUSTED, who + "perpetual licences");
            else if (((Long) p.get("notAfter") - (Long) p.get("notBefore")) / (double) DAY > (Long) c.get("maxValidityDays")) DplsException.fail(DplsException.ISSUER_UNTRUSTED, who + "validity");
        }
    }

    /** Everything a client must check before granting access (FR-101, SRS §12.4). */
    static VerifiedPermission verifyPermission(byte[] data, List<byte[]> anchors, String productId, String productVersion, String deviceId, long now, RevocationState rev) {
        Sign1 m = parseSign1(data, CTY_PERM);
        Object certBytes = m.unprotected.get("dpls.cert");
        if (!(certBytes instanceof byte[])) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "permission carries no issuer certificate");
        Map<Object, Object> p = Cbor.map(m.payload, "permission");
        shape(p);
        Map<Object, Object> issuer = verifyCertificate((byte[]) certBytes, anchors, rev.issuerKeyIds, "license", (Long) p.get("issuedAt"));
        byte[] issuerKey = (byte[]) issuer.get("publicKey");
        if (!Arrays.equals(keyId(issuerKey), m.kid)) DplsException.fail(DplsException.SIGNATURE_INVALID, "kid does not match issuer certificate");
        verifySign1(m, issuerKey);
        if ((Long) p.get("v") != 1) DplsException.fail(DplsException.FORMAT_UNSUPPORTED_VERSION, "perm v" + p.get("v"));
        if (!p.get("issuerId").equals(issuer.get("issuerId"))) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "issuerId does not match certificate");
        if ((Long) p.get("issuedAt") > now + DAY) DplsException.fail(DplsException.CLOCK_ROLLBACK, "licence issued in the future: device clock is behind");
        constraints(issuer, p);
        if (!productId.equals(p.get("productId"))) DplsException.fail(DplsException.PRODUCT_MISMATCH, "licence is for " + p.get("productId"));
        if (productVersion != null) {
            Map<?, ?> v = (Map<?, ?>) p.get("versions");
            if (v.get("min") instanceof String && compareVersions(productVersion, (String) v.get("min")) < 0) DplsException.fail(DplsException.VERSION_UNSUPPORTED, "requires >= " + v.get("min"));
            if (v.get("max") instanceof String && compareVersions(productVersion, (String) v.get("max")) > 0) DplsException.fail(DplsException.VERSION_UNSUPPORTED, "licensed up to " + v.get("max"));
        }
        List<?> devices = (List<?>) p.get("devices");
        if (deviceId != null) {
            boolean found = false;
            for (Object d : devices) found |= deviceId.equals(((Map<?, ?>) d).get("deviceId"));
            if (!found) DplsException.fail(DplsException.DEVICE_UNAUTHORIZED, "this device is not authorised by the licence");
        }
        if (devices.size() > (Long) p.get("maxDevices")) DplsException.fail(DplsException.FORMAT_INVALID, "device list exceeds maxDevices");
        if (rev.licenses.contains(p.get("licenseId"))) DplsException.fail(DplsException.LICENSE_REVOKED, "licence " + p.get("licenseId") + " has been revoked");
        if (deviceId != null && rev.devices.contains(deviceId)) DplsException.fail(DplsException.LICENSE_REVOKED, "this device has been deactivated");
        if (now < (Long) p.get("notBefore")) DplsException.fail(DplsException.LICENSE_NOT_YET_VALID, "valid from " + iso((Long) p.get("notBefore")));
        VerifiedPermission out = new VerifiedPermission();
        out.status = "valid";
        Long notAfter = (Long) p.get("notAfter");
        if (notAfter != null && now > notAfter) {
            if (now > notAfter + (Long) p.get("graceDays") * DAY) DplsException.fail(DplsException.LICENSE_EXPIRED, "expired " + iso(notAfter));
            out.status = "grace";
        }
        out.payload = p;
        out.issuer = issuer;
        out.expiresAt = notAfter;
        return out;
    }

    static String iso(long ts) {
        return java.time.Instant.ofEpochSecond(ts).toString();
    }

    static byte[] unwrapDataKey(Map<Object, Object> p, DeviceIdentity d, String dekId) {
        for (Object o : (List<?>) p.get("keys")) {
            Map<?, ?> k = (Map<?, ?>) o;
            if (dekId.equals(k.get("keyId")) && d.deviceId.equals(k.get("deviceId"))) {
                byte[] info = Bytes.ascii("dpls-perm-v1\0" + p.get("licenseId") + "\0" + k.get("keyId") + "\0" + k.get("assetId") + "\0" + k.get("deviceId"));
                byte[] dek = hpkeOpen(d.kxPrivate, (byte[]) k.get("enc"), info, new byte[0], (byte[]) k.get("ct"));
                if (dek == null || dek.length != 32) DplsException.fail(DplsException.DECRYPTION_FAILED, "could not unwrap data key (wrong device key?)");
                return dek;
            }
        }
        throw new DplsException(DplsException.PERMISSION_DENIED, "licence grants no key " + dekId + " for this device");
    }

    // ================================================================ site licence leases (same formats as src/core/lease.ts)

    static final String CTY_LEASE_REQ = "application/dpls-lease-req+cbor";
    static final String CTY_LEASE = "application/dpls-lease+cbor";
    private static final long SAFE_MAX = (1L << 53) - 1;

    private static boolean safeInt(Object v) {
        return v instanceof Long && Math.abs((Long) v) <= SAFE_MAX;
    }

    /** Signed by the workstation's device key (proof of possession); action is acquire, release or usage. */
    static byte[] createLeaseRequest(DeviceIdentity d, String action, String productId, String productVersion, String user, Long units, long now) {
        if (!action.equals("acquire") && !action.equals("release") && !action.equals("usage")) throw new IllegalArgumentException("action must be acquire, release or usage");
        Map<Object, Object> r = new LinkedHashMap<>();
        r.put("v", 1L);
        r.put("action", action);
        r.put("deviceId", d.deviceId);
        r.put("signPublic", d.signPublic);
        r.put("kxPublic", d.kxPublic);
        r.put("productId", productId);
        r.put("productVersion", productVersion);
        r.put("createdAt", now);
        r.put("nonce", Bytes.random(16));
        if (user != null && !user.isEmpty()) r.put("user", user);
        if (units != null) r.put("units", units);
        return sign1(CTY_LEASE_REQ, r, keyId(d.signPublic), d.signPrivate);
    }

    static final class VerifiedLease {
        Map<Object, Object> lease;
        VerifiedPermission permission;
        byte[] revBytes;
    }

    /** Everything that must hold before a lease is used (see verifyLease in src/core/lease.ts). */
    static VerifiedLease verifyLease(byte[] data, List<byte[]> anchors, String productId, String productVersion, String clientDeviceId, RevocationState rev, long now) {
        Sign1 m = parseSign1(data, CTY_LEASE);
        Object perm = m.unprotected.get("dpls.perm");
        Object srv = m.unprotected.get("dpls.server");
        Object revBytes = m.unprotected.get("dpls.rev");
        if (!(perm instanceof byte[]) || !(srv instanceof List) || ((List<?>) srv).size() != 2 || !(((List<?>) srv).get(0) instanceof byte[]) || !(((List<?>) srv).get(1) instanceof byte[]))
            DplsException.fail(DplsException.LEASE_INVALID, "lease does not carry the server licence and keys");
        byte[] signPublic = (byte[]) ((List<?>) srv).get(0);
        byte[] kxPublic = (byte[]) ((List<?>) srv).get(1);
        if (!Arrays.equals(keyId(signPublic), m.kid)) DplsException.fail(DplsException.LEASE_INVALID, "lease kid does not match the server key");
        verifySign1(m, signPublic);
        if (!(m.payload instanceof Map)) DplsException.fail(DplsException.LEASE_INVALID, "malformed lease");
        Map<Object, Object> l = Cbor.map(m.payload, "lease");
        if (!Long.valueOf(1).equals(l.get("v")) || !(l.get("leaseId") instanceof String) || !(l.get("keys") instanceof List) || !safeInt(l.get("expiresAt")) || !safeInt(l.get("issuedAt")))
            DplsException.fail(DplsException.LEASE_INVALID, "malformed lease");
        for (Object k : (List<?>) l.get("keys")) {
            if (!(k instanceof Map)) DplsException.fail(DplsException.LEASE_INVALID, "malformed lease");
            Map<?, ?> km = (Map<?, ?>) k;
            if (!(km.get("keyId") instanceof String && km.get("assetId") instanceof String && km.get("enc") instanceof byte[] && km.get("ct") instanceof byte[]))
                DplsException.fail(DplsException.LEASE_INVALID, "malformed lease");
        }
        String serverDeviceId = deriveDeviceId(signPublic, kxPublic);
        if (!serverDeviceId.equals(l.get("serverDeviceId"))) DplsException.fail(DplsException.LEASE_INVALID, "lease server id does not match its keys");
        // The server's own licence: signed by the issuer, for this product and version, and naming the server device.
        VerifiedPermission permission = verifyPermission((byte[]) perm, anchors, productId, productVersion, serverDeviceId, now, rev);
        Map<Object, Object> p = permission.payload;
        if ((!"network".equals(p.get("licenseType")) && !"concurrent".equals(p.get("licenseType"))) || !(p.get("seats") instanceof Long))
            DplsException.fail(DplsException.LEASE_INVALID, "a " + p.get("licenseType") + " licence without a seat count cannot be shared over the network");
        if (!p.get("licenseId").equals(l.get("licenseId")) || !p.get("productId").equals(l.get("productId"))) DplsException.fail(DplsException.LEASE_INVALID, "lease does not match the server licence");
        if (!clientDeviceId.equals(l.get("clientDeviceId"))) DplsException.fail(DplsException.LEASE_INVALID, "lease was issued to another workstation");
        if ((Long) l.get("issuedAt") > now + 300) DplsException.fail(DplsException.CLOCK_ROLLBACK, "lease issued in the future: check the clocks");
        if (now >= (Long) l.get("expiresAt")) DplsException.fail(DplsException.LEASE_INVALID, "lease has expired");
        if (!safeInt(l.get("seatsInUse")) || (Long) l.get("seatsInUse") > (Long) p.get("seats")) DplsException.fail(DplsException.LEASE_INVALID, "server reports more seats in use than licensed");
        VerifiedLease out = new VerifiedLease();
        out.lease = l;
        out.permission = permission;
        out.revBytes = revBytes instanceof byte[] ? (byte[]) revBytes : null;
        return out;
    }

    static byte[] unwrapLeaseKey(Map<Object, Object> lease, DeviceIdentity d, String dekId) {
        for (Object o : (List<?>) lease.get("keys")) {
            Map<?, ?> k = (Map<?, ?>) o;
            if (!dekId.equals(k.get("keyId"))) continue;
            byte[] info = Bytes.ascii("dpls-lease-v1\0" + lease.get("leaseId") + "\0" + k.get("keyId") + "\0" + k.get("assetId") + "\0" + d.deviceId);
            byte[] dek = hpkeOpen(d.kxPrivate, (byte[]) k.get("enc"), info, new byte[0], (byte[]) k.get("ct"));
            if (dek == null || dek.length != 32) DplsException.fail(DplsException.DECRYPTION_FAILED, "could not unwrap the leased key");
            return dek;
        }
        throw new DplsException(DplsException.PERMISSION_DENIED, "lease grants no key " + dekId);
    }

    // ================================================================ .rev

    /** Verify a .rev and merge it (set union, see license.ts); returns {@code state} itself when nothing changed. */
    static RevocationState importRevocationList(byte[] data, List<byte[]> anchors, Set<String> revokedKeyIds, RevocationState state, long now) {
        Sign1 m = parseSign1(data, CTY_REV);
        Object certBytes = m.unprotected.get("dpls.cert");
        if (!(certBytes instanceof byte[])) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "revocation list carries no certificate");
        Map<Object, Object> r = Cbor.map(m.payload, "revocation list");
        long at = Cbor.isInt(r.get("issuedAt")) ? (Long) r.get("issuedAt") : now;
        Set<String> revoked = new HashSet<String>(revokedKeyIds);
        revoked.addAll(state.issuerKeyIds);
        Map<Object, Object> issuer = verifyCertificate((byte[]) certBytes, anchors, revoked, "revocation", at);
        if (issuer.get("constraints") != null) DplsException.fail(DplsException.ISSUER_UNTRUSTED, "constrained issuer " + issuer.get("issuerId") + " may not sign revocation lists");
        byte[] issuerKey = (byte[]) issuer.get("publicKey");
        if (!Arrays.equals(keyId(issuerKey), m.kid)) DplsException.fail(DplsException.SIGNATURE_INVALID, "kid mismatch");
        verifySign1(m, issuerKey);
        if (!Long.valueOf(1).equals(r.get("v")) || !Cbor.isInt(r.get("seq")) || !(r.get("licenses") instanceof List) || !(r.get("devices") instanceof List) || !(r.get("issuerKeyIds") instanceof List))
            DplsException.fail(DplsException.FORMAT_INVALID, "malformed revocation list");
        RevocationState next = new RevocationState();
        next.seq = Math.max(state.seq, (Long) r.get("seq"));
        next.licenses.addAll(state.licenses);
        next.devices.addAll(state.devices);
        next.issuerKeyIds.addAll(state.issuerKeyIds);
        for (String k : new String[] {"licenses", "devices", "issuerKeyIds"})
            for (Object x : (List<?>) r.get(k)) if (!(x instanceof String)) DplsException.fail(DplsException.FORMAT_INVALID, "malformed revocation list");
        for (Object x : (List<?>) r.get("licenses")) next.licenses.add((String) x);
        for (Object x : (List<?>) r.get("devices")) next.devices.add((String) x);
        for (Object x : (List<?>) r.get("issuerKeyIds")) next.issuerKeyIds.add((String) x);
        boolean adds = next.licenses.size() != state.licenses.size() || next.devices.size() != state.devices.size() || next.issuerKeyIds.size() != state.issuerKeyIds.size();
        if (!adds && (Long) r.get("seq") <= state.seq) return state;
        return next;
    }

    static long revocationSeq(byte[] data) {
        try {
            Object seq = Cbor.map(parseSign1(data, CTY_REV).payload, "revocation list").get("seq");
            return Cbor.isInt(seq) ? (Long) seq : -1;
        } catch (RuntimeException e) {
            return -1;
        }
    }

    /** State from every stored list; lists signed by a key some list revokes are dropped. */
    static RevocationState rebuildRevocations(List<byte[]> lists, List<byte[]> anchors, long now) {
        List<byte[]> ordered = new ArrayList<byte[]>(lists);
        Collections.sort(ordered, new Comparator<byte[]>() {
            public int compare(byte[] a, byte[] b) { return Long.compare(revocationSeq(a), revocationSeq(b)); }
        });
        Set<String> revoked = new HashSet<String>();
        while (true) {
            RevocationState state = new RevocationState();
            for (byte[] b : ordered) {
                try {
                    state = importRevocationList(b, anchors, revoked, state, now);
                } catch (DplsException e) {
                    // unverifiable, or signed by a revoked key
                }
            }
            if (revoked.containsAll(state.issuerKeyIds)) return state;
            revoked.addAll(state.issuerKeyIds);
        }
    }
}
