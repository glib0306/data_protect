package com.dpls.sdk;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * This device's key pairs and their storage in device.cbor, shared with the
 * Node and Python SDKs:
 *   v1  {v:1, signPrivate, signPublic, kxPrivate, kxPublic}       keys in the clear (file permissions only)
 *   v2  {v:2, protection:'dpapi', signPublic, kxPublic, blob}      blob = DPAPI(CurrentUser, entropy "dpls-device-v2")
 *                                                                 over CBOR {signPrivate, kxPrivate}
 *   v3  {v:3, protection:'tpm', signPublic, kxPublic, keyName, blob}
 *                                                                 keyName = "dpls-device-" + deviceId, a non-exportable
 *                                                                 RSA-2048 key in the Microsoft Platform Crypto Provider
 *                                                                 (the TPM); blob = RSA-OAEP-SHA256 over the same secret
 *   v4  {v:4, protection:'android-keystore', signPublic, kxPublic, keyAlias, iv, blob}
 *                                                                 keyAlias = "dpls-device-" + deviceId, a non-exportable
 *                                                                 AES-256 key in the Android Keystore (StrongBox when the
 *                                                                 device has one); blob = AES-GCM over the same secret,
 *                                                                 additional data "dpls-device-v4:" + deviceId
 * Java has no DPAPI or CNG binding, so v2 and v3 go through Windows PowerShell
 * (the same way the Node SDK does); keys travel on stdin. v4 uses the standard
 * JCA "AndroidKeyStore" provider; the Android-only KeyGenParameterSpec is reached
 * by reflection, so the same jar builds with any JDK and runs on desktops too.
 */
public final class DeviceIdentity {
    final byte[] signPrivate;
    final byte[] signPublic;
    final byte[] kxPrivate;
    final byte[] kxPublic;
    final String deviceId;

    DeviceIdentity(byte[] signPrivate, byte[] signPublic, byte[] kxPrivate, byte[] kxPublic) {
        this.signPrivate = signPrivate;
        this.signPublic = signPublic;
        this.kxPrivate = kxPrivate;
        this.kxPublic = kxPublic;
        this.deviceId = Formats.deriveDeviceId(signPublic, kxPublic);
    }

    public String getDeviceId() {
        return deviceId;
    }

    static DeviceIdentity generate() {
        byte[] seed = Bytes.random(32);
        byte[] kx = Bytes.random(32);
        return new DeviceIdentity(seed, Curve25519.edPublic(seed), kx, Curve25519.xPublic(kx));
    }

    void wipe() {
        Bytes.wipe(signPrivate, kxPrivate);
    }

    // ---------------------------------------------------------------- storage

    static boolean dpapiAvailable() {
        return System.getProperty("os.name", "").toLowerCase().startsWith("windows");
    }

    private static final String PS_HEAD =
        "$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;"
            + "$d=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());"
            + "$e=[Text.Encoding]::UTF8.GetBytes('dpls-device-v2');";

    private static byte[] dpapi(byte[] data, boolean protect) {
        String script = PS_HEAD + "$o=[Security.Cryptography.ProtectedData]::" + (protect ? "Protect" : "Unprotect")
            + "($d,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Convert]::ToBase64String($o))";
        return powershell(script, data, "DPAPI " + (protect ? "protect" : "unprotect"));
    }

    static final String TPM_PROVIDER = "Microsoft Platform Crypto Provider";

    static String tpmKeyName(String deviceId) {
        return "dpls-device-" + deviceId;
    }

    private static String checkKeyName(String keyName) {
        if (!keyName.matches("dpls-device-[0-9a-f]{32}")) throw new IllegalArgumentException("invalid device key name");
        return keyName;
    }

    // ---------------------------------------------------------------- Android Keystore (v4)

    static final String ANDROID_KEYSTORE = "AndroidKeyStore";

    static boolean androidAvailable() {
        return "Dalvik".equals(System.getProperty("java.vm.name")) || System.getProperty("java.vendor", "").contains("Android");
    }

    private static byte[] androidAad(String deviceId) {
        return ("dpls-device-v4:" + deviceId).getBytes(StandardCharsets.US_ASCII);
    }

    private static java.security.KeyStore androidKeyStore() throws java.security.GeneralSecurityException, IOException {
        java.security.KeyStore ks = java.security.KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        return ks;
    }

    /** Creates the AES-256-GCM key alias in the Android Keystore, in StrongBox when the device has one. Returns true for StrongBox. */
    private static boolean androidCreateKey(String alias) throws java.security.GeneralSecurityException {
        for (boolean strongBox : new boolean[] {true, false}) {
            java.security.spec.AlgorithmParameterSpec spec;
            try {
                Class<?> b = Class.forName("android.security.keystore.KeyGenParameterSpec$Builder");
                Object builder = b.getConstructor(String.class, int.class).newInstance(alias, 3); // PURPOSE_ENCRYPT | PURPOSE_DECRYPT
                b.getMethod("setBlockModes", String[].class).invoke(builder, (Object) new String[] {"GCM"});
                b.getMethod("setEncryptionPaddings", String[].class).invoke(builder, (Object) new String[] {"NoPadding"});
                b.getMethod("setKeySize", int.class).invoke(builder, 256);
                if (strongBox) b.getMethod("setIsStrongBoxBacked", boolean.class).invoke(builder, true); // API 28+
                spec = (java.security.spec.AlgorithmParameterSpec) b.getMethod("build").invoke(builder);
            } catch (ReflectiveOperationException e) {
                if (strongBox) continue;
                throw new IllegalStateException("Android Keystore is not available: " + e, e);
            }
            try {
                javax.crypto.KeyGenerator g = javax.crypto.KeyGenerator.getInstance("AES", ANDROID_KEYSTORE);
                g.init(spec);
                g.generateKey();
                return strongBox;
            } catch (java.security.ProviderException e) {
                // StrongBoxUnavailableException is a ProviderException: no StrongBox, so use the TEE (or software) keystore
                if (!strongBox) throw e;
            }
        }
        throw new IllegalStateException("unreachable");
    }

    private static byte[] androidCipher(String alias, int mode, byte[] iv, byte[] aad, byte[] data) throws java.security.GeneralSecurityException, IOException {
        java.security.Key k = androidKeyStore().getKey(checkKeyName(alias), null);
        if (!(k instanceof javax.crypto.SecretKey)) throw new java.security.UnrecoverableKeyException("no Android Keystore key " + alias);
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        if (mode == javax.crypto.Cipher.ENCRYPT_MODE) c.init(mode, k); // the keystore chooses the IV
        else c.init(mode, k, new javax.crypto.spec.GCMParameterSpec(128, iv));
        c.updateAAD(aad);
        byte[] out = c.doFinal(data);
        if (mode == javax.crypto.Cipher.ENCRYPT_MODE) {
            byte[] chosen = c.getIV();
            System.arraycopy(chosen, 0, iv, 0, Math.min(iv.length, chosen.length));
            if (chosen.length != iv.length) throw new IllegalStateException("unexpected GCM IV length " + chosen.length);
        }
        return out;
    }

    /** Deletes the Android Keystore key that seals a device; its device keys become unreadable. */
    static void androidDeleteKey(String alias) {
        try {
            androidKeyStore().deleteEntry(checkKeyName(alias));
        } catch (java.security.GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Android Keystore key deletion failed: " + e.getMessage(), e);
        }
    }

    private static String tpmOpen(String keyName) {
        return "$k=[Security.Cryptography.CngKey]::Open('" + checkKeyName(keyName) + "',[Security.Cryptography.CngProvider]::new('" + TPM_PROVIDER + "'));";
    }

    /** Seal (create the TPM key and encrypt) or unseal data with the TPM key keyName. */
    static byte[] tpm(String keyName, byte[] data, boolean seal) {
        String get = seal
            ? "$p=[Security.Cryptography.CngKeyCreationParameters]::new();$p.Provider=[Security.Cryptography.CngProvider]::new('" + TPM_PROVIDER + "');"
                + "$p.KeyCreationOptions=[Security.Cryptography.CngKeyCreationOptions]::OverwriteExistingKey;"
                + "$p.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes(2048),'None'));"
                + "$k=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,'" + checkKeyName(keyName) + "',$p);"
            : tpmOpen(keyName);
        String script = "$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Core;"
            + "$d=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());" + get
            + "$r=[Security.Cryptography.RSACng]::new($k);"
            + "try{$o=$r." + (seal ? "Encrypt" : "Decrypt") + "($d,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)}"
            + (seal ? "catch{$k.Delete();throw}" : "catch{throw}")
            + ";[Console]::Out.Write([Convert]::ToBase64String($o))";
        return powershell(script, data, seal ? "TPM seal" : "TPM unseal");
    }

    /** Delete the TPM key that seals a device; its device keys become unreadable. */
    static void tpmDeleteKey(String keyName) {
        powershell("$ErrorActionPreference='Stop';" + tpmOpen(keyName) + "$k.Delete()", new byte[0], "TPM key deletion");
    }

    private static byte[] powershell(String script, byte[] data, String what) {
        try {
            Process p = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).redirectErrorStream(false).start();
            try (OutputStream in = p.getOutputStream()) {
                in.write(Base64.getEncoder().encode(data));
            }
            byte[] out = readAll(p.getInputStream());
            byte[] err = readAll(p.getErrorStream());
            if (p.waitFor() != 0) throw new IllegalStateException(what + " failed: " + new String(err, StandardCharsets.UTF_8).trim());
            return Base64.getDecoder().decode(new String(out, StandardCharsets.US_ASCII).trim());
        } catch (IOException | InterruptedException e) {
            throw new IllegalStateException(what + " is not available: " + e.getMessage(), e);
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        return b.toByteArray();
    }

    /**
     * protection: "auto" (DPAPI on Windows, the Android Keystore on Android, else "file"), "dpapi", "tpm",
     * "android-keystore" or "file". Never overwrites an existing identity.
     */
    String save(File file, String protection) throws IOException {
        if ("auto".equals(protection)) protection = dpapiAvailable() ? "dpapi" : androidAvailable() ? "android-keystore" : "file";
        Map<Object, Object> doc = new LinkedHashMap<>();
        if ("android-keystore".equals(protection)) {
            if (!androidAvailable()) throw new IllegalArgumentException("Android Keystore key protection is only available on Android");
            Map<Object, Object> secret = new LinkedHashMap<>();
            secret.put("signPrivate", signPrivate);
            secret.put("kxPrivate", kxPrivate);
            byte[] plain = Cbor.encode(secret);
            String alias = tpmKeyName(deviceId);
            byte[] iv = new byte[12];
            boolean created = false;
            try {
                androidCreateKey(alias);
                created = true;
                doc.put("v", 4L);
                doc.put("protection", "android-keystore");
                doc.put("signPublic", signPublic);
                doc.put("kxPublic", kxPublic);
                doc.put("keyAlias", alias);
                byte[] blob = androidCipher(alias, javax.crypto.Cipher.ENCRYPT_MODE, iv, androidAad(deviceId), plain);
                doc.put("iv", iv);
                doc.put("blob", blob);
                Files.write(file.toPath(), Cbor.encode(doc), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            } catch (java.security.GeneralSecurityException | IOException | RuntimeException e) {
                if (created) {
                    try {
                        androidDeleteKey(alias);
                    } catch (RuntimeException ignored) {
                        // keep the original error
                    }
                }
                if (e instanceof IOException) throw (IOException) e;
                if (e instanceof RuntimeException) throw (RuntimeException) e;
                throw new IllegalStateException("Android Keystore sealing failed: " + e.getMessage(), e);
            } finally {
                Bytes.wipe(plain);
            }
            file.setReadable(false, false);
            file.setReadable(true, true);
            return protection;
        } else if ("dpapi".equals(protection)) {
            Map<Object, Object> secret = new LinkedHashMap<>();
            secret.put("signPrivate", signPrivate);
            secret.put("kxPrivate", kxPrivate);
            byte[] plain = Cbor.encode(secret);
            doc.put("v", 2L);
            doc.put("protection", "dpapi");
            doc.put("signPublic", signPublic);
            doc.put("kxPublic", kxPublic);
            doc.put("blob", dpapi(plain, true));
            Bytes.wipe(plain);
        } else if ("tpm".equals(protection)) {
            if (!dpapiAvailable()) throw new IllegalArgumentException("TPM key protection needs Windows with a TPM");
            Map<Object, Object> secret = new LinkedHashMap<>();
            secret.put("signPrivate", signPrivate);
            secret.put("kxPrivate", kxPrivate);
            byte[] plain = Cbor.encode(secret);
            String keyName = tpmKeyName(deviceId);
            doc.put("v", 3L);
            doc.put("protection", "tpm");
            doc.put("signPublic", signPublic);
            doc.put("kxPublic", kxPublic);
            doc.put("keyName", keyName);
            try {
                doc.put("blob", tpm(keyName, plain, true));
            } finally {
                Bytes.wipe(plain);
            }
            try {
                Files.write(file.toPath(), Cbor.encode(doc), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            } catch (IOException e) {
                try {
                    tpmDeleteKey(keyName);
                } catch (RuntimeException ignored) {
                    // keep the original error
                }
                throw e;
            }
            file.setReadable(false, false);
            file.setReadable(true, true);
            return protection;
        } else if ("file".equals(protection)) {
            doc.put("v", 1L);
            doc.put("signPrivate", signPrivate);
            doc.put("signPublic", signPublic);
            doc.put("kxPrivate", kxPrivate);
            doc.put("kxPublic", kxPublic);
        } else throw new IllegalArgumentException("unknown key protection " + protection);
        Files.write(file.toPath(), Cbor.encode(doc), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        file.setReadable(false, false);
        file.setReadable(true, true);
        return protection;
    }

    static DeviceIdentity load(File file) throws IOException {
        Map<Object, Object> d = Cbor.map(Cbor.decode(Files.readAllBytes(file.toPath())), "device.cbor");
        DeviceIdentity dev;
        if (Long.valueOf(2).equals(d.get("v")) && "dpapi".equals(d.get("protection"))) {
            Map<Object, Object> s = Cbor.map(Cbor.decode(dpapi(Cbor.bytes(d, "blob"), false)), "device secret");
            dev = new DeviceIdentity(Cbor.bytes(s, "signPrivate"), Cbor.bytes(d, "signPublic"), Cbor.bytes(s, "kxPrivate"), Cbor.bytes(d, "kxPublic"));
        } else if (Long.valueOf(3).equals(d.get("v")) && "tpm".equals(d.get("protection")) && d.get("keyName") instanceof String) {
            byte[] opened;
            try {
                opened = tpm((String) d.get("keyName"), Cbor.bytes(d, "blob"), false);
            } catch (IllegalStateException e) {
                throw new DplsException(DplsException.DEVICE_UNAUTHORIZED, "device keys are sealed by a TPM key that is not on this computer (the state folder was copied from another computer, or the key was deleted); create new device keys and activate again");
            }
            Map<Object, Object> s = Cbor.map(Cbor.decode(opened), "device secret");
            dev = new DeviceIdentity(Cbor.bytes(s, "signPrivate"), Cbor.bytes(d, "signPublic"), Cbor.bytes(s, "kxPrivate"), Cbor.bytes(d, "kxPublic"));
        } else if (Long.valueOf(4).equals(d.get("v")) && "android-keystore".equals(d.get("protection")) && d.get("keyAlias") instanceof String) {
            byte[] signPublic = Cbor.bytes(d, "signPublic"), kxPublic = Cbor.bytes(d, "kxPublic"), iv = Cbor.bytes(d, "iv");
            String alias = (String) d.get("keyAlias");
            if (!androidAvailable())
                throw new DplsException(DplsException.DEVICE_UNAUTHORIZED, "device keys are sealed by the Android Keystore of the Android device that created this state folder; create new device keys and activate again");
            if (iv.length != 12) throw new IOException("device key file is malformed");
            byte[] opened;
            try {
                opened = androidCipher(alias, javax.crypto.Cipher.DECRYPT_MODE, iv, androidAad(Formats.deriveDeviceId(signPublic, kxPublic)), Cbor.bytes(d, "blob"));
            } catch (java.security.GeneralSecurityException | IOException | RuntimeException e) {
                throw new DplsException(DplsException.DEVICE_UNAUTHORIZED, "device keys are sealed by an Android Keystore key that is not on this device (the state folder was copied from another device, the app was reinstalled, or the key was deleted); create new device keys and activate again");
            }
            Map<Object, Object> s = Cbor.map(Cbor.decode(opened), "device secret");
            Bytes.wipe(opened);
            dev = new DeviceIdentity(Cbor.bytes(s, "signPrivate"), signPublic, Cbor.bytes(s, "kxPrivate"), kxPublic);
        } else if (Long.valueOf(1).equals(d.get("v"))) {
            dev = new DeviceIdentity(Cbor.bytes(d, "signPrivate"), Cbor.bytes(d, "signPublic"), Cbor.bytes(d, "kxPrivate"), Cbor.bytes(d, "kxPublic"));
        } else throw new IOException("unsupported device key file");
        // The private keys must belong to the stored public keys.
        if (!java.util.Arrays.equals(Curve25519.edPublic(dev.signPrivate), dev.signPublic) || !java.util.Arrays.equals(Curve25519.xPublic(dev.kxPrivate), dev.kxPublic))
            throw new IOException("device key file is inconsistent");
        return dev;
    }
}
