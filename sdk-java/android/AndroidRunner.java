package com.dpls.sdk;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

/**
 * Runs Java SDK commands inside an Android app process (test/android.test.ts), where the app's own Android Keystore
 * is available. "am instrument -w -e batch NAME com.dpls.sdktest/com.dpls.sdk.AndroidRunner" reads files/NAME from the
 * app's private storage: one command per line, arguments separated by tabs, @DIR@ replaced by the files folder. Lines
 * starting with # are test hooks: "#keyinfo ALIAS" reports where the Keystore holds a key, "#delete-key ALIAS"
 * deletes it, "#android" reports whether the SDK sees Android. The output (one JSON object per line) is returned
 * base64-encoded as the result "out".
 */
public final class AndroidRunner extends Instrumentation {
    private Bundle args;

    @Override
    public void onCreate(Bundle arguments) {
        args = arguments;
        start();
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        StringBuilder out = new StringBuilder();
        try {
            File dir = getTargetContext().getFilesDir();
            String name = args.getString("batch");
            if (name == null || !name.matches("[A-Za-z0-9._-]+")) throw new IllegalArgumentException("missing or bad -e batch NAME");
            for (String line : new String(Files.readAllBytes(new File(dir, name).toPath()), StandardCharsets.UTF_8).split("\n")) {
                line = line.replace("\r", "").replace("@DIR@", dir.getAbsolutePath());
                if (line.trim().isEmpty()) continue;
                try {
                    out.append(line.startsWith("#") ? hook(line.substring(1).split("\t")) : Main.run(line.split("\t"))).append('\n');
                } catch (DplsException e) {
                    out.append("{\"error\":").append(Main.json(e.getCode())).append(",\"message\":").append(Main.json(e.getMessage())).append("}\n");
                } catch (Exception e) {
                    out.append("{\"exception\":").append(Main.json(e.toString())).append("}\n");
                }
            }
        } catch (Throwable t) {
            out.append("{\"fatal\":").append(Main.json(t.toString())).append("}\n");
        }
        result.putString("out", Base64.getEncoder().encodeToString(out.toString().getBytes(StandardCharsets.UTF_8)));
        finish(Activity.RESULT_OK, result);
    }

    private static String hook(String[] a) throws Exception {
        switch (a[0]) {
            case "android":
                return "{\"android\":" + DeviceIdentity.androidAvailable() + "}";
            case "delete-key":
                DeviceIdentity.androidDeleteKey(a[1]);
                return "{\"deleted\":" + Main.json(a[1]) + "}";
            case "keyinfo": {
                java.security.KeyStore ks = java.security.KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                javax.crypto.SecretKey k = (javax.crypto.SecretKey) ks.getKey(a[1], null);
                if (k == null) return "{\"key\":null}";
                android.security.keystore.KeyInfo info = (android.security.keystore.KeyInfo) javax.crypto.SecretKeyFactory
                    .getInstance(k.getAlgorithm(), "AndroidKeyStore").getKeySpec(k, android.security.keystore.KeyInfo.class);
                String level;
                if (android.os.Build.VERSION.SDK_INT >= 31) {
                    int s = info.getSecurityLevel();
                    level = s == android.security.keystore.KeyProperties.SECURITY_LEVEL_STRONGBOX ? "strongbox"
                        : s == android.security.keystore.KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ? "tee"
                        : s == android.security.keystore.KeyProperties.SECURITY_LEVEL_SOFTWARE ? "software" : "other-" + s;
                } else {
                    level = info.isInsideSecureHardware() ? "secure-hardware" : "software";
                }
                return "{\"key\":" + Main.json(a[1]) + ",\"algorithm\":" + Main.json(k.getAlgorithm()) + ",\"size\":" + info.getKeySize()
                    + ",\"level\":" + Main.json(level) + ",\"exportable\":" + (k.getEncoded() != null) + "}";
            }
            default:
                throw new IllegalArgumentException("unknown hook " + a[0]);
        }
    }
}
