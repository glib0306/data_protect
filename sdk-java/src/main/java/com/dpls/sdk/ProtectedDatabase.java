package com.dpls.sdk;

import java.io.Closeable;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A SQLCipher product database opened in place and read-only (see {@link DplsClient#openProtectedSqlite}). Queries
 * return rows as maps from column name to value: Long, Double, String, byte[] or null.
 *
 * <p>This class needs the optional native library {@code dpls_jni} (dpls_jni.dll, libdpls_jni.so or .dylib), which
 * contains SQLite3 Multiple Ciphers, the engine the Node and C SDKs use. It is looked for in this order: the file named
 * by the system property {@code dpls.jni}, next to dpls-sdk.jar, then on {@code java.library.path}. Everything else
 * in the SDK works without it.
 *
 * <p>The application enforces table, field and row rights itself, with {@link DplsClient#checkPermission} and
 * {@link DplsClient#rowFilter}, in the queries it runs. Writes are refused.
 */
public final class ProtectedDatabase implements Closeable {
    private static volatile boolean loaded;
    private long handle;

    private ProtectedDatabase(long handle) {
        this.handle = handle;
    }

    /** Opens a database with a raw 32-byte key (the caller wipes it). DplsClient.openProtectedSqlite is the usual way in. */
    static ProtectedDatabase open(File db, byte[] key) throws IOException {
        if (!db.isFile()) throw new FileNotFoundException("no database at " + db);
        try {
            load();
        } catch (UnsatisfiedLinkError e) {
            throw new IllegalStateException("SQLCipher products need the native library dpls_jni (" + System.mapLibraryName("dpls_jni")
                + "): put it next to dpls-sdk.jar or name it with -Ddpls.jni=PATH (" + e.getMessage() + ")");
        }
        String[] err = new String[2];
        byte[] path = db.getAbsolutePath().getBytes(StandardCharsets.UTF_8);
        long h = nOpen(path, key, err);
        if (h == 0) {
            if ("decrypt".equals(err[0])) throw new DplsException(DplsException.DECRYPTION_FAILED, "cannot open encrypted database " + db + ": " + err[1]);
            if ("io".equals(err[0])) throw new IOException("cannot open " + db + ": " + err[1]);
            throw new IllegalStateException("cannot open " + db + ": " + err[1]);
        }
        return new ProtectedDatabase(h);
    }

    /** Whether the native library can be loaded here (without opening anything). */
    public static boolean isAvailable() {
        try {
            load();
            return true;
        } catch (UnsatisfiedLinkError e) {
            return false;
        }
    }

    /**
     * Runs one SQL statement with positional parameters (?): Long, Integer, Double, String, Boolean, byte[] or null.
     * SQL errors and writes throw IllegalArgumentException.
     */
    public synchronized List<Map<String, Object>> query(String sql, Object... params) {
        if (handle == 0) throw new IllegalStateException("the database is closed");
        List<?> raw = nQuery(handle, sql, params == null ? new Object[0] : params);
        String[] cols = (String[]) raw.get(0);
        List<Map<String, Object>> rows = new ArrayList<>(raw.size() - 1);
        for (int i = 1; i < raw.size(); i++) {
            Object[] r = (Object[]) raw.get(i);
            Map<String, Object> m = new LinkedHashMap<>();
            for (int k = 0; k < cols.length; k++) m.put(cols[k], r[k]);
            rows.add(Collections.unmodifiableMap(m));
        }
        return rows;
    }

    @Override
    public synchronized void close() {
        if (handle != 0) {
            nClose(handle);
            handle = 0;
        }
    }

    private static synchronized void load() {
        if (loaded) return;
        String explicit = System.getProperty("dpls.jni");
        if (explicit != null && !explicit.isEmpty()) {
            System.load(new File(explicit).getAbsolutePath());
        } else {
            File next = besideJar();
            if (next != null && next.isFile()) System.load(next.getAbsolutePath());
            else System.loadLibrary("dpls_jni");
        }
        loaded = true;
    }

    private static File besideJar() {
        try {
            File jar = new File(ProtectedDatabase.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            return new File(jar.isFile() ? jar.getParentFile() : jar, System.mapLibraryName("dpls_jni"));
        } catch (Exception | Error e) {
            return null;
        }
    }

    private static native long nOpen(byte[] utf8Path, byte[] key, String[] err);

    private static native List<?> nQuery(long handle, String sql, Object[] params);

    private static native void nClose(long handle);
}
