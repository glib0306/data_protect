package com.dpls.sdk;

/** Every SDK failure carries one of the shared DPLS error codes (same strings as the Node and Python SDKs). */
public class DplsException extends RuntimeException {
    public static final String FORMAT_INVALID = "DPLS_E_FORMAT_INVALID";
    public static final String FORMAT_UNSUPPORTED_VERSION = "DPLS_E_FORMAT_UNSUPPORTED_VERSION";
    public static final String SIGNATURE_INVALID = "DPLS_E_SIGNATURE_INVALID";
    public static final String ISSUER_UNTRUSTED = "DPLS_E_ISSUER_UNTRUSTED";
    public static final String KEY_REVOKED = "DPLS_E_KEY_REVOKED";
    public static final String PRODUCT_MISMATCH = "DPLS_E_PRODUCT_MISMATCH";
    public static final String VERSION_UNSUPPORTED = "DPLS_E_VERSION_UNSUPPORTED";
    public static final String DEVICE_UNAUTHORIZED = "DPLS_E_DEVICE_UNAUTHORIZED";
    public static final String LICENSE_NOT_YET_VALID = "DPLS_E_LICENSE_NOT_YET_VALID";
    public static final String LICENSE_EXPIRED = "DPLS_E_LICENSE_EXPIRED";
    public static final String LICENSE_REVOKED = "DPLS_E_LICENSE_REVOKED";
    public static final String CLOCK_ROLLBACK = "DPLS_E_CLOCK_ROLLBACK";
    public static final String PERMISSION_DENIED = "DPLS_E_PERMISSION_DENIED";
    public static final String DECRYPTION_FAILED = "DPLS_E_DECRYPTION_FAILED";
    public static final String INTEGRITY_FAILED = "DPLS_E_INTEGRITY_FAILED";
    public static final String REQUEST_INVALID = "DPLS_E_REQUEST_INVALID";
    public static final String LEASE_INVALID = "DPLS_E_LEASE_INVALID";
    public static final String SEATS_EXHAUSTED = "DPLS_E_SEATS_EXHAUSTED";

    private final String code;

    public DplsException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String getCode() {
        return code;
    }

    static DplsException fail(String code, String message) {
        throw new DplsException(code, message);
    }
}
