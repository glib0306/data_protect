"""Device private key protection (FR-073).

device.cbor v1: private keys in the clear (file permissions only).
device.cbor v2: {v: 2, protection: 'dpapi', signPublic, kxPublic, blob} where blob is
  DPAPI(CurrentUser) over CBOR {signPrivate, kxPrivate} with entropy 'dpls-device-v2'.
The format is shared with the Node SDK, so either SDK can use the same state folder
under the same Windows account. The keys cannot be read by another user or on
another machine.
device.cbor v3: {v: 3, protection: 'tpm', signPublic, kxPublic, keyName, blob} where
  keyName is 'dpls-device-' + deviceId, a non-exportable RSA-2048 key of the current
  user in the Microsoft Platform Crypto Provider (the TPM), and blob is RSA-OAEP-SHA256
  under that key over CBOR {signPrivate, kxPrivate}. Opt-in; 'auto' stays DPAPI.
Android Keystore storage needs an Android SDK (see docs).
"""
import ctypes
import os
import sys

from . import cbor
from .errors import DplsError, DplsErrorCode
from .license import DeviceIdentity, derive_device_id

ENTROPY = b'dpls-device-v2'


class _Blob(ctypes.Structure):
    _fields_ = [('cbData', ctypes.c_uint32), ('pbData', ctypes.POINTER(ctypes.c_char))]


def _blob(data):
    buf = ctypes.create_string_buffer(bytes(data), len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_available():
    return sys.platform == 'win32'


def _dpapi(data, protect):
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    src, _keep1 = _blob(data)
    ent, _keep2 = _blob(ENTROPY)
    out = _Blob()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(src), 'dpls device key', ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(src), None, ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    if not ok:
        raise OSError('DPAPI %s failed (error %d)' % ('protect' if protect else 'unprotect', ctypes.GetLastError()))
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def dpapi_protect(data):
    return _dpapi(data, True)


def dpapi_unprotect(data):
    return _dpapi(data, False)


TPM_PROVIDER = 'Microsoft Platform Crypto Provider'
_NCRYPT_PAD_OAEP_FLAG = 0x4
_NCRYPT_OVERWRITE_KEY_FLAG = 0x80


class _OaepInfo(ctypes.Structure):
    _fields_ = [('pszAlgId', ctypes.c_wchar_p), ('pbLabel', ctypes.c_void_p), ('cbLabel', ctypes.c_uint32)]


def tpm_key_name(device_id):
    return 'dpls-device-' + device_id


def _ncrypt():
    if sys.platform != 'win32':
        raise OSError('TPM key protection needs Windows with a TPM')
    nc = ctypes.WinDLL('ncrypt.dll')
    H = ctypes.c_size_t
    nc.NCryptOpenStorageProvider.argtypes = [ctypes.POINTER(H), ctypes.c_wchar_p, ctypes.c_uint32]
    nc.NCryptOpenKey.argtypes = [H, ctypes.POINTER(H), ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
    nc.NCryptCreatePersistedKey.argtypes = [H, ctypes.POINTER(H), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
    nc.NCryptSetProperty.argtypes = [H, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    nc.NCryptFinalizeKey.argtypes = [H, ctypes.c_uint32]
    for fn in (nc.NCryptEncrypt, nc.NCryptDecrypt):
        fn.argtypes = [H, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                       ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
    nc.NCryptDeleteKey.argtypes = [H, ctypes.c_uint32]
    nc.NCryptFreeObject.argtypes = [H]
    for fn in (nc.NCryptOpenStorageProvider, nc.NCryptOpenKey, nc.NCryptCreatePersistedKey, nc.NCryptSetProperty,
               nc.NCryptFinalizeKey, nc.NCryptEncrypt, nc.NCryptDecrypt, nc.NCryptDeleteKey, nc.NCryptFreeObject):
        fn.restype = ctypes.c_int32
    prov = H()
    st = nc.NCryptOpenStorageProvider(ctypes.byref(prov), TPM_PROVIDER, 0)
    if st:
        raise OSError('no TPM available (NCrypt status 0x%08x)' % (st & 0xffffffff))
    return nc, prov


def _tpm(key_name, data, protect):
    nc, prov = _ncrypt()
    key = ctypes.c_size_t()
    try:
        if protect:
            st = nc.NCryptCreatePersistedKey(prov, ctypes.byref(key), 'RSA', key_name, 0, _NCRYPT_OVERWRITE_KEY_FLAG)
            if not st:
                bits = ctypes.c_uint32(2048)
                st = nc.NCryptSetProperty(key, 'Length', ctypes.byref(bits), 4, 0)
            if not st:
                st = nc.NCryptFinalizeKey(key, 0)
        else:
            st = nc.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, 0)
        if st:
            raise OSError('TPM key %s failed (status 0x%08x)' % ('creation' if protect else 'open', st & 0xffffffff))
        pad = _OaepInfo('SHA256', None, 0)
        fn = nc.NCryptEncrypt if protect else nc.NCryptDecrypt
        n = ctypes.c_uint32()
        st = fn(key, bytes(data), len(data), ctypes.byref(pad), None, 0, ctypes.byref(n), _NCRYPT_PAD_OAEP_FLAG)
        out = ctypes.create_string_buffer(max(n.value, 1))
        if not st:
            st = fn(key, bytes(data), len(data), ctypes.byref(pad), out, n.value, ctypes.byref(n), _NCRYPT_PAD_OAEP_FLAG)
        if st:
            if protect:
                nc.NCryptDeleteKey(key, 0)
                key = ctypes.c_size_t()
            raise OSError('TPM %s failed (status 0x%08x)' % ('encryption' if protect else 'decryption', st & 0xffffffff))
        result = out.raw[:n.value]
        ctypes.memset(out, 0, len(out))
        return result
    finally:
        if key.value:
            nc.NCryptFreeObject(key)
        nc.NCryptFreeObject(prov)


def tpm_seal(key_name, data):
    return _tpm(key_name, data, True)


def tpm_unseal(key_name, data):
    return _tpm(key_name, data, False)


def tpm_delete_key(key_name):
    """Delete the TPM key that seals a device; its device keys become unreadable."""
    nc, prov = _ncrypt()
    key = ctypes.c_size_t()
    try:
        if nc.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, 0) == 0:
            nc.NCryptDeleteKey(key, 0)
    finally:
        nc.NCryptFreeObject(prov)


def save_device(path, dev, protection='auto'):
    if protection == 'auto':
        protection = 'dpapi' if dpapi_available() else 'file'
    if protection == 'dpapi':
        blob = dpapi_protect(cbor.encode({'signPrivate': dev.sign_private, 'kxPrivate': dev.kx_private}))
        doc = {'v': 2, 'protection': 'dpapi', 'signPublic': dev.sign_public, 'kxPublic': dev.kx_public, 'blob': blob}
    elif protection == 'tpm':
        key_name = tpm_key_name(dev.device_id)
        blob = tpm_seal(key_name, cbor.encode({'signPrivate': dev.sign_private, 'kxPrivate': dev.kx_private}))
        doc = {'v': 3, 'protection': 'tpm', 'signPublic': dev.sign_public, 'kxPublic': dev.kx_public,
               'keyName': key_name, 'blob': blob}
    elif protection == 'file':
        doc = {'v': 1, 'signPrivate': dev.sign_private, 'signPublic': dev.sign_public, 'kxPrivate': dev.kx_private, 'kxPublic': dev.kx_public}
    else:
        raise ValueError('unknown key protection %s' % protection)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(cbor.encode(doc))
    except Exception:
        if protection == 'tpm':
            tpm_delete_key(doc['keyName'])
        raise
    return protection


ANDROID_KEYS_ELSEWHERE = ('device keys are sealed by the Android Keystore of the Android device that created this state folder '
                          '(device.cbor v4, written by the Java SDK on Android); create new device keys and activate again')


def load_device(path):
    with open(path, 'rb') as f:
        d = cbor.decode(f.read())
    if d.get('v') == 2 and d.get('protection') == 'dpapi':
        secret = cbor.decode(dpapi_unprotect(d['blob']))
        dev = DeviceIdentity(secret['signPrivate'], d['signPublic'], secret['kxPrivate'], d['kxPublic'])
    elif d.get('v') == 3 and d.get('protection') == 'tpm' and isinstance(d.get('keyName'), str):
        try:
            opened = tpm_unseal(d['keyName'], d['blob'])
        except OSError as e:
            raise DplsError(DplsErrorCode.DEVICE_UNAUTHORIZED, 'device keys are sealed by a TPM key that is not on this computer (the state folder was copied from another computer, or the key was deleted); create new device keys and activate again (%s)' % e)
        secret = cbor.decode(opened)
        dev = DeviceIdentity(secret['signPrivate'], d['signPublic'], secret['kxPrivate'], d['kxPublic'])
    elif d.get('v') == 1:
        dev = DeviceIdentity(d['signPrivate'], d['signPublic'], d['kxPrivate'], d['kxPublic'])
    elif d.get('v') == 4 and d.get('protection') == 'android-keystore':
        raise DplsError(DplsErrorCode.DEVICE_UNAUTHORIZED, ANDROID_KEYS_ELSEWHERE)
    else:
        raise ValueError('unsupported device key file')
    if dev.device_id != derive_device_id(d['signPublic'], d['kxPublic']):
        raise ValueError('device key file is inconsistent')
    return dev
