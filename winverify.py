# -*- coding: utf-8 -*-
"""Windows Authenticode 校验（仅用于关联恢复目标的附加放行）。

设计边界：
- 路径白名单仍是第一道门；本模块只负责“白名单外、但签名可信”的 exe。
- 默认只信任 Microsoft 签名；第三方发布者必须由配置显式给出证书 SHA-1 指纹。
- 只做签名链与发布者校验，不判断程序是否恶意。
- 非 Windows 或 API 不可用时 fail-closed，返回“仅支持 Windows 校验”。
"""
import ctypes
import os
import threading

try:
    from ctypes import wintypes
except Exception:  # pragma: no cover - 非 Windows 测试环境
    wintypes = None

_AVAILABLE = wintypes is not None and hasattr(ctypes, "WinDLL")
_lock = threading.Lock()
_loaded = False
_api = {}

# WinTrust 常量
_WTD_UI_NONE = 2
_WTD_REVOKE_NONE = 0
_WTD_CHOICE_FILE = 1
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_WTD_SAFER_FLAG = 0x00000100
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000
_WTD_REVOCATION_CHECK_END_CERT = 0x00000002

_CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
_CERT_HASH_PROP_ID = 3
_SHA1_HASH_LEN = 20


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _WINTRUST_DATA_UNION(ctypes.Union):
    _fields_ = [
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("pCatalog", ctypes.c_void_p),
        ("pBlob", ctypes.c_void_p),
        ("pSigner", ctypes.c_void_p),
        ("pCert", ctypes.c_void_p),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("u", _WINTRUST_DATA_UNION),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
    ]


class _CRYPT_PROVIDER_CERT(ctypes.Structure):
    """只取 cbStruct + pCert；后者是 CERT_CONTEXT*。"""
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pCert", ctypes.c_void_p),
    ]


def _action_guid():
    # WINTRUST_ACTION_GENERIC_VERIFY_V2
    return _GUID(
        0x00AAC56B, 0xCD44, 0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )


def _load_api():
    global _loaded, _api
    with _lock:
        if _loaded:
            return _api or None
        _loaded = True
        if not _AVAILABLE:
            return None
        try:
            wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
            crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
            _api = {
                "WinVerifyTrust": wintrust.WinVerifyTrust,
                "WTHelperProvDataFromStateData": wintrust.WTHelperProvDataFromStateData,
                "WTHelperGetProvSignerFromChain": wintrust.WTHelperGetProvSignerFromChain,
                "WTHelperGetProvCertFromChain": wintrust.WTHelperGetProvCertFromChain,
                "CertGetNameStringW": crypt32.CertGetNameStringW,
                "CertGetCertificateContextProperty": crypt32.CertGetCertificateContextProperty,
            }
            _api["WinVerifyTrust"].restype = ctypes.c_long
            _api["WinVerifyTrust"].argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
            _api["WTHelperProvDataFromStateData"].restype = ctypes.c_void_p
            _api["WTHelperProvDataFromStateData"].argtypes = [wintypes.HANDLE]
            _api["WTHelperGetProvSignerFromChain"].restype = ctypes.c_void_p
            _api["WTHelperGetProvSignerFromChain"].argtypes = [
                ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            _api["WTHelperGetProvCertFromChain"].restype = ctypes.c_void_p
            _api["WTHelperGetProvCertFromChain"].argtypes = [ctypes.c_void_p, wintypes.DWORD]
            _api["CertGetNameStringW"].restype = wintypes.DWORD
            _api["CertGetNameStringW"].argtypes = [
                ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
            _api["CertGetCertificateContextProperty"].restype = wintypes.BOOL
            _api["CertGetCertificateContextProperty"].argtypes = [
                ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD)]
            return _api
        except Exception:
            _api = {}
            return None


def _cert_subject(p_cert):
    api = _api
    if not api or not p_cert:
        return ""
    try:
        n = api["CertGetNameStringW"](p_cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None, 0)
        if not n or n > 4096:
            return ""
        buf = ctypes.create_unicode_buffer(n + 2)
        api["CertGetNameStringW"](p_cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                  0, None, buf, len(buf))
        return (buf.value or "").strip()
    except Exception:
        return ""


def _cert_thumbprint(p_cert):
    api = _api
    if not api or not p_cert:
        return ""
    try:
        size = wintypes.DWORD(0)
        if not api["CertGetCertificateContextProperty"](
                p_cert, _CERT_HASH_PROP_ID, None, ctypes.byref(size)):
            return ""
        if size.value < _SHA1_HASH_LEN or size.value > 64:
            return ""
        buf = (ctypes.c_ubyte * size.value)()
        if not api["CertGetCertificateContextProperty"](
                p_cert, _CERT_HASH_PROP_ID, buf, ctypes.byref(size)):
            return ""
        return bytes(buf[:size.value]).hex().upper()
    except Exception:
        return ""


def _trust_error_text(ret):
    code = ctypes.c_ulong(ret & 0xFFFFFFFF).value
    names = {
        0x800B0100: "没有签名",
        0x800B0004: "签名主体不受信任",
        0x800B0109: "证书链不受信任",
        0x800B0101: "证书已过期",
        0x800B010C: "证书被吊销",
        0x80096010: "签名摘要不匹配",
        0x800B010A: "证书链无法构建",
    }
    return names.get(code, "WinVerifyTrust失败(0x%08X)" % code)


def _normalize_publishers(publishers):
    out = set()
    if isinstance(publishers, str):
        publishers = [publishers]
    for item in publishers or []:
        try:
            s = str(item or "").strip().replace(" ", "").replace(":", "").upper()
        except Exception:
            continue
        if len(s) == 40 and all(ch in "0123456789ABCDEF" for ch in s):
            out.add(s)
    return out


def verify_authenticode(path, trusted_publishers=None):
    """校验单个文件的 Authenticode 签名。

    返回 (ok, reason, info)。info 含 subject/thumbprint/is_microsoft。
    默认放行 Microsoft 签名；第三方签名必须命中 trusted_publishers 中的
    SHA-1 证书指纹。非 Windows 环境一律返回 False。
    """
    if not path or not os.path.isfile(path):
        return False, "文件不存在", {}
    if not _AVAILABLE:
        return False, "仅支持 Windows 签名校验", {}
    api = _load_api()
    if not api:
        return False, "WinTrust API 不可用", {}

    file_info = _WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = str(path)
    file_info.hFile = None
    file_info.pgKnownSubject = None

    data = _WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
    data.dwUIChoice = _WTD_UI_NONE
    data.fdwRevocationChecks = _WTD_REVOKE_NONE
    data.dwUnionChoice = _WTD_CHOICE_FILE
    data.u.pFile = ctypes.pointer(file_info)
    data.dwStateAction = _WTD_STATEACTION_VERIFY
    data.dwProvFlags = _WTD_CACHE_ONLY_URL_RETRIEVAL

    action = _action_guid()
    ret = api["WinVerifyTrust"](None, ctypes.byref(action), ctypes.byref(data))
    state = data.hWVTStateData
    subject = ""
    thumb = ""
    try:
        if ret != 0:
            return False, _trust_error_text(ret), {}
        if not state:
            return False, "签名校验成功但无状态句柄", {}
        prov = api["WTHelperProvDataFromStateData"](state)
        signer = api["WTHelperGetProvSignerFromChain"](prov, 0, False, 0) if prov else None
        cert = api["WTHelperGetProvCertFromChain"](signer, 0) if signer else None
        if not cert:
            return False, "无法读取签名者证书", {}
        provider_cert = ctypes.cast(cert, ctypes.POINTER(_CRYPT_PROVIDER_CERT)).contents
        p_cert = provider_cert.pCert
        if not p_cert:
            return False, "签名者证书为空", {}
        subject = _cert_subject(p_cert)
        thumb = _cert_thumbprint(p_cert)
        is_ms = subject.lower().startswith("microsoft") or "microsoft corporation" in subject.lower()
        allowed = _normalize_publishers(trusted_publishers)
        if not is_ms and thumb not in allowed:
            return False, (f"发布者不在允许列表: {subject or '未知'} "
                           f"({thumb[:12] or '无指纹'})"), {
                "subject": subject, "thumbprint": thumb, "is_microsoft": is_ms}
        return True, "", {
            "subject": subject, "thumbprint": thumb, "is_microsoft": is_ms}
    except Exception as e:
        return False, "签名信息解析失败: %s" % str(e)[:80], {}
    finally:
        # 释放 WinVerifyTrust 状态，避免句柄泄漏
        try:
            data.dwStateAction = _WTD_STATEACTION_CLOSE
            api["WinVerifyTrust"](None, ctypes.byref(action), ctypes.byref(data))
        except Exception:
            pass


def is_signed_by_microsoft_or_allowed(path, trusted_publishers=None):
    """便捷封装，返回 (ok, reason)。"""
    ok, reason, _info = verify_authenticode(path, trusted_publishers)
    return ok, reason
