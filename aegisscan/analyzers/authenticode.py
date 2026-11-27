"""Native Windows Authenticode & Catalog signature verification via WinVerifyTrust (wintrust.dll).

Verifies BOTH embedded PE Authenticode signatures AND Windows System Catalog (.cat)
signatures (used by core Windows OS binaries such as notepad.exe, cmd.exe, svchost.exe).
Runs strictly offline (zero CRL/OCSP network stalls) with zero PowerShell subprocesses.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Optional

from ..models import Finding, RiskLevel, SignatureInfo

# WinVerifyTrust return codes
ERROR_SUCCESS = 0x00000000
TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004
TRUST_E_BAD_DIGEST = 0x80096010
CERT_E_EXPIRED = 0x800B0101
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_REVOKED = 0x800B010C


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("dwCatalogVersion", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCalculatedFileHash", wintypes.DWORD),
        ("pcCatalogContext", ctypes.c_void_p),
        ("hCatAdmin", wintypes.HANDLE),
    ]


class CATALOG_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("wszCatalogFile", wintypes.WCHAR * 260),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pChoice", ctypes.c_void_p),  # Pointer to WINTRUST_FILE_INFO or WINTRUST_CATALOG_INFO
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


# WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B,
    0xCD44,
    0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

# DRIVER_ACTION_VERIFY / SHA256 Catalog subsystem GUID: {F750E6C3-38EE-11D1-85E5-00C04FC295EE}
DRIVER_ACTION_VERIFY_GUID = GUID(
    0xF750E6C3,
    0x38EE,
    0x11D1,
    (ctypes.c_ubyte * 8)(0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_CHOICE_CATALOG = 2
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000
WTD_REVOCATION_CHECK_NONE = 0x00000010

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value


def _trim_asn1_der_padding(blob: bytes) -> bytes:
    """Slice exact outer ASN.1 SEQUENCE length to remove Windows 8-byte WIN_CERTIFICATE zero padding."""
    if len(blob) < 4 or blob[0] != 0x30:
        return blob.rstrip(b"\x00")
    first_len = blob[1]
    if first_len < 0x80:
        total = 2 + first_len
        return blob[:total] if total <= len(blob) else blob
    num_len_bytes = first_len & 0x7F
    if num_len_bytes == 0 or 2 + num_len_bytes > len(blob):
        return blob
    body_len = int.from_bytes(blob[2 : 2 + num_len_bytes], "big")
    total = 2 + num_len_bytes + body_len
    return blob[:total] if total <= len(blob) else blob


def _select_leaf_certificate(certs: list) -> object:
    """Pick the end-entity code-signing leaf cert rather than an intermediate/root CA."""
    if len(certs) == 1:
        return certs[0]
    from cryptography import x509

    issuers = {c.issuer for c in certs}
    # Prefer a non-CA cert that is not the issuer of another cert in the bag
    for c in certs:
        is_ca = False
        try:
            bc = c.extensions.get_extension_for_class(x509.BasicConstraints)
            is_ca = bc.value.ca
        except Exception:
            pass
        if not is_ca and c.subject not in issuers:
            return c
    for c in certs:
        if c.subject not in issuers:
            return c
    return certs[0]


def _extract_pkcs7_signer_from_pe(pe_data: Optional[bytes]) -> tuple[Optional[str], Optional[str]]:
    """Best-effort extract true leaf signer Subject and Issuer from PE Authenticode PKCS#7 blob."""
    if not pe_data:
        return None, None
    try:
        import warnings
        from cryptography.hazmat.primitives.serialization import pkcs7

        trimmed = _trim_asn1_der_padding(pe_data)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            certs = pkcs7.load_der_pkcs7_certificates(trimmed)
        if not certs:
            return None, None
        leaf = _select_leaf_certificate(certs)
        return leaf.subject.rfc4514_string(), leaf.issuer.rfc4514_string()
    except Exception:
        return None, None


def _verify_windows_catalog_signature(file_path: Path) -> Optional[tuple[bool, str]]:
    """Check whether file_path is cryptographically signed in a trusted Windows System Catalog (.cat)."""
    try:
        wintrust = ctypes.windll.wintrust
        kernel32 = ctypes.windll.kernel32

        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        h_file = kernel32.CreateFileW(
            str(file_path),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if h_file == INVALID_HANDLE_VALUE or not h_file:
            return None

        h_cat_admin = wintypes.HANDLE()
        try:
            wintrust.CryptCATAdminAcquireContext2.argtypes = [
                ctypes.POINTER(wintypes.HANDLE),
                ctypes.POINTER(GUID),
                wintypes.LPCWSTR,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL

            wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

            wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
                wintypes.HANDLE,
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(ctypes.c_ubyte),
                wintypes.DWORD,
            ]
            wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL

            wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ctypes.c_ubyte),
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.HANDLE),
            ]
            wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE

            wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
            wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL

            wintrust.CryptCATCatalogInfoFromContext.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(CATALOG_INFO),
                wintypes.DWORD,
            ]
            wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL

            win_verify_trust = wintrust.WinVerifyTrust
            win_verify_trust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
            win_verify_trust.restype = ctypes.c_uint32

            # Try SHA256 catalog hash first, then fallback to SHA1 catalog hash
            for algo in ("SHA256", "SHA1"):
                h_cat_admin = wintypes.HANDLE()
                if not wintrust.CryptCATAdminAcquireContext2(
                    ctypes.byref(h_cat_admin),
                    ctypes.byref(DRIVER_ACTION_VERIFY_GUID),
                    algo,
                    None,
                    0,
                ):
                    continue
                try:
                    cb_hash = wintypes.DWORD(0)
                    wintrust.CryptCATAdminCalcHashFromFileHandle2(
                        h_cat_admin, h_file, ctypes.byref(cb_hash), None, 0
                    )
                    if cb_hash.value == 0:
                        continue
                    hash_buf = (ctypes.c_ubyte * cb_hash.value)()
                    if not wintrust.CryptCATAdminCalcHashFromFileHandle2(
                        h_cat_admin, h_file, ctypes.byref(cb_hash), hash_buf, 0
                    ):
                        continue

                    h_cat_info = wintrust.CryptCATAdminEnumCatalogFromHash(
                        h_cat_admin, hash_buf, cb_hash.value, 0, None
                    )
                    if not h_cat_info:
                        continue
                    try:
                        cat_info = CATALOG_INFO()
                        cat_info.cbStruct = ctypes.sizeof(CATALOG_INFO)
                        if not wintrust.CryptCATCatalogInfoFromContext(h_cat_info, ctypes.byref(cat_info), 0):
                            continue

                        member_tag = "".join(f"{b:02X}" for b in hash_buf)
                        wt_cat = WINTRUST_CATALOG_INFO()
                        wt_cat.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
                        wt_cat.pcwszCatalogFilePath = cat_info.wszCatalogFile
                        wt_cat.pcwszMemberTag = member_tag
                        wt_cat.pcwszMemberFilePath = str(file_path)
                        wt_cat.hMemberFile = h_file
                        wt_cat.pbCalculatedFileHash = hash_buf
                        wt_cat.cbCalculatedFileHash = cb_hash.value
                        wt_cat.hCatAdmin = h_cat_admin

                        wt_data = WINTRUST_DATA()
                        wt_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
                        wt_data.dwUIChoice = WTD_UI_NONE
                        wt_data.fdwRevocationChecks = WTD_REVOKE_NONE
                        wt_data.dwUnionChoice = WTD_CHOICE_CATALOG
                        wt_data.pChoice = ctypes.cast(ctypes.pointer(wt_cat), ctypes.c_void_p)
                        wt_data.dwStateAction = WTD_STATEACTION_VERIFY
                        wt_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE

                        rc = win_verify_trust(
                            None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(wt_data)
                        )
                        wt_data.dwStateAction = WTD_STATEACTION_CLOSE
                        win_verify_trust(
                            None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(wt_data)
                        )
                        if rc == ERROR_SUCCESS:
                            return True, cat_info.wszCatalogFile
                    finally:
                        wintrust.CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0)
                finally:
                    wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)
            return None
        finally:
            kernel32.CloseHandle(h_file)
    except Exception:
        return None


def verify_authenticode(file_path: Path, pkcs7_der: Optional[bytes] = None) -> tuple[SignatureInfo, list[Finding]]:
    """Verify embedded Authenticode and Windows Catalog signatures via native WinVerifyTrust (strictly offline)."""
    findings: list[Finding] = []
    signer, issuer = _extract_pkcs7_signer_from_pe(pkcs7_der)

    if sys.platform != "win32":
        return (
            SignatureInfo(
                checked=False,
                is_signed=pkcs7_der is not None,
                is_valid=False,
                status="unsupported",
                signer=signer,
                issuer=issuer,
            ),
            findings,
        )

    try:
        wintrust = ctypes.windll.wintrust
        win_verify_trust = wintrust.WinVerifyTrust
        win_verify_trust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.POINTER(WINTRUST_DATA)]
        win_verify_trust.restype = ctypes.c_uint32

        file_info = WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
        file_info.pcwszFilePath = str(file_path)
        file_info.hFile = None
        file_info.pgKnownSubject = None

        wt_data = WINTRUST_DATA()
        wt_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        wt_data.dwUIChoice = WTD_UI_NONE
        wt_data.fdwRevocationChecks = WTD_REVOKE_NONE
        wt_data.dwUnionChoice = WTD_CHOICE_FILE
        wt_data.pChoice = ctypes.cast(ctypes.pointer(file_info), ctypes.c_void_p)
        wt_data.dwStateAction = WTD_STATEACTION_VERIFY
        wt_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
        wt_data.dwUIContext = 0

        status_code = win_verify_trust(None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(wt_data))

        wt_data.dwStateAction = WTD_STATEACTION_CLOSE
        win_verify_trust(None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(wt_data))

        if status_code == ERROR_SUCCESS:
            return (
                SignatureInfo(
                    checked=True,
                    is_signed=True,
                    is_valid=True,
                    status="valid",
                    signer=signer,
                    issuer=issuer,
                ),
                findings,
            )

        if status_code == TRUST_E_NOSIGNATURE:
            # Fallback to Windows System Catalog (.cat) verification (covers Microsoft System32 binaries!)
            cat_res = _verify_windows_catalog_signature(file_path)
            if cat_res and cat_res[0]:
                cat_file = Path(cat_res[1]).name
                return (
                    SignatureInfo(
                        checked=True,
                        is_signed=True,
                        is_valid=True,
                        status="valid_catalog",
                        signer=f"Windows System Catalog ({cat_file})",
                        issuer="Microsoft Windows Catalog Trust",
                    ),
                    findings,
                )
            return (
                SignatureInfo(
                    checked=True,
                    is_signed=False,
                    is_valid=False,
                    status="unsigned",
                    signer=None,
                    issuer=None,
                ),
                findings,
            )

        if status_code == TRUST_E_BAD_DIGEST:
            findings.append(
                Finding(
                    rule_id="AUTH_TAMPERED_SIGNATURE",
                    engine="authenticode",
                    category="authenticode",
                    title="Tampered Authenticode digital signature (hash mismatch)",
                    description=(
                        "This binary contains an Authenticode signature, but its cryptographic digest "
                        "does NOT match the file contents — a strong indicator of binary tampering or infection."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=40,
                    mitre_attack=["T1553.002"],
                    evidence={"winverifytrust_code": hex(status_code), "signer": signer},
                )
            )
            return (
                SignatureInfo(
                    checked=True, is_signed=True, is_valid=False, status="invalid_digest", signer=signer, issuer=issuer
                ),
                findings,
            )

        if status_code in (CERT_E_REVOKED, TRUST_E_EXPLICIT_DISTRUST):
            findings.append(
                Finding(
                    rule_id="AUTH_REVOKED_OR_DISTRUSTED",
                    engine="authenticode",
                    category="authenticode",
                    title="Revoked or explicitly distrusted Authenticode certificate",
                    description="The code-signing certificate attached to this executable is revoked or distrusted by Windows.",
                    severity=RiskLevel.CRITICAL,
                    score_delta=65,
                    mitre_attack=["T1553.002"],
                    evidence={"winverifytrust_code": hex(status_code), "signer": signer},
                )
            )
            return (
                SignatureInfo(
                    checked=True, is_signed=True, is_valid=False, status="revoked", signer=signer, issuer=issuer
                ),
                findings,
            )

        if status_code in (CERT_E_UNTRUSTEDROOT, TRUST_E_SUBJECT_NOT_TRUSTED):
            findings.append(
                Finding(
                    rule_id="AUTH_UNTRUSTED_CERT",
                    engine="authenticode",
                    category="authenticode",
                    title="Self-signed or untrusted Authenticode certificate",
                    description="Executable carries a signature that does not chain to a trusted root authority.",
                    severity=RiskLevel.LOW,
                    score_delta=15,
                    mitre_attack=["T1553.002"],
                    evidence={"winverifytrust_code": hex(status_code), "signer": signer},
                )
            )
            return (
                SignatureInfo(
                    checked=True, is_signed=True, is_valid=False, status="untrusted", signer=signer, issuer=issuer
                ),
                findings,
            )

        if status_code == CERT_E_EXPIRED:
            return (
                SignatureInfo(
                    checked=True, is_signed=True, is_valid=False, status="expired", signer=signer, issuer=issuer
                ),
                findings,
            )

        return (
            SignatureInfo(
                checked=True,
                is_signed=pkcs7_der is not None,
                is_valid=False,
                status=f"unverified_{hex(status_code)}",
                signer=signer,
                issuer=issuer,
            ),
            findings,
        )
    except Exception as exc:
        return (
            SignatureInfo(
                checked=False,
                is_signed=pkcs7_der is not None,
                is_valid=False,
                status="error",
                signer=signer,
                issuer=issuer,
                error=str(exc),
            ),
            findings,
        )
