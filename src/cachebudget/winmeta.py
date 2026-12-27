"""Windows read-attributes-only Win32 metadata (not file contents).

Prefer 128-bit FILE_ID_INFO identities and FILE_STANDARD_INFO allocation.
Missing support is uncertainty, never a fabricated exact byte count.
"""
from __future__ import annotations

import ctypes as C
import os
from ctypes import wintypes as W

from .metadata import FileMeta, skipped_link, stamp


class _Standard(C.Structure):
    _fields_ = [("allocation", C.c_int64), ("eof", C.c_int64), ("links", W.DWORD), ("delete_pending", C.c_ubyte), ("directory", C.c_ubyte)]


class _Id(C.Structure):
    _fields_ = [("volume", C.c_uint64), ("identifier", C.c_ubyte * 16)]


class _Tag(C.Structure):
    _fields_ = [("attrs", W.DWORD), ("tag", W.DWORD)]


# Lazy binding: this module is importable by cross-platform unit tests.
_api = None


def _kernel():
    global _api
    if _api is None:
        k = C.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
        k.CreateFileW.restype = W.HANDLE
        k.GetFileInformationByHandleEx.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]
        k.GetFileInformationByHandleEx.restype = W.BOOL
        k.GetDriveTypeW.argtypes = [W.LPCWSTR]
        k.GetDriveTypeW.restype = W.UINT
        k.CloseHandle.argtypes = [W.HANDLE]
        k.CloseHandle.restype = W.BOOL
        _api = k
    return _api


def _extended(path: str) -> str:
    path = os.path.abspath(path)
    return path if path.startswith("\\\\?\\") else "\\\\?\\" + path


def is_local_drive(anchor: str) -> bool:
    """Reject remote, unknown, and missing Windows drive mappings."""
    try:
        return _kernel().GetDriveTypeW(anchor) in (2, 3, 5, 6)
    except (OSError, AttributeError, ValueError):
        return False


def windows_meta(path: str, s: os.stat_result) -> FileMeta:
    unknown = FileMeta(None, max(0, s.st_size), None, None, stamp(s), True)
    if skipped_link(s):
        return unknown
    try:
        k = _kernel()
        # READ_ATTRIBUTES only; share read/write/delete; never follow final reparse point.
        h = k.CreateFileW(_extended(path), 0x80, 0x7, None, 3, 0x00200000, None)
        if h in (None, C.c_void_p(-1).value):
            return unknown
        try:
            tag = _Tag()
            standard = _Standard()
            identity = _Id()
            get = k.GetFileInformationByHandleEx
            if not get(h, 9, C.byref(tag), C.sizeof(tag)) or tag.attrs & (0x400 | 0x1000 | 0x40000 | 0x400000):
                return unknown
            if not get(h, 1, C.byref(standard), C.sizeof(standard)) or standard.directory or standard.delete_pending:
                return unknown
            has_id = bool(get(h, 18, C.byref(identity), C.sizeof(identity))) and any(identity.identifier)
            if standard.eof < 0 or standard.allocation < 0 or standard.links < 1:
                return unknown
            after = os.lstat(path)
            stable = (not skipped_link(after) and after.st_size == s.st_size == standard.eof
                      and after.st_dev == s.st_dev and after.st_ino == s.st_ino
                      and stamp(after) == stamp(s) and (not s.st_nlink or standard.links == s.st_nlink))
            key = ("win", int(identity.volume), bytes(identity.identifier)) if has_id and stable else None
            return FileMeta(key, max(0, s.st_size), int(standard.allocation) if stable else None,
                            int(standard.links) if stable else None, stamp(s), not (has_id and stable))
        finally:
            k.CloseHandle(h)
    except (OSError, AttributeError, ValueError):
        return unknown
