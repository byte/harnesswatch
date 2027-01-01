"""Windows report handles. Local NTFS, protected per-user ACL at creation."""
import ctypes as c
import os
from pathlib import PureWindowsPath
import re

from windowswatch import Api, DWORD, PTR, check, function


class Unicode(c.Structure):
    _fields_ = [("length", c.c_ushort), ("maximum", c.c_ushort), ("buffer", PTR)]


class Attributes(c.Structure):
    _fields_ = [("length", DWORD), ("root", PTR), ("name", c.POINTER(Unicode)),
                ("flags", DWORD), ("security", PTR), ("quality", PTR)]


def parts(path, cwd):
    p = PureWindowsPath(path)
    if not p.drive and not p.root:
        p = PureWindowsPath(cwd) / p
    if (not re.fullmatch(r"[A-Za-z]:", p.drive) or not p.root or len(p.parts) < 2
            or any(part.endswith((" ", ".")) or re.search(r'[<>:"|?*\x00-\x1f]', part)
                   for part in p.parts[1:])):
        raise ValueError("invalid report path")
    relative = "\\".join(p.parts[1:])
    if len(relative.encode("utf-16-le")) > 65532:
        raise ValueError("invalid report path")
    return p.anchor, relative


def descriptor(api, frozen):
    # Protected DACL, no inherited ACEs. Request read-only access for
    # subsequent opens of a pin. The creating handle writes it once.
    rights = "GRSD" if frozen else "FA"
    sddl = f"O:{api.sid}D:P(A;;{rights};;;{api.sid})"
    result = PTR()
    check(function(api.security, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                   c.c_int, c.c_wchar_p, DWORD, PTR, PTR)(sddl, 1, c.byref(result), None))
    return result


def root_handle(api, anchor):
    if function(api.kernel, "GetDriveTypeW", DWORD, c.c_wchar_p)(anchor) != 3:
        raise ValueError("invalid report drive, use local NTFS")
    root = function(api.kernel, "CreateFileW", PTR, c.c_wchar_p, DWORD, DWORD, PTR,
                    DWORD, DWORD, PTR)(anchor, 0xA0, 7, None, 3, 0x02200000, None)
    check(root != PTR(-1).value)
    try:
        fs = c.create_unicode_buffer(64)
        flags = DWORD()
        check(function(api.kernel, "GetVolumeInformationByHandleW", c.c_int,
                       PTR, PTR, DWORD, PTR, PTR, PTR, PTR, DWORD)(
                           root, None, 0, None, None, c.byref(flags), fs, len(fs)))
        if fs.value != "NTFS" or not flags.value & 8:  # FILE_PERSISTENT_ACLS
            raise ValueError("invalid report volume, use local NTFS")
        return root
    except BaseException:
        api.close(root)
        raise


class FileInfo(c.Structure):
    # BY_HANDLE_FILE_INFORMATION. FILETIMEs use DWORD alignment.
    _fields_ = [("attributes", DWORD), ("times", DWORD * 6), ("volume", DWORD),
                ("size", DWORD * 2), ("links", DWORD), ("high", DWORD), ("low", DWORD)]


def log_identity(api, handle):
    owner, security = PTR(), PTR()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION. The owner SID is
    # backed by the returned security descriptor until LocalFree.
    query = function(api.security, "GetSecurityInfo", DWORD, PTR, DWORD, DWORD,
                     PTR, PTR, PTR, PTR, PTR)
    if query(handle, 1, 1, c.byref(owner), None, None, None, c.byref(security)):
        raise PermissionError("log owner unavailable")
    try:
        if not owner or api.sid_string(owner) != api.sid:
            raise PermissionError("foreign log")
    finally:
        api.free(security)
    info = FileInfo()
    check(function(api.kernel, "GetFileInformationByHandle", c.c_int, PTR, PTR)(
        handle, c.byref(info)))
    # Reject directories, devices, reparse points, offline files and aliases.
    if (info.attributes & (0x10 | 0x40 | 0x400 | 0x1000) or info.links != 1
            or not (info.high or info.low)):
        raise OSError("unsupported log")
    return info.volume, info.high, info.low


def history_security(api, handle):
    # Compare the actual owner and protected DACL to the owner-only template
    # using the same Windows converter for both descriptors.
    info = PTR()
    get = function(api.security, "GetSecurityInfo", DWORD, PTR, DWORD, DWORD, PTR, PTR, PTR, PTR, PTR)
    if get(handle, 1, 5, None, None, None, None, c.byref(info)):
        raise PermissionError("activity permissions unavailable")

    def sddl(value):
        result = PTR()
        convert = function(api.security, "ConvertSecurityDescriptorToStringSecurityDescriptorW",
                           c.c_int, PTR, DWORD, DWORD, PTR, PTR)
        check(convert(value, 1, 5, c.byref(result), None))
        try:
            return c.wstring_at(result)
        finally:
            api.free(result)

    try:
        expected = descriptor(api, False)
        try:
            if sddl(info) != sddl(expected):
                raise PermissionError("private activity file required")
        finally:
            api.free(expected)
    finally:
        api.free(info)


def check_history(fd):
    import msvcrt
    api = Api()
    handle = msvcrt.get_osfhandle(fd)
    log_identity(api, handle)
    history_security(api, handle)


def open_file(path, *, write=False, frozen=False, binary=False, diagnostic=False, history=False):
    import msvcrt
    if history and (diagnostic or frozen or not binary):
        raise ValueError("private activity file required")
    if diagnostic and (write or frozen or not binary):
        raise ValueError("read-only log required")
    anchor, relative = parts(path, os.getcwd())
    api = Api()
    ntdll = c.WinDLL("ntdll")
    create = function(ntdll, "NtCreateFile", c.c_int32, PTR, DWORD, PTR, PTR, PTR,
                      DWORD, DWORD, DWORD, DWORD, PTR, DWORD)
    name = c.create_unicode_buffer(relative)
    size = c.sizeof(name) - 2
    text = Unicode(size, size + 2, c.cast(name, PTR))
    out, io = PTR(), (PTR * 2)()
    root = root_handle(api, anchor)
    acl = None
    try:
        if write:
            acl = descriptor(api, frozen)
        # OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE. Resolve the entire
        # relative path in one kernel operation, never follow a junction.
        attrs = Attributes(c.sizeof(Attributes), root, c.pointer(text), 0x1040, acl, None)
        # FILE_CREATE (exclusive) or FILE_OPEN. Non-directory, synchronous.
        access = 0x12019F if history else 0x120116 if write else 0x120089
        sharing = 0 if history else 7 if diagnostic else 1
        result = create(c.byref(out), access, c.byref(attrs),
                        io, None, 0x80, sharing, 2 if write else 1,
                        0x60, None, 0)
        if result != 0:
            if result == -1073741771:  # STATUS_OBJECT_NAME_COLLISION
                raise FileExistsError
            if diagnostic and result in (-1073741790, -1073741757):  # denied or sharing violation
                raise PermissionError("log access denied")
            raise OSError("report handle unavailable")
    finally:
        if acl:
            api.free(acl)
        api.close(root)
    try:
        if diagnostic:
            identity = log_identity(api, out)
        if history:
            log_identity(api, out)
            history_security(api, out)
        flags = os.O_BINARY | (os.O_RDWR if history else os.O_WRONLY if write else os.O_RDONLY)
        fd = msvcrt.open_osfhandle(out.value, flags)
    except BaseException:
        api.close(out)
        raise
    try:
        if history:
            return os.fdopen(fd, "r+b", buffering=0)
        if diagnostic:
            return os.fdopen(fd, "rb", buffering=0), identity
        if binary:
            return os.fdopen(fd, "wb" if write else "rb", buffering=0 if write else -1)
        if write:
            return os.fdopen(fd, "w", encoding="utf-8")
        return os.fdopen(fd, "r", newline="", encoding="utf-8-sig")
    except BaseException:
        os.close(fd)
        raise
