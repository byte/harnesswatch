"""Read-only evidence access below the current user's home directory."""
import os
import stat


def opencode_log(home):
    """Revalidate the fixed default CLI log on every poll."""
    if not home.is_absolute() or ".." in home.parts:
        raise OSError("invalid home")
    path = home / ".local/share/opencode/log/opencode.log"
    if os.name == "nt":
        import windowsfiles
        return windowsfiles.open_file(path, binary=True, diagnostic=True)
    root = type(home)(home.anchor)
    return open_log(root, path)


def open_log(root, path):
    """Open a same-user diagnostic log and return its checked file identity."""
    if os.getuid() != os.geteuid():
        raise PermissionError("different effective user")
    expected = metadata(root, path)
    handle = reader(root, path, expected)
    try:
        return handle, log_identity(handle)
    except BaseException:
        handle.close()
        raise


def log_identity(handle):
    """Check a pinned log again before draining it. Never follow an archive path."""
    if os.name == "nt":
        import msvcrt
        import windowsfiles
        return windowsfiles.log_identity(windowsfiles.Api(), msvcrt.get_osfhandle(handle.fileno()))
    info = regular(os.fstat(handle.fileno()))
    if (os.getuid() != os.geteuid() or info.st_nlink != 1
            or info.st_mode & 0o022 or not info.st_mode & stat.S_IRUSR):
        raise PermissionError("shared or unreadable log")
    return info.st_dev, info.st_ino


def directory(home, folder):
    parts = folder.relative_to(home).parts
    if ".." in parts:
        raise OSError("invalid evidence directory")
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(home, flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def regular(info):
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise OSError("unsupported evidence file")
    return info


def metadata(home, path):
    parent = directory(home, path.parent)
    try:
        return regular(os.stat(path.name, dir_fd=parent, follow_symlinks=False))
    finally:
        os.close(parent)


def reader(home, path, expected):
    # Nonblocking protects the interval between stat and open if a FIFO
    # replaces the observed file. Never consume bytes from a different inode.
    parent = directory(home, path.parent)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(path.name, flags, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        if not os.path.samestat(regular(os.fstat(fd)), expected):
            raise OSError("evidence file replaced")
        return os.fdopen(fd, "rb", buffering=0)
    except BaseException:
        os.close(fd)
        raise
