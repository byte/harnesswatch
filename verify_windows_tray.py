"""Opt-in Windows notification-area check, using only our own window and callbacks."""
import ctypes as c
import sys
import time


def main():
    if sys.platform != "win32":
        raise SystemExit("Requires a Windows desktop with Explorer")
    from dashboard import window
    import windows_tray as tray
    root = window()
    root.withdraw()
    icon = None
    try:
        icon = tray.WindowsTray()
        post = tray.signature(c.WinDLL("user32").PostMessageW, c.c_int, tray.PTR, tray.U32,
                              c.c_size_t, c.c_ssize_t)
        if not post(icon.data.hwnd, tray.CALLBACK, 0, (tray.IDENTIFIER << 16) | tray.NIN_KEYSELECT):
            raise RuntimeError("could not post our test activation")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            root.update()
            if icon.poll("Live"):
                break
            time.sleep(.02)
        else:
            raise TimeoutError("activation did not reach Tk")
        if icon.poll("Degraded"):
            raise RuntimeError("unexpected repeat activation")
    finally:
        if icon:
            icon.close()
        root.destroy()
    print("Shell registration, health changes and controlled keyboard callback passed")


if __name__ == "__main__":
    main()
