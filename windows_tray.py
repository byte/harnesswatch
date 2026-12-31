"""Windows notification-area launcher owned by the Tk message thread."""
import ctypes as c

from tray_icon import pixels


U32 = c.c_uint32
PTR = c.c_void_p
CALLBACK = 0x8001  # WM_APP + 1
NIM_ADD, NIM_MODIFY, NIM_DELETE, NIM_SETVERSION = 0, 1, 2, 4
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_SHOWTIP = 1, 2, 4, 128
WM_CONTEXTMENU, WM_LBUTTONUP, NIN_SELECT, NIN_KEYSELECT = 0x7B, 0x202, 0x400, 0x401
IDENTIFIER = 1


class WindowClass(c.Structure):
    _fields_ = [("style", U32), ("proc", PTR), ("class_extra", c.c_int), ("window_extra", c.c_int),
                ("instance", PTR), ("icon", PTR), ("cursor", PTR), ("brush", PTR),
                ("menu", c.c_wchar_p), ("name", c.c_wchar_p)]


class Notification(c.Structure):
    _fields_ = [("size", U32), ("hwnd", PTR), ("identifier", U32), ("flags", U32),
                ("callback", U32), ("icon", PTR), ("tip", c.c_uint16 * 128),
                ("state", U32), ("mask", U32), ("info", c.c_uint16 * 256),
                ("version", U32), ("title", c.c_uint16 * 64), ("info_flags", U32),
                ("guid", c.c_ubyte * 16), ("balloon", PTR)]


def activation(value):
    return (value >> 16 & 0xffff) == IDENTIFIER and (value & 0xffff) in (
        WM_LBUTTONUP, WM_CONTEXTMENU, NIN_SELECT, NIN_KEYSELECT)


def signature(function, result, *args):
    function.argtypes = list(args)
    function.restype = result
    return function


class WindowsTray:
    def __init__(self):
        user = c.WinDLL("user32", use_last_error=True)
        shell = c.WinDLL("shell32", use_last_error=True)
        kernel = c.WinDLL("kernel32", use_last_error=True)
        self.notify = signature(shell.Shell_NotifyIconW, c.c_int, U32, c.POINTER(Notification))
        self.destroy = signature(user.DestroyWindow, c.c_int, PTR)
        self.destroy_icon = signature(user.DestroyIcon, c.c_int, PTR)
        self.unregister = signature(user.UnregisterClassW, c.c_int, c.c_wchar_p, PTR)
        self.default = signature(user.DefWindowProcW, c.c_ssize_t, PTR, U32, c.c_size_t, c.c_ssize_t)
        self.created = signature(user.RegisterWindowMessageW, U32, c.c_wchar_p)("TaskbarCreated")
        self.cls = WindowClass()
        self.cls.instance = signature(kernel.GetModuleHandleW, PTR, c.c_wchar_p)(None)
        self.cls.name = f"HarnessWatchTray{id(self)}"
        callback = c.WINFUNCTYPE(c.c_ssize_t, PTR, U32, c.c_size_t, c.c_ssize_t)
        self.handler = callback(self.message)
        self.cls.proc = c.cast(self.handler, PTR)
        self.data = Notification(size=c.sizeof(Notification), identifier=IDENTIFIER, callback=CALLBACK,
                                 flags=NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP)
        self.clicked = self.recreate = False
        self.previous = None
        self.icons = {}
        register = signature(user.RegisterClassW, c.c_uint16, c.POINTER(WindowClass))
        if not self.created or not self.cls.instance or not register(c.byref(self.cls)):
            raise OSError("Windows tray class unavailable")
        try:
            create = signature(user.CreateWindowExW, PTR, U32, c.c_wchar_p, c.c_wchar_p, U32,
                               c.c_int, c.c_int, c.c_int, c.c_int, PTR, PTR, PTR, PTR)
            self.data.hwnd = create(0, self.cls.name, "", 0, 0, 0, 0, 0, None, None, self.cls.instance, None)
            if not self.data.hwnd:
                raise OSError("Windows tray window unavailable")
            make = signature(user.CreateIcon, PTR, PTR, c.c_int, c.c_int, c.c_ubyte, c.c_ubyte, PTR, PTR)
            for warning in (True, False):
                argb = pixels(warning)
                xor = b"".join(argb[i:i+4][::-1] for i in range(0, len(argb), 4))
                icon = make(self.cls.instance, 32, 32, 1, 32, bytes(128), xor)
                if not icon:
                    raise OSError("Windows icon unavailable")
                self.icons[warning] = icon
            self.poll("Starting")
        except BaseException:
            self.close()
            raise

    def message(self, hwnd, msg, wp, lp):
        if msg == 0x0082:  # WM_NCDESTROY
            self.data.hwnd = None
        if msg == CALLBACK:
            if activation(lp):
                self.clicked = True
            return 0
        if msg == self.created:
            self.recreate = True
            return 0
        return self.default(hwnd, msg, wp, lp)

    def poll(self, state):
        if not self.data.hwnd:
            raise OSError("Windows tray window closed")
        if state != self.previous or self.recreate:
            tip = ("HarnessWatch · " + state).encode("utf-16-le")
            c.memset(self.data.tip, 0, c.sizeof(self.data.tip))
            c.memmove(self.data.tip, tip, min(len(tip), c.sizeof(self.data.tip) - 2))
            self.data.icon = self.icons[state != "Live"]
            data = c.byref(self.data)
            if self.previous is None or not self.notify(NIM_MODIFY, data):
                self.data.version = 4
                if not self.notify(NIM_ADD, data) or not self.notify(NIM_SETVERSION, data):
                    raise OSError("Windows tray unavailable")
            self.previous = state
            self.recreate = False
        clicked, self.clicked = self.clicked, False
        return clicked

    def close(self):
        if self.data.hwnd:
            self.notify(NIM_DELETE, c.byref(self.data))
            self.destroy(self.data.hwnd)
            self.data.hwnd = None
        self.unregister(self.cls.name, self.cls.instance)
        for icon in self.icons.values():
            self.destroy_icon(icon)
        self.icons.clear()
