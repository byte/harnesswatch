"""Optional native status launcher. No peer, profile or alert data crosses this boundary."""
import ctypes
import functools
from pathlib import Path
import subprocess
import sys
import tempfile

from dashboard_model import SHARE_ALERTS, stamp
from reports import APPS


STATES = ("Starting", "Live", "Degraded", "Stopping", "Paused", "Stopped", "Unavailable")


def recent(alerts):
    # Never copy arbitrary alert text or endpoints to the quick panel.
    labels = {"TCP upload threshold": "Upload alert", "Coverage gap": "Coverage gap",
              "Report incomplete": "Report incomplete",
              "New destination vs baseline": "New peer", "Possible chat title": "Title risk",
              "Unverified owner": "Owner unknown", "Unknown destination": "Peer unknown"}
    items = []
    for alert in alerts[:3]:
        app = alert.app if alert.app in APPS else "Monitor"
        kind = labels.get(alert.reason, "Priority" if alert.important else "Update")
        if app == "OpenCode" and alert.important and alert.reason in SHARE_ALERTS.values():
            kind = alert.reason
        items.append(f"{stamp(alert.last)}     {app}   ·   {kind}   ·   {alert.count:,} records")
    return "\n".join(items) or "No alerts recorded this watch"


@functools.lru_cache(maxsize=1)
def aqua_bridge():
    # Load our own fresh, private build. Never load an existing file from the checkout.
    with tempfile.TemporaryDirectory(prefix="hw-menu-") as folder:
        library = Path(folder) / "menu.dylib"
        subprocess.run(["/usr/bin/clang", "-dynamiclib", "-fobjc-arc", "-framework", "AppKit",
                        str(Path(__file__).resolve().with_name("menu.m")), "-o", str(library)],
                       capture_output=True, timeout=15, check=True)
        api = ctypes.CDLL(str(library))
        for method in (api.HWTrayOpen, api.HWTrayClose, api.HWTrayPress):
            method.argtypes = []
        api.HWTrayClose.restype = None
        api.HWTrayPoll.argtypes = [ctypes.c_char_p]
        return api


class MacMenu:
    def __init__(self, root):
        if root.tk.call("tk", "windowingsystem") != "aqua":
            raise RuntimeError("Aqua unavailable")
        self.api = aqua_bridge()
        if not self.api.HWTrayOpen():
            raise RuntimeError("no menu bar")

    def poll(self, state):
        result = self.api.HWTrayPoll(state.encode("ascii"))
        if result < 0:
            raise RuntimeError("status item unavailable")
        return bool(result)

    def close(self):
        self.api.HWTrayClose()


def native(root):
    if sys.platform == "darwin":
        return MacMenu(root)
    if sys.platform == "win32":
        from windows_tray import WindowsTray
        return WindowsTray()
    if sys.platform == "linux":
        from linux_tray import LinuxTray
        return LinuxTray()
    raise RuntimeError("unsupported desktop")


class Launcher:
    """A missing status area must never disable or hide the main window."""
    def __init__(self, root, requested):
        self.icon = None
        self.unavailable = False
        if requested:
            try:
                self.icon = native(root)
            except (ImportError, OSError, RuntimeError, subprocess.SubprocessError):
                self.unavailable = True

    def poll(self, state):
        if not self.icon:
            return False
        try:
            return self.icon.poll(state if state in STATES else "Unavailable")
        except (OSError, RuntimeError):
            self.unavailable = True
            self.close()
            return False

    def close(self):
        icon, self.icon = self.icon, None
        if icon:
            try:
                icon.close()
            except (OSError, RuntimeError):
                self.unavailable = True
