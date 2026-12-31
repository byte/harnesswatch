"""Optional KDE-compatible StatusNotifierItem over an existing local session bus."""
import os
from pathlib import Path
import re
import stat
import threading
import time

from tray_icon import pixels


WATCHER = "org.kde.StatusNotifierWatcher"
ITEM = "org.kde.StatusNotifierItem"
PATH = "/StatusNotifierItem"
METHODS = ("Activate", "SecondaryActivate", "ContextMenu")
TYPES = {"Category": "s", "Id": "s", "Title": "s", "Status": "s", "WindowId": "i", "IconName": "s",
         "IconPixmap": "a(iiay)", "ToolTip": "(sa(iiay)ss)", "ItemIsMenu": "b", "Menu": "o"}
XML = (f'<node><interface name="{ITEM}">' +
       "".join(f'<property name="{key}" type="{kind}" access="read"/>' for key, kind in TYPES.items()) +
       "".join(f'<method name="{key}"><arg type="i" direction="in"/><arg type="i" direction="in"/>'
               '</method>' for key in METHODS) +
       '<signal name="NewIcon"/><signal name="NewTitle"/><signal name="NewToolTip"/></interface></node>')


def local_bus():
    # No autolaunch, address lists, remote transports or connection to a system bus.
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    match = re.fullmatch(r"unix:path=(/[a-zA-Z0-9_./-]+)(?:,guid=[0-9a-fA-F]{32})?", address)
    if not match:
        raise RuntimeError("local session bus required")
    path = Path(match[1])
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise RuntimeError("local session bus unavailable")
    return address


def properties(state):
    title = "HarnessWatch · " + state
    return dict(Category="ApplicationStatus", Id="harnesswatch", Title=title, Status="Active",
                WindowId=0, IconName="", IconPixmap=[(32, 32, pixels(state != "Live"))],
                ToolTip=("", [], title, "Quick controls"), ItemIsMenu=False, Menu="/NO_DBUSMENU")


class LinuxTray:
    def __init__(self):
        self.address = local_bus()
        from gi.repository import Gio, GLib
        self.gio, self.glib = Gio, GLib
        self.cancel = Gio.Cancellable()
        self.stopped = threading.Event()
        self.failed = threading.Event()
        self.ready = threading.Event()
        self.clicked = threading.Event()
        self.state = "Starting"
        self.deadline = time.monotonic() + 4
        self.worker = threading.Thread(target=self.serve, daemon=True, name="status-item")
        self.worker.start()

    def poll(self, state):
        if self.failed.is_set() or (not self.ready.is_set() and time.monotonic() > self.deadline):
            raise RuntimeError("status area unavailable")
        self.state = state
        if self.clicked.is_set():
            self.clicked.clear()
            return True
        return False

    def close(self):
        self.stopped.set()
        self.cancel.cancel()
        self.worker.join(timeout=1)

    def serve(self):
        gio, glib = self.gio, self.glib
        context = glib.MainContext.new()
        context.push_thread_default()
        connection = None
        registration = subscription = None
        try:
            flags = gio.DBusConnectionFlags
            connection = gio.DBusConnection.new_for_address_sync(
                self.address, flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION, None, self.cancel)
            connection.set_exit_on_close(False)
            mode = gio.DBusCallFlags.NO_AUTO_START
            host = connection.call_sync(WATCHER, "/StatusNotifierWatcher", "org.freedesktop.DBus.Properties",
                                        "Get", glib.Variant("(ss)", (WATCHER, "IsStatusNotifierHostRegistered")),
                                        glib.VariantType.new("(v)"), mode, 1200, self.cancel)
            if host.unpack() != (True,):
                raise RuntimeError("no active status area")

            def activate(bus, sender, path, iface, method, params, invocation):
                # All supported methods only request display. No setters or remote actions.
                if method in METHODS:
                    self.clicked.set()
                invocation.return_value(None)

            def get(bus, sender, path, iface, key):
                return glib.Variant(TYPES[key], values[key])

            def registered(bus, result):
                try:
                    bus.call_finish(result)
                except glib.Error:
                    self.failed.set()
                else:
                    self.ready.set()

            def changed(*args):
                self.failed.set()  # Lost watcher. Fall back to the visible window.

            previous = self.state
            values = properties(previous)
            info = gio.DBusNodeInfo.new_for_xml(XML)
            registration = connection.register_object(PATH, info.interfaces[0], activate, get, None)
            subscription = connection.signal_subscribe(
                "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
                "/org/freedesktop/DBus", WATCHER, gio.DBusSignalFlags.NONE, changed)
            connection.call(WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem",
                            glib.Variant("(s)", (PATH,)), glib.VariantType.new("()"), mode,
                            1800, self.cancel, registered)
            while not self.stopped.wait(.05) and not self.failed.is_set():
                if connection.is_closed():
                    raise RuntimeError("session bus closed")
                for _ in range(16):
                    if not context.iteration(False):
                        break
                state = self.state
                if state != previous:
                    values = properties(state)
                    previous = state
                    for signal in ("NewIcon", "NewTitle", "NewToolTip"):
                        connection.emit_signal(None, PATH, ITEM, signal, None)
        except (glib.Error, OSError, RuntimeError, TypeError, ValueError, AttributeError):
            if not self.stopped.is_set():
                self.failed.set()
        finally:
            try:
                if connection:
                    if subscription:
                        connection.signal_unsubscribe(subscription)
                    if registration:
                        connection.unregister_object(registration)
                    if not connection.is_closed():
                        connection.close_sync(None)
            except glib.Error:
                pass
            finally:
                context.pop_thread_default()
