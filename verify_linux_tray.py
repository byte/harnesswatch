"""Exercise Linux tray IPC on an isolated, temporary D-Bus, never the real desktop bus."""
import os
from pathlib import Path
import subprocess
import tempfile
import time
from unittest.mock import patch
from xml.sax.saxutils import escape

from linux_tray import ITEM, PATH, WATCHER, LinuxTray


def exercise(address):
    from gi.repository import Gio, GLib
    flags = Gio.DBusConnectionFlags
    host = Gio.DBusConnection.new_for_address_sync(
        address, flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION, None, None)
    host.set_exit_on_close(False)
    owners = []
    bus = "org.freedesktop.DBus"

    def request(dest, path, iface, method, signature, *args):
        return host.call_sync(dest, path, iface, method, GLib.Variant(signature, args),
                              None, Gio.DBusCallFlags.NO_AUTO_START, 1500, None).unpack()[0]

    def watch(conn, sender, path, iface, method, params, invocation):
        if params.unpack() == (PATH,) and method == "RegisterStatusNotifierItem":
            owners.append(sender)
        invocation.return_value(None)

    def registered(*args):
        return GLib.Variant("b", True)

    def pump(done):
        context = GLib.MainContext.default()
        until = time.monotonic() + 4
        while not done():
            if time.monotonic() >= until:
                raise TimeoutError("no notifier response")
            context.iteration(False)
            time.sleep(.01)

    xml = (f'<node><interface name="{WATCHER}">'
           '<property name="IsStatusNotifierHostRegistered" type="b" access="read"/>'
           '<method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>'
           '</interface></node>')
    info = Gio.DBusNodeInfo.new_for_xml(xml)
    obj = host.register_object("/StatusNotifierWatcher", info.interfaces[0], watch, registered, None)
    assert request(bus, "/org/freedesktop/DBus", bus, "RequestName", "(su)", WATCHER, 4) == 1
    icon = LinuxTray()
    try:
        pump(lambda: icon.ready.is_set() or icon.failed.is_set())
        assert icon.ready.is_set() and len(owners) == 1
        owner, = owners
        icon.poll("Live")

        def properties():
            return request(owner, PATH, bus + ".Properties", "GetAll", "(s)", ITEM)

        pump(lambda: properties()["Title"] == "HarnessWatch · Live")
        data = properties()
        assert data["ItemIsMenu"] is False and data["Id"] == "harnesswatch"
        width, height, pixels = data["IconPixmap"][0]
        assert width == height == 32 and len(pixels) == 4096
        for method in ("Activate", "ContextMenu", "SecondaryActivate"):
            host.call_sync(owner, PATH, ITEM, method, GLib.Variant("(ii)", (1, 1)),
                           None, Gio.DBusCallFlags.NO_AUTO_START, 1500, None)
            assert icon.poll("Live")
            assert not icon.poll("Live")
        icon.poll("Degraded")
        pump(lambda: properties()["Title"] == "HarnessWatch · Degraded")
        assert pixels != properties()["IconPixmap"][0][2]
        assert request(bus, "/org/freedesktop/DBus", bus, "ReleaseName", "(s)", WATCHER) == 1
        pump(icon.failed.is_set)
        try:
            icon.poll("Live")
        except RuntimeError:
            pass
        else:
            raise AssertionError("lost watcher was not reported")
    finally:
        icon.close()
        host.unregister_object(obj)
    assert not icon.worker.is_alive()
    assert not request(bus, "/org/freedesktop/DBus", bus, "NameHasOwner", "(s)", owner)
    missing = LinuxTray()
    try:
        pump(missing.failed.is_set)
        assert not missing.ready.is_set()
    finally:
        missing.close()
        host.close_sync(None)
    print("Linux notifier registration, properties, three actions, host loss, shutdown and no host passed")


def main():
    if os.getuid() == 0:
        raise SystemExit("Run as a regular user")
    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder) / "bus.conf"
        config.write_text(f"""<busconfig>
          <type>session</type><listen>unix:path={escape(folder)}/bus</listen><auth>EXTERNAL</auth>
          <policy context="default">
            <allow user="*"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/>
          </policy>
        </busconfig>""")
        with subprocess.Popen(["dbus-daemon", "--config-file=" + str(config), "--nofork", "--print-address=1"],
                              stdout=subprocess.PIPE, text=True) as daemon:
            try:
                address = daemon.stdout.readline().strip()
                if not address.startswith("unix:path=" + folder + "/bus,"):
                    raise RuntimeError("private bus startup failed")
                with patch.dict(os.environ, DBUS_SESSION_BUS_ADDRESS=address):
                    exercise(address)
            finally:
                daemon.terminate()


if __name__ == "__main__":
    main()
