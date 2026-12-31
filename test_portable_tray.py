import ctypes as c
import os
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

import linux_tray
from tray_icon import pixels
import windows_tray as windows


class StatusItemTests(unittest.TestCase):
    def test_icon_layout_and_health_transition(self):
        for warning in (False, True):
            data = pixels(warning)
            self.assertEqual(len(data), 4096)
            self.assertEqual(data[:4], bytes(4))
            self.assertEqual(data[4 * (16 * 32 + 5):4 * (16 * 32 + 6)], b"\xff" * 4)
        self.assertNotEqual(pixels(False), pixels(True))
        prior = linux_tray.properties("Live")
        self.assertEqual(set(prior), set(linux_tray.TYPES))
        self.assertEqual(prior["IconPixmap"][0][2], pixels(False))
        self.assertEqual(prior["Title"], "HarnessWatch · Live")
        self.assertNotIn("Set", linux_tray.METHODS)

    def test_linux_rejects_remote_or_implicit_bus(self):
        for value in ("", "autolaunch:", "tcp:host=example.org", "unix:path=relative",
                      "unix:path=/tmp/not-a-bus;tcp:host=host", "unix:abstract=/tmp/fake"):
            with patch.dict(os.environ, DBUS_SESSION_BUS_ADDRESS=value), self.assertRaises(RuntimeError):
                linux_tray.local_bus()

    @unittest.skipUnless(os.name == "posix", "Unix socket and owner checks")
    def test_linux_uses_only_owned_local_socket(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as sock:
            path = os.path.join(tmp, "bus")
            sock.bind(path)
            value = "unix:path=" + path
            with patch.dict(os.environ, DBUS_SESSION_BUS_ADDRESS=value):
                self.assertEqual(linux_tray.local_bus(), value)
                with patch("os.getuid", return_value=-1), self.assertRaises(RuntimeError):
                    linux_tray.local_bus()
                os.symlink(path, path + "-link")
                with patch.dict(os.environ, DBUS_SESSION_BUS_ADDRESS=value + "-link"), self.assertRaises(RuntimeError):
                    linux_tray.local_bus()

    def test_windows_layout_and_activation(self):
        self.assertEqual(c.sizeof(windows.Notification), 976 if c.sizeof(c.c_void_p) == 8 else 956)
        self.assertEqual(c.sizeof(windows.WindowClass), 72 if c.sizeof(c.c_void_p) == 8 else 40)
        for message in (windows.WM_LBUTTONUP, windows.WM_CONTEXTMENU, windows.NIN_KEYSELECT, windows.NIN_SELECT):
            self.assertTrue(windows.activation((windows.IDENTIFIER << 16) | message))
            self.assertFalse(windows.activation((2 << 16) | message))
        self.assertFalse(windows.activation((windows.IDENTIFIER << 16) | 0x200))

    def test_windows_shell_recreation_and_failure(self):
        icon = windows.WindowsTray.__new__(windows.WindowsTray)
        icon.notify = Mock(side_effect=[1, 1, 1, 0, 1, 1, 0, 0])
        icon.created = 0xC000
        icon.previous = None
        icon.data = windows.Notification(hwnd=3)
        icon.icons = {True: 1, False: 2}
        icon.clicked = icon.recreate = False
        self.assertFalse(icon.poll("Starting"))
        self.assertEqual(icon.data.icon, 1)
        icon.message(3, windows.CALLBACK, 0, 0x10000 | windows.NIN_KEYSELECT)
        self.assertTrue(icon.poll("Live"))
        self.assertEqual(icon.data.icon, 2)
        icon.message(3, icon.created, 0, 0)
        self.assertFalse(icon.poll("Live"))
        self.assertEqual([call.args[0] for call in icon.notify.call_args_list], [0, 4, 1, 1, 0, 4])
        with self.assertRaises(OSError):
            icon.poll("Unavailable")
