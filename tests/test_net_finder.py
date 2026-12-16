import socket
import struct
import unittest

from net_finder import listen, netinfo, scanner


class RangeTests(unittest.TestCase):
    def test_cidr_skips_network_and_broadcast(self):
        ips = scanner.parse_ranges("192.168.1.0/30")
        self.assertEqual(ips, ["192.168.1.1", "192.168.1.2"])

    def test_last_octet_range(self):
        ips = scanner.parse_ranges("10.0.0.250-253")
        self.assertEqual(ips, ["10.0.0.250", "10.0.0.251", "10.0.0.252", "10.0.0.253"])

    def test_full_range_across_octets(self):
        ips = scanner.parse_ranges("10.0.0.254-10.0.1.1")
        self.assertEqual(ips, ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"])

    def test_several_parts_sorted_and_unique(self):
        ips = scanner.parse_ranges("10.0.0.5, 10.0.0.1-2 ,10.0.0.5")
        self.assertEqual(ips, ["10.0.0.1", "10.0.0.2", "10.0.0.5"])

    def test_bad_input(self):
        for text in ("", "abc", "10.0.0.5-1", "10.0.0.1-300", "10.0.0.0/8"):
            with self.assertRaises(scanner.RangeError, msg=text):
                scanner.parse_ranges(text)

    def test_ports(self):
        self.assertEqual(scanner.parse_ports("80, 443,"), [80, 443])
        with self.assertRaises(scanner.RangeError):
            scanner.parse_ports("http")


def _ip_packet(src, dst, proto, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


class PacketTests(unittest.TestCase):
    def test_udp_mdns(self):
        udp = struct.pack("!HHHH", 5353, 5353, 8, 0)
        info = listen.parse_ipv4(_ip_packet("192.168.0.128", "224.0.0.251", 17, udp))
        self.assertEqual(info["src"], "192.168.0.128")
        self.assertEqual(info["hint"], "mDNS")

    def test_dhcp_request_gives_mac_and_wanted_ip(self):
        bootp = bytearray(240)
        bootp[28:34] = bytes.fromhex("001122aabbcc")
        bootp[236:240] = b"\x63\x82\x53\x63"
        bootp += bytes([50, 4]) + socket.inet_aton("192.168.1.77") + bytes([255])
        udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bytes(bootp)
        info = listen.parse_ipv4(_ip_packet("0.0.0.0", "255.255.255.255", 17, udp))
        self.assertEqual(info["dhcp_mac"], "00-11-22-AA-BB-CC")
        self.assertEqual(info["dhcp_ip"], "192.168.1.77")
        self.assertEqual(info["hint"], "DHCP")

    def test_not_ipv4(self):
        self.assertIsNone(listen.parse_ipv4(b"\x60" + b"\0" * 39))

    def test_interesting_sources(self):
        own = {"192.168.1.10"}
        self.assertTrue(listen.is_interesting_source("192.168.1.20", own))
        for ip in ("192.168.1.10", "0.0.0.0", "224.0.0.251", "255.255.255.255"):
            self.assertFalse(listen.is_interesting_source(ip, own))


class NetInfoTests(unittest.TestCase):
    def test_on_link(self):
        import ipaddress
        nets = [ipaddress.ip_interface("192.168.1.10/24")]
        self.assertTrue(netinfo.on_link("192.168.1.50", nets))
        self.assertFalse(netinfo.on_link("192.168.1.255", nets))
        self.assertFalse(netinfo.on_link("192.168.2.50", nets))

    def test_suggest_pc_address(self):
        self.assertEqual(netinfo.suggest_pc_address("192.168.0.128"), "192.168.0.250 / 255.255.255.0")
        self.assertEqual(netinfo.suggest_pc_address("10.0.0.250"), "10.0.0.251 / 255.255.255.0")
        self.assertIsNone(netinfo.suggest_pc_address("169.254.3.4"))


class WindowGeometryTests(unittest.TestCase):
    SCREEN = (0, 0, 1920, 1080)

    def test_keeps_sane_geometry(self):
        from net_finder.window_state import valid_geometry
        self.assertEqual(valid_geometry("1200x800+100+50", self.SCREEN), "1200x800+100+50")
        # second monitor on the left
        self.assertEqual(valid_geometry("900x600+-1500+40", (-1920, 0, 3840, 1080)),
                         "900x600+-1500+40")

    def test_rejects_off_screen_tiny_or_garbage(self):
        from net_finder.window_state import valid_geometry
        self.assertIsNone(valid_geometry("1200x800+3000+50", self.SCREEN))   # monitor gone
        self.assertIsNone(valid_geometry("1200x800+100+1070", self.SCREEN))  # below the screen
        self.assertIsNone(valid_geometry("200x100+10+10", self.SCREEN))      # too small
        self.assertIsNone(valid_geometry("big", self.SCREEN))
        self.assertIsNone(valid_geometry(None, self.SCREEN))


class NoBrowserTests(unittest.TestCase):
    """Owner's rule: it must be impossible to open a device's IP by accident."""

    def test_program_never_opens_a_browser(self):
        import os
        pkg = os.path.join(os.path.dirname(os.path.dirname(__file__)), "net_finder")
        for name in os.listdir(pkg):
            if name.endswith(".py"):
                with open(os.path.join(pkg, name), encoding="utf-8") as f:
                    text = f.read()
                self.assertNotIn("webbrowser", text, name)
                self.assertNotIn("<Double-1>", text, name)
                for line in text.splitlines():
                    if "startfile(" in line:
                        self.assertIn("startfile(page)", line, name)  # fixed ms-settings pages only


class SortTests(unittest.TestCase):
    def test_sort_key_orders_ips_numbers_text_then_empty(self):
        from net_finder.app import sort_key
        cells = ["", "no reply (ARP only)", "12 ms", "<1 ms", "1 ms", "192.168.1.10", "192.168.1.9"]
        self.assertEqual(sorted(cells, key=sort_key),
                         ["192.168.1.9", "192.168.1.10", "<1 ms", "1 ms", "12 ms",
                          "no reply (ARP only)", ""])

    def test_heading_click_sorts_and_reverses(self):
        import tkinter as tk
        from net_finder.app import Table
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("no display")
        root.withdraw()
        try:
            t = Table(root, [("ip", "IP address", 100), ("rtt", "Ping", 60)])
            t.put("a", "", ("10.0.0.10", "5 ms"))
            t.put("b", "", ("10.0.0.9", ""))
            t.put("c", "", ("10.0.0.2", "<1 ms"))
            t.resort()
            ips = lambda: [t.tree.set(i, "ip") for i in t.tree.get_children()]  # noqa: E731
            self.assertEqual(ips(), ["10.0.0.2", "10.0.0.9", "10.0.0.10"])  # by IP, numerically
            t.sort_by("rtt")
            self.assertEqual(ips(), ["10.0.0.2", "10.0.0.10", "10.0.0.9"])  # empty ping last
            self.assertTrue(t.tree.heading("rtt", "text").endswith("\u25b2"))
            t.sort_by("rtt")  # second click reverses; empty still last
            self.assertEqual(ips(), ["10.0.0.10", "10.0.0.2", "10.0.0.9"])
            self.assertTrue(t.tree.heading("rtt", "text").endswith("\u25bc"))
            self.assertEqual(t.tree.heading("ip", "text"), "IP address")
        finally:
            root.destroy()


class ElevateTests(unittest.TestCase):
    def test_should_elevate(self):
        from net_finder.app import should_elevate
        self.assertTrue(should_elevate(["x"], False, True))
        self.assertFalse(should_elevate(["x"], True, True))           # already admin
        self.assertFalse(should_elevate(["x"], False, False))         # turned off
        self.assertFalse(should_elevate(["x", "--elevated"], False, True))  # no loop


if __name__ == "__main__":
    unittest.main()
