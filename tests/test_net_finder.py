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


def _labels(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dante_mdns(instance):
    """An mDNS response: PTR _netaudio-arc._udp.local -> <instance>._netaudio-arc._udp.local,
    with the usual name compression (the data points back at the service name)."""
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    service = _labels("_netaudio-arc._udp.local")          # starts at offset 12
    rdata = bytes([len(instance)]) + instance.encode() + b"\xc0\x0c"  # pointer to offset 12
    return header + service + struct.pack("!HHIH", 12, 1, 120, len(rdata)) + rdata


class DanteTests(unittest.TestCase):
    def test_dante_ports(self):
        for port in (4321, 4440, 8700, 8708, 8800, 14400, 34400):
            self.assertTrue(listen.is_dante_port(port), port)
        for port in (5353, 319, 8709, 14592):
            self.assertFalse(listen.is_dante_port(port), port)

    def test_dante_traffic_is_named(self):
        udp = struct.pack("!HHHH", 4321, 4321, 8, 0)
        info = listen.parse_ipv4(_ip_packet("169.254.3.4", "239.255.97.10", 17, udp))
        self.assertEqual(info["hint"], "Dante")

    def test_dante_device_name_from_mdns(self):
        msg = dante_mdns("Rio3224-D2-1a2b3c")
        self.assertEqual(listen.dante_name(msg), "Rio3224-D2-1a2b3c")
        udp = struct.pack("!HHHH", 5353, 5353, 8 + len(msg), 0) + msg
        info = listen.parse_ipv4(_ip_packet("169.254.3.4", "224.0.0.251", 17, udp))
        self.assertEqual((info["hint"], info["name"]), ("Dante (mDNS)", "Rio3224-D2-1a2b3c"))

    def test_other_mdns_is_not_dante(self):
        self.assertIsNone(listen.dante_name(b"\0" * 12 + _labels("_http._tcp.local")))


class ArpTableTests(unittest.TestCase):
    def test_direct_arp_read_works_and_filters_by_adapter(self):
        from net_finder import winapi
        self.assertEqual(winapi.arp_table(999999), [])  # no such adapter: nothing, no error
        for ip, mac in winapi.arp_table(1) + winapi.arp_table(5):
            self.assertEqual(len(mac.split("-")), 6)
            self.assertEqual(len(ip.split(".")), 4)


class NetInfoTests(unittest.TestCase):
    def test_on_link(self):
        import ipaddress
        nets = [ipaddress.ip_interface("192.168.1.10/24")]
        self.assertTrue(netinfo.on_link("192.168.1.50", nets))
        self.assertFalse(netinfo.on_link("192.168.1.255", nets))
        self.assertFalse(netinfo.on_link("192.168.2.50", nets))

    def test_senders_on_other_adapters_are_ignored(self):
        import ipaddress
        from net_finder.netinfo import Adapter, from_other_network, other_adapter_networks
        dock = Adapter({"name": "Ethernet 3", "index": 21, "status": "Up",
                        "ips": [{"ip": "169.254.157.130", "prefix": 16, "origin": "WellKnown"}]})
        wifi = Adapter({"name": "Wi-Fi", "index": 5, "status": "Up",
                        "ips": [{"ip": "192.168.30.143", "prefix": 24, "origin": "Dhcp"}]})
        off = Adapter({"name": "Ethernet", "index": 15, "status": "Disconnected",
                       "ips": [{"ip": "10.0.0.5", "prefix": 24, "origin": "Manual"}]})
        others = other_adapter_networks([dock, wifi, off], dock)
        self.assertEqual(others, [ipaddress.ip_network("192.168.30.0/24")])  # not the unplugged one
        own = dock.networks()
        self.assertTrue(from_other_network("192.168.30.172", own, others))   # office broadcast
        self.assertFalse(from_other_network("192.168.0.50", own, others))    # the unit
        self.assertFalse(from_other_network("169.254.3.4", own, others))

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
    def test_sort_key_orders_empty_ips_numbers_then_text(self):
        from net_finder.app import sort_key
        cells = ["no reply (ARP only)", "12 ms", "", "<1 ms", "1 ms", "192.168.1.10", "192.168.1.9"]
        self.assertEqual(sorted(cells, key=sort_key),
                         ["", "192.168.1.9", "192.168.1.10", "<1 ms", "1 ms", "12 ms",
                          "no reply (ARP only)"])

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
            self.assertEqual(ips(), ["10.0.0.9", "10.0.0.2", "10.0.0.10"])  # empty ping first
            self.assertTrue(t.tree.heading("rtt", "text").endswith("\u25b2"))
            t.sort_by("rtt")  # second click reverses; empty now last
            self.assertEqual(ips(), ["10.0.0.10", "10.0.0.2", "10.0.0.9"])
            self.assertTrue(t.tree.heading("rtt", "text").endswith("\u25bc"))
            self.assertEqual(t.tree.heading("ip", "text"), "IP address")
        finally:
            root.destroy()


class SubnetPlanTests(unittest.TestCase):
    """Try common subnets: which subnets, which temporary addresses, safety refusals."""

    def adapter(self, ips):
        from net_finder.netinfo import Adapter
        return Adapter({"name": "Ethernet 3", "index": 21, "status": "Up",
                        "ips": [{"ip": ip, "prefix": p, "origin": o} for ip, p, o in ips]})

    def test_refuses_adapter_on_a_real_network(self):
        from net_finder import subnets
        with self.assertRaises(subnets.SubnetError):
            subnets.plan(self.adapter([("192.168.30.92", 24, "Dhcp")]), [])

    def test_plans_temp_addresses_and_skips_other_adapters(self):
        import ipaddress
        from net_finder import subnets
        cable = self.adapter([("169.254.157.130", 16, "WellKnown")])
        wifi = [ipaddress.ip_interface("192.168.1.20/24")]   # office on 192.168.1.x
        plan = dict(subnets.plan(cable, wifi, extra=["192.168.5.0/24"]))
        nets = {str(n) for n in plan}
        self.assertIn("192.168.0.0/24", nets)
        self.assertIn("192.168.5.0/24", nets)                 # extra subnet
        self.assertNotIn("192.168.1.0/24", nets)              # never touch the office subnet
        self.assertEqual(plan[ipaddress.ip_network("192.168.0.0/24")][0], "192.168.0.250")

    def test_own_subnet_needs_no_temp_address(self):
        import ipaddress
        from net_finder import subnets
        cable = self.adapter([("192.168.0.69", 24, "Manual")])
        plan = dict(subnets.plan(cable, []))
        self.assertIsNone(plan[ipaddress.ip_network("192.168.0.0/24")])
        self.assertIsNotNone(plan[ipaddress.ip_network("10.0.0.0/24")])

    def test_sweep_reports_progress_to_the_end(self):
        import ipaddress
        import threading
        from unittest import mock
        from net_finder import subnets
        progress = []
        with mock.patch.object(subnets.winapi, "arp", return_value=None):
            subnets.sweep([ipaddress.ip_network("10.9.9.0/27")], {}, lambda *a: None,
                          threading.Event(), workers=8,
                          on_progress=lambda d, t: progress.append((d, t)))
        self.assertEqual(progress[-1], (30, 30))   # 30 hosts in a /27
        self.assertTrue(all(t == 30 for _, t in progress))

    def test_parse_extra(self):
        from net_finder import subnets
        self.assertEqual(subnets.parse_extra("192.168.5.0/24, 10.10.10.7"),
                         ["192.168.5.0/24", "10.10.10.0/24"])
        self.assertEqual(subnets.parse_extra(""), [])
        for bad in ("10.0.0.0/16", "nonsense"):
            with self.assertRaises(subnets.SubnetError):
                subnets.parse_extra(bad)


class ElevateTests(unittest.TestCase):
    def test_should_elevate(self):
        from net_finder.app import should_elevate
        self.assertTrue(should_elevate(["x"], False, True))
        self.assertFalse(should_elevate(["x"], True, True))           # already admin
        self.assertFalse(should_elevate(["x"], False, False))         # turned off
        self.assertFalse(should_elevate(["x", "--elevated"], False, True))  # no loop


if __name__ == "__main__":
    unittest.main()
