"""Art-Net discovery: messages, reply parsing (Martin MAC Aura XIP), which networks."""
import ipaddress
import struct
import unittest

from net_finder import artnet
from net_finder.netinfo import Adapter


def reply(ip, short, long, mac):
    r = bytearray(239)
    r[:8] = b"Art-Net\x00"
    r[8:10] = struct.pack("<H", 0x2100)
    r[10:14] = bytes(int(x) for x in ip.split("."))
    r[20:22] = bytes.fromhex("2BED")
    r[26:26 + len(short)] = short.encode()
    r[44:44 + len(long)] = long.encode()
    r[201:207] = bytes.fromhex(mac.replace("-", ""))
    return bytes(r)


class ArtnetTests(unittest.TestCase):
    def test_artpoll_message(self):
        self.assertEqual(artnet.artpoll().hex(), "4172742d4e6574000020000e0000")

    def test_reply_from_a_martin_mac_aura(self):
        info = artnet.parse_reply(reply("2.161.80.233", "MAC", "MAC Aura XIP", "00-03-43-04-50-E9"))
        self.assertEqual(info["ip"], "2.161.80.233")
        self.assertEqual(info["long_name"], "MAC Aura XIP")
        self.assertEqual(info["short_name"], "MAC")
        self.assertEqual(info["mac"], "00-03-43-04-50-E9")

    def test_not_a_reply(self):
        self.assertIsNone(artnet.parse_reply(artnet.artpoll()))
        self.assertIsNone(artnet.parse_reply(b"nonsense" * 20))

    def test_plan_skips_other_networks_and_avoids_subnet_search_addresses(self):
        dock = Adapter({"name": "Ethernet 3", "index": 21, "status": "Up",
                        "ips": [{"ip": "169.254.157.130", "prefix": 16, "origin": "WellKnown"}]})
        plan = artnet.plan(dock, [])
        self.assertEqual(plan[ipaddress.ip_network("2.0.0.0/8")][0], "2.0.0.250")
        self.assertNotEqual(plan[ipaddress.ip_network("10.0.0.0/8")][0], "10.0.0.250")
        office_10 = [ipaddress.ip_interface("10.20.0.5/16")]          # office network in 10.x
        self.assertNotIn(ipaddress.ip_network("10.0.0.0/8"), artnet.plan(dock, office_10))
        on_2 = Adapter({"name": "Ethernet 3", "index": 21, "status": "Up",
                        "ips": [{"ip": "2.0.0.10", "prefix": 8, "origin": "Manual"}]})
        self.assertEqual(artnet.plan(on_2, [])[ipaddress.ip_network("2.0.0.0/8")], "2.0.0.10")


class ArtnetNoteTests(unittest.TestCase):
    def test_note_advises_a_slash_8_address(self):
        from net_finder.app import artnet_note
        self.assertIn("2.0.0.250 / 255.0.0.0", artnet_note("2.161.80.233"))
        self.assertIn("10.0.0.250 / 255.0.0.0", artnet_note("10.4.5.6"))
        self.assertIn("2.0.0.249", artnet_note("2.0.0.250"))  # never the device's own IP


if __name__ == "__main__":
    unittest.main()
