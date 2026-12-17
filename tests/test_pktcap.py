"""pktmon reading: LLDP (real LA12X capture), ARP and IGMP."""
import struct
import unittest

from net_finder import pktcap as lldp

# pktmon etl2txt --hex output for one LLDP frame, as captured on the dock (component 12)
CAPTURE = """\
[00]0000.0000::2026-12-16 14:52:52.333804000 [Microsoft-Windows-PktMon] PktGroupId 1649, PktNumber 1, Appearance 1, Direction Rx , Type Ethernet , Component 12, Edge 1, Filter 1, OriginalSize 60, LoggedSize 60
\t00-1B-92-04-C4-43 > 01-80-C2-00-00-0E, ethertype LLDP (0x88cc), length 60: LLDP, length 46
\t0x0000:  0180 c200 000e 001b 9204 c443 88cc 0207
\t0x0010:  0400 1b92 04c4 4304 0207 3106 0200 1510
\t0x0020:  0c05 01c0 a801 0302 0000 0000 000c 054c
\t0x0030:  4131 3258 0000 0000 0000 0000
[04]3E18.20F8::2026-12-16 14:52:57.602906300 [Microsoft-Windows-PktMon] Component 245, Type HTTP Protocol
"""

COMP_LIST = """
Network Adapters:
   Id MAC Address       Name
   -- -----------       ----
   14 4C-1D-96-A8-10-92 Intel(R) Wi-Fi 6 AX200 160MHz
   15                   OpenVPN Data Channel Offload
   12 80-6D-97-50-8C-D8 USB Ethernet
"""


class LldpTests(unittest.TestCase):
    def test_reads_ip_and_model_from_real_la12x_frame(self):
        frames = lldp.parse_capture(CAPTURE)
        self.assertEqual(len(frames), 1)
        comp, direction, frame = frames[0]
        self.assertEqual(comp, 12)
        self.assertEqual(direction, "Rx")
        info = lldp.parse_lldp(frame)
        self.assertEqual(info["ips"], ["192.168.1.3"])
        self.assertEqual(info["description"], "LA12X")
        self.assertEqual(info["src_mac"], "00-1B-92-04-C4-43")

    def test_components_map_adapter_mac_to_id(self):
        comps = lldp.parse_components(COMP_LIST)
        self.assertEqual(comps["80-6D-97-50-8C-D8"], 12)
        self.assertEqual(comps["4C-1D-96-A8-10-92"], 14)
        self.assertEqual(len(comps), 2)  # adapter without MAC is left out

    def test_idle_check_never_takes_over_a_busy_pktmon(self):
        idle_status = "\nPacket Monitor is not running.\n"
        no_filters = "Packet Filters:\n    None\n"
        some_filter = "Packet Filters:\n     # Name EtherType\n     1 Someone  IPv4\n"
        running = "Collected Data:\n    Packet counters, packet capture\n"
        self.assertTrue(lldp.is_idle(idle_status, no_filters))
        self.assertFalse(lldp.is_idle(running, no_filters))       # someone is capturing
        self.assertFalse(lldp.is_idle(idle_status, some_filter))  # someone set filters

    def test_not_lldp_is_ignored(self):
        self.assertIsNone(lldp.parse_lldp(bytes(14) + b"\x08\x00" + bytes(40)))


def eth(src, ethertype, payload, dst="FF-FF-FF-FF-FF-FF"):
    return (bytes.fromhex(dst.replace("-", "")) + bytes.fromhex(src.replace("-", ""))
            + ethertype.to_bytes(2, "big") + payload)


def arp(op, sender_mac, sender_ip, target_ip):
    import socket
    return eth(sender_mac, 0x0806,
               b"\x00\x01\x08\x00\x06\x04" + op.to_bytes(2, "big")
               + bytes.fromhex(sender_mac.replace("-", "")) + socket.inet_aton(sender_ip)
               + bytes(6) + socket.inet_aton(target_ip))


class ArpIgmpTests(unittest.TestCase):
    def test_arp_announcement_probe_and_reply(self):
        a = lldp.parse_arp(arp(1, "00-1B-92-04-C4-41", "192.168.1.3", "192.168.1.3"))
        self.assertEqual((a["ip"], a["kind"], a["src_mac"]),
                         ("192.168.1.3", "announcement", "00-1B-92-04-C4-41"))
        p = lldp.parse_arp(arp(1, "00-07-32-8F-8E-A3", "0.0.0.0", "192.168.0.50"))
        self.assertEqual((p["ip"], p["kind"]), ("192.168.0.50", "probe"))  # the IP it wants
        r = lldp.parse_arp(arp(2, "00-07-32-8F-8E-A3", "192.168.0.50", "192.168.0.250"))
        self.assertEqual((r["ip"], r["kind"]), ("192.168.0.50", "reply"))

    def test_igmp_gives_the_senders_ip(self):
        import socket
        ip = (b"\x46\x00\x00\x20" + bytes(4) + b"\x01\x02\x00\x00"
              + socket.inet_aton("192.168.0.50") + socket.inet_aton("224.0.0.22") + bytes(12))
        g = lldp.parse_igmp(eth("00-07-32-8F-8E-A3", 0x0800, ip, dst="01-00-5E-00-00-16"))
        self.assertEqual((g["ip"], g["src_mac"]), ("192.168.0.50", "00-07-32-8F-8E-A3"))
        self.assertIsNone(lldp.parse_igmp(eth("00-07-32-8F-8E-A3", 0x0806, bytes(28))))

    def test_watcher_ignores_the_pcs_own_frames(self):
        found = []
        w = lldp.PktmonWatcher("80-6D-97-50-8C-D8", lambda k, i: found.append((k, i["ip"])), print)
        w._handle(arp(1, "80-6D-97-50-8C-D8", "169.254.157.130", "169.254.157.130"))  # the PC
        w._handle(arp(1, "00-1B-92-04-C4-41", "192.168.1.3", "192.168.1.3"))           # the unit
        self.assertEqual(found, [("arp", "192.168.1.3")])

    def test_ipv4_traffic_becomes_a_traffic_row(self):
        import socket
        udp = struct.pack("!HHHH", 427, 427, 8, 0)
        ip = (b"\x45\x00" + struct.pack("!H", 28) + bytes(4) + b"\x40\x11\x00\x00"
              + socket.inet_aton("192.168.0.50") + socket.inet_aton("239.255.255.253") + udp)
        found = []
        w = lldp.PktmonWatcher("80-6D-97-50-8C-D8", lambda k, i: found.append((k, i)), print)
        w._handle(eth("00-07-32-8F-8E-A3", 0x0800, ip, dst="01-00-5E-7F-FF-FD"))
        self.assertEqual(found[0][0], "ipv4")
        self.assertEqual((found[0][1]["src"], found[0][1]["hint"]), ("192.168.0.50", "SLP"))

    def test_old_filter_name_is_still_cleaned_up(self):
        self.assertIn("NetFinderIGMP", lldp.FILTER_NAMES)
        self.assertIn("NetFinderIPv4", lldp.FILTER_NAMES)

    def test_search_lengths(self):
        from net_finder.app import FIND_LENGTHS
        self.assertEqual(FIND_LENGTHS["1 min"], 60)
        self.assertIsNone(FIND_LENGTHS["until stopped"])


if __name__ == "__main__":
    unittest.main()
