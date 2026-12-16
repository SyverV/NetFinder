"""LLDP reading, using a real capture of an L-Acoustics LA12X (192.168.1.3)."""
import unittest

from net_finder import lldp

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
        comp, frame = frames[0]
        self.assertEqual(comp, 12)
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


if __name__ == "__main__":
    unittest.main()
