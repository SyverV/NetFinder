"""Read link-level announcements with Windows' built-in packet capture (pktmon).

Some devices never send IP traffic that a normal program can receive, but still
reveal their IP address in messages that only a packet capture sees:

* LLDP: "who I am", every few seconds, often with IP ("management address") and
  model. Tested: an L-Acoustics LA12X at 192.168.1.3 sends only AVB/Milan and
  LLDP frames; its LLDP says 192.168.1.3 and "LA12X".
* ARP: "this address is mine" (announcements and probes), often sent while a
  device starts up, in any subnet.
* IGMP: "I want this multicast group", sent by most AV devices while starting
  up, from their own IP. Tested: a unit at 192.168.0.50 sent IGMP at power-on.

pktmon is one shared tool for the whole PC (one capture, one filter list), so:
* NetFinder only uses it when it is completely idle: not capturing and no
  filters set. Otherwise it is skipped and the user is told; someone else's
  capture is never touched.
* While NetFinder captures, a flag in settings says so; if NetFinder is closed
  in the middle, the next start stops its capture and removes its filters.
Frames are only used if they came in on the chosen adapter. Needs admin rights.
"""
import ipaddress
import os
import re
import subprocess
import threading

from . import settings

# pktmon filters NetFinder sets: (name, arguments)
FILTERS = [
    ("NetFinderLLDP", ["-d", "0x88CC"]),
    ("NetFinderARP", ["-d", "ARP"]),
    ("NetFinderIPv4", ["-d", "IPv4"]),   # all IPv4 on the chosen adapter (incl. IGMP)
]
# + a name older versions used, so their leftovers are cleaned up too
FILTER_NAMES = {name for name, _ in FILTERS} | {"NetFinderIGMP"}
FLAG_KEY = "pktmon_lldp_running"
CYCLE_SECONDS = 10           # capture this long, then read what came in
# Note: no --file-size. pktmon writes 16 MB blocks; a small limit (tested: 16 MB)
# makes its circular log overwrite the only block and the capture comes out empty.
_NO_WINDOW = 0x08000000
_FRAME = re.compile(r"^\s*(([0-9A-F]{2}-){5}[0-9A-F]{2}) > (([0-9A-F]{2}-){5}[0-9A-F]{2}), ethertype")
_COMPONENT = re.compile(r"Component (\d+)")
_DIRECTION = re.compile(r"Direction (\w+)")
_HEX = re.compile(r"^\s*0x[0-9a-fA-F]{4}:\s+((?:[0-9a-fA-F]{2,4}\s?)+)")
_COMP_LINE = re.compile(r"^\s*(\d+)\s+(([0-9A-F]{2}-){5}[0-9A-F]{2})\s")


def _data_dir():
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "NetFinder")


def _pktmon(*args, timeout=60):
    try:
        out = subprocess.run(["pktmon", *args], capture_output=True, timeout=timeout,
                             creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)
    text = (out.stdout + out.stderr).decode("utf-8", "replace")
    return out.returncode, text


# ------------------------------------------------------------------ parsing
def parse_lldp(frame):
    """LLDP fields from a whole Ethernet frame (bytes). Returns a dict, or None."""
    if len(frame) < 16:
        return None
    pos = 12
    if frame[12:14] == b"\x81\x00":  # VLAN tag
        pos = 16
    if frame[pos:pos + 2] != b"\x88\xcc":
        return None
    pos += 2
    info = {"src_mac": "-".join(f"{b:02X}" for b in frame[6:12]), "ips": [],
            "name": "", "description": "", "port": ""}
    while pos + 2 <= len(frame):
        header = int.from_bytes(frame[pos:pos + 2], "big")
        kind, length = header >> 9, header & 0x1FF
        value = frame[pos + 2:pos + 2 + length]
        pos += 2 + length
        if kind == 0:
            break
        if kind == 4:
            info["port"] = value.decode("utf-8", "replace").strip("\0 ")
        elif kind == 5:
            info["name"] = value.decode("utf-8", "replace").strip("\0 ")
        elif kind == 6:
            info["description"] = value.decode("utf-8", "replace").strip("\0 ")
        elif kind == 8 and len(value) >= 6 and value[0] == 5 and value[1] == 1:
            ip = str(ipaddress.IPv4Address(value[2:6]))   # address length 5, subtype IPv4
            if ip not in info["ips"] and ip != "0.0.0.0":
                info["ips"].append(ip)
    return info


def parse_capture(text):
    """Frames from `pktmon etl2txt --hex` output: [(component_id, direction, frame_bytes)]."""
    frames = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if _FRAME.match(lines[i]):
            head = lines[i - 1] if i else ""
            comp = _COMPONENT.search(head)
            direction = _DIRECTION.search(head)
            hexdata = []
            j = i + 1
            while j < len(lines):
                m = _HEX.match(lines[j])
                if not m:
                    break
                hexdata.append(m.group(1).replace(" ", ""))
                j += 1
            try:
                frames.append((int(comp.group(1)) if comp else None,
                               direction.group(1) if direction else "",
                               bytes.fromhex("".join(hexdata))))
            except ValueError:
                pass
            i = j
        else:
            i += 1
    return frames


def _ethertype(frame):
    """(ethertype, offset of the payload), skipping one VLAN tag."""
    if len(frame) < 14:
        return None, 0
    if frame[12:14] == b"\x81\x00" and len(frame) >= 18:
        return int.from_bytes(frame[16:18], "big"), 18
    return int.from_bytes(frame[12:14], "big"), 14


def parse_arp(frame):
    """An ARP frame -> {"src_mac", "ip", "kind"} or None.

    kind: "announcement" (sender says the address is its own), "probe" (a
    device checking that the address it wants is free: sender 0.0.0.0, the
    wanted address is the target), "request" or "reply" (normal ARP).
    """
    etype, off = _ethertype(frame)
    if etype != 0x0806 or len(frame) < off + 28:
        return None
    arp = frame[off:off + 28]
    if arp[0:2] != b"\x00\x01" or arp[2:4] != b"\x08\x00":
        return None  # not Ethernet/IPv4
    op = int.from_bytes(arp[6:8], "big")
    sender_mac = "-".join(f"{b:02X}" for b in arp[8:14])
    sender_ip = str(ipaddress.IPv4Address(arp[14:18]))
    target_ip = str(ipaddress.IPv4Address(arp[24:28]))
    if sender_ip == "0.0.0.0":
        return {"src_mac": sender_mac, "ip": target_ip, "kind": "probe"}
    if sender_ip == target_ip:
        return {"src_mac": sender_mac, "ip": sender_ip, "kind": "announcement"}
    return {"src_mac": sender_mac, "ip": sender_ip, "kind": "reply" if op == 2 else "request"}


def parse_igmp(frame):
    """An IGMP-in-IPv4 frame -> {"src_mac", "ip"} or None."""
    etype, off = _ethertype(frame)
    if etype != 0x0800 or len(frame) < off + 20 or frame[off] >> 4 != 4 or frame[off + 9] != 2:
        return None
    ip = str(ipaddress.IPv4Address(frame[off + 12:off + 16]))
    if ip == "0.0.0.0":
        return None
    return {"src_mac": "-".join(f"{b:02X}" for b in frame[6:12]), "ip": ip}


def parse_components(text):
    """`pktmon comp list` -> {MAC: component id} for network adapters."""
    comps = {}
    for line in text.splitlines():
        m = _COMP_LINE.match(line)
        if m:
            comps[m.group(2)] = int(m.group(1))
    return comps


def is_idle(status_text, filters_text):
    """pktmon free for NetFinder: not capturing and no filters set by anyone."""
    return ("not running" in status_text.lower()
            and re.search(r"Packet Filters:\s*None", filters_text) is not None)


# ------------------------------------------------------------------ capture
def _stop_ours():
    _pktmon("stop")
    _pktmon("filter", "remove")
    settings.set(FLAG_KEY, False)


def cleanup_leftover():
    """After NetFinder was closed mid-search: stop its capture and remove its filter.

    Only acts when the flag says NetFinder started it and pktmon still shows
    NetFinder's filter and nothing else.
    """
    if not settings.get(FLAG_KEY):
        return False
    _, filters = _pktmon("filter", "list")
    names = re.findall(r"^\s*\d+\s+(\S+)", filters, re.M)
    if names and set(names) <= FILTER_NAMES:
        _stop_ours()
        return True
    settings.set(FLAG_KEY, False)  # someone else's now, or already gone: leave it
    return False


class PktmonWatcher(threading.Thread):
    """Captures LLDP, ARP and IGMP in short rounds while Find device runs.

    on_found(kind, info) for each frame received on adapter_mac from another
    device: kind "lldp" (info from parse_lldp), "arp" (parse_arp) or "igmp"
    (parse_igmp). on_note(text) for a skip or error message.
    """

    def __init__(self, adapter_mac, on_found, on_note, on_state=None):
        super().__init__(daemon=True)
        self.adapter_mac = (adapter_mac or "").upper()
        self.on_found = on_found
        self.on_note = on_note
        # on_state(True) once capturing on the chosen adapter only; on_state(False)
        # when pktmon cannot be used (busy, adapter not in its list, refused).
        self.on_state = on_state or (lambda ok: None)
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def _handle(self, frame):
        if frame[6:12] == bytes.fromhex(self.adapter_mac.replace("-", "") or "00" * 6):
            return  # the PC's own message
        etype, off = _ethertype(frame)
        if etype == 0x88CC:
            info = parse_lldp(frame)
            kind = "lldp"
        elif etype == 0x0806:
            info = parse_arp(frame)
            kind = "arp"
        elif etype == 0x0800 and len(frame) > off + 9 and frame[off + 9] == 2:
            info = parse_igmp(frame)
            kind = "igmp"
        elif etype == 0x0800:
            from .listen import parse_ipv4
            info = parse_ipv4(frame[off:])  # src, dst, hint (and DHCP details)
            kind = "ipv4"
        else:
            info = None
        if info:
            self.on_found(kind, info)

    def run(self):
        _, status = _pktmon("status")
        _, filters = _pktmon("filter", "list")
        if not is_idle(status, filters):
            self.on_note("Packet capture busy (pktmon in use): Wi-Fi traffic may show.")
            self.on_state(False)
            return
        os.makedirs(_data_dir(), exist_ok=True)
        etl = os.path.join(_data_dir(), "capture.etl")
        txt = os.path.join(_data_dir(), "capture.txt")
        _, comps_text = _pktmon("comp", "list")
        component = parse_components(comps_text).get(self.adapter_mac)
        if component is None:
            self.on_note("This adapter can't be captured on its own: Wi-Fi traffic may show.")
            self.on_state(False)
            return
        settings.set(FLAG_KEY, True)
        try:
            for name, args in FILTERS:
                code, out = _pktmon("filter", "add", name, *args)
                if code != 0:
                    self.on_note(f"Packet capture not used: pktmon refused a filter "
                                 f"({out.strip()[:60]}).")
                    self.on_state(False)
                    return
            first = True
            while not self.stop_event.is_set():
                # Only the chosen adapter: frames from other ports (Wi-Fi) never arrive.
                code, out = _pktmon("start", "--capture", "--comp", str(component),
                                    "--pkt-size", "0", "--file-name", etl)
                if code != 0:
                    self.on_note(f"Packet capture not used: pktmon did not start "
                                 f"({out.strip()[:60]}).")
                    self.on_state(False)
                    return
                if first:
                    self.on_state(True)
                    first = False
                self.stop_event.wait(CYCLE_SECONDS)
                _pktmon("stop")
                _pktmon("etl2txt", etl, "--out", txt, "--hex")
                try:
                    with open(txt, encoding="utf-16", errors="replace") as f:
                        text = f.read()
                except OSError:
                    text = ""
                for comp, direction, frame in parse_capture(text):
                    if direction and direction != "Rx":
                        continue
                    if component is not None and comp is not None and comp != component:
                        continue  # came in on another adapter
                    self._handle(frame)
        finally:
            _stop_ours()
            for path in (etl, txt):
                try:
                    os.remove(path)
                except OSError:
                    pass
