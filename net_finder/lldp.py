"""Read LLDP announcements with Windows' built-in packet capture (pktmon).

Many devices that never send IP traffic on their own still announce themselves
by LLDP every few seconds, often with their IP address ("management address")
and model. Example: an L-Acoustics LA12X sends only AVB/Milan and LLDP frames;
its LLDP says 192.168.1.3 and "LA12X". A normal program cannot receive these
Ethernet-level frames, but pktmon (part of Windows 10/11) can capture them.

pktmon is one shared tool for the whole PC (one capture, one filter list), so:
* NetFinder only uses it when it is completely idle: not capturing and no
  filters set. Otherwise LLDP is skipped and the user is told; someone else's
  capture is never touched.
* While NetFinder captures, a flag in settings says so; if NetFinder is closed
  in the middle, the next start stops its capture and removes its filter.
Needs administrator rights.
"""
import ipaddress
import os
import re
import subprocess
import threading

from . import settings

FILTER_NAME = "NetFinderLLDP"
FLAG_KEY = "pktmon_lldp_running"
CYCLE_SECONDS = 10           # capture this long, then read what came in
# Note: no --file-size. pktmon writes 16 MB blocks; a small limit (tested: 16 MB)
# makes its circular log overwrite the only block and the capture comes out empty.
_NO_WINDOW = 0x08000000
_FRAME = re.compile(r"^\s*(([0-9A-F]{2}-){5}[0-9A-F]{2}) > 01-80-C2-00-00-0[0E3], ethertype LLDP")
_COMPONENT = re.compile(r"Component (\d+)")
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
    """LLDP frames from `pktmon etl2txt --hex` output: [(component_id, frame_bytes)]."""
    frames = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if _FRAME.match(lines[i]):
            comp = _COMPONENT.search(lines[i - 1]) if i else None
            hexdata = []
            j = i + 1
            while j < len(lines):
                m = _HEX.match(lines[j])
                if not m:
                    break
                hexdata.append(m.group(1).replace(" ", ""))
                j += 1
            try:
                frames.append((int(comp.group(1)) if comp else None, bytes.fromhex("".join(hexdata))))
            except ValueError:
                pass
            i = j
        else:
            i += 1
    return frames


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
    if names and set(names) == {FILTER_NAME}:
        _stop_ours()
        return True
    settings.set(FLAG_KEY, False)  # someone else's now, or already gone: leave it
    return False


class LldpWatcher(threading.Thread):
    """Captures LLDP on the PC in short rounds while Find device runs.

    on_neighbour(info) for each LLDP frame seen on adapter_mac (dict from
    parse_lldp); on_note(text) for a skip or error message.
    """

    def __init__(self, adapter_mac, on_neighbour, on_note):
        super().__init__(daemon=True)
        self.adapter_mac = (adapter_mac or "").upper()
        self.on_neighbour = on_neighbour
        self.on_note = on_note
        self.stop_event = threading.Event()
        self.started_capture = False

    def stop(self):
        self.stop_event.set()

    def run(self):
        _, status = _pktmon("status")
        _, filters = _pktmon("filter", "list")
        if not is_idle(status, filters):
            self.on_note("LLDP skipped: another packet capture (pktmon) is in use on this PC.")
            return
        os.makedirs(_data_dir(), exist_ok=True)
        etl = os.path.join(_data_dir(), "lldp.etl")
        txt = os.path.join(_data_dir(), "lldp.txt")
        _, comps_text = _pktmon("comp", "list")
        component = parse_components(comps_text).get(self.adapter_mac)
        settings.set(FLAG_KEY, True)
        try:
            code, out = _pktmon("filter", "add", FILTER_NAME, "-d", "0x88CC")
            if code != 0:
                self.on_note(f"LLDP skipped: pktmon refused the filter ({out.strip()[:80]}).")
                return
            while not self.stop_event.is_set():
                code, out = _pktmon("start", "--capture", "--comp", "nics", "--pkt-size", "0",
                                    "--file-name", etl)
                if code != 0:
                    self.on_note(f"LLDP skipped: pktmon did not start ({out.strip()[:80]}).")
                    return
                self.started_capture = True
                self.stop_event.wait(CYCLE_SECONDS)
                _pktmon("stop")
                _pktmon("etl2txt", etl, "--out", txt, "--hex")
                try:
                    with open(txt, encoding="utf-16", errors="replace") as f:
                        text = f.read()
                except OSError:
                    text = ""
                for comp, frame in parse_capture(text):
                    if component is not None and comp is not None and comp != component:
                        continue  # came in on another adapter
                    info = parse_lldp(frame)
                    if info:
                        self.on_neighbour(info)
        finally:
            _stop_ours()
            for path in (etl, txt):
                try:
                    os.remove(path)
                except OSError:
                    pass
