"""Passive and semi-active discovery on one adapter.

* Sniffer (needs administrator rights): reads every IPv4 packet on the adapter and
  reports each sender, whatever subnet it is in. This finds a device with a
  fixed IP in a different subnet, as long as it sends something (most do every
  few seconds: mDNS, SSDP, DHCP, IGMP, NetBIOS, ...).
* Probes (no admin needed): sends mDNS and SSDP discovery queries out of the
  adapter and records who answers.
"""
import ipaddress
import socket
import struct
import threading
import time

UDP_HINTS = {
    67: "DHCP", 68: "DHCP", 53: "DNS", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS",
    161: "SNMP", 319: "PTP", 320: "PTP", 1900: "SSDP", 5353: "mDNS", 5355: "LLMNR",
    3702: "WS-Discovery", 49152: "Yamaha",
    427: "SLP", 6454: "Art-Net", 5568: "sACN", 17220: "AVDECC", 9875: "SAP (AES67)",
}
PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP"}


# Dante ports (Audinate FAQ "Which network ports does Dante use?"): multicast
# audio 4321, control/monitoring 8700-8708 and 8800, 4440, 4444, 4455, unicast
# audio 14336-14591 (Dante Via 34336-34600). mDNS (5353) and PTP (319/320) are
# shared with other gear; Dante's own mDNS announcements are recognised by name.
DANTE_PORTS = {4321, 8800, 4440, 4444, 4455} | set(range(8700, 8709))
DANTE_RANGES = ((14336, 14591), (34336, 34600))


def is_dante_port(port):
    return port in DANTE_PORTS or any(lo <= port <= hi for lo, hi in DANTE_RANGES)


def _dns_name(msg, pos, depth=0):
    """Read a (possibly compressed) DNS name; returns (name, position after it)."""
    labels, end = [], None
    while pos < len(msg) and depth < 20:
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:  # pointer
            if pos + 1 >= len(msg):
                break
            target = ((n & 0x3F) << 8) | msg[pos + 1]
            if end is None:
                end = pos + 2
            pos, depth = target, depth + 1
            continue
        labels.append(msg[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
        pos += 1 + n
    return ".".join(labels), (end if end is not None else pos)


def dante_name(msg):
    """The Dante device name from an mDNS message about Dante's services
    (`<name>._netaudio-arc._udp.local` and similar), or None if it is not Dante."""
    if b"_netaudio" not in msg or len(msg) < 12:
        return None
    try:
        qd, an, ns, ar = struct.unpack("!HHHH", msg[4:12])
        pos = 12
        for _ in range(qd):
            _, pos = _dns_name(msg, pos)
            pos += 4
        names = []
        for _ in range(an + ns + ar):
            name, pos = _dns_name(msg, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", msg[pos:pos + 10])
            pos += 10
            names.append(name)
            if rtype == 12:  # PTR: the instance name is in the data
                names.append(_dns_name(msg, pos)[0])
            pos += rdlen
    except (struct.error, IndexError):
        names = []
    for name in names:
        if "._netaudio-" in name:
            instance = name.split("._netaudio-")[0]
            if instance and not instance.startswith("_"):
                return instance
    return ""  # Dante, but no device name in this message


def parse_ipv4(packet):
    """Parse a raw IPv4 packet. Returns a dict or None if it is not IPv4."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    proto = packet[9]
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    info = {"src": src, "dst": dst, "proto": PROTO_NAMES.get(proto, str(proto)),
            "hint": PROTO_NAMES.get(proto, f"IP proto {proto}"), "sport": None, "dport": None}
    if proto in (6, 17) and len(packet) >= ihl + 4:
        sport, dport = struct.unpack("!HH", packet[ihl:ihl + 4])
        info["sport"], info["dport"] = sport, dport
        if proto == 17:
            if is_dante_port(sport) or is_dante_port(dport):
                name = "Dante"
            else:
                name = UDP_HINTS.get(sport) or UDP_HINTS.get(dport)
            info["hint"] = name or f"UDP {dport}"
            if dport == 67 and len(packet) >= ihl + 8:
                info.update(parse_dhcp(packet[ihl + 8:]))
            if 5353 in (sport, dport) and len(packet) > ihl + 8:
                dante = dante_name(packet[ihl + 8:])
                if dante is not None:
                    info["hint"] = "Dante (mDNS)"
                    if dante:
                        info["name"] = dante
        else:
            info["hint"] = f"TCP {sport}"
    return info


def parse_dhcp(payload):
    """MAC and requested IP from a DHCP request a device sends."""
    out = {}
    if len(payload) < 240 or payload[236:240] != b"\x63\x82\x53\x63":
        return out
    out["dhcp_mac"] = "-".join(f"{b:02X}" for b in payload[28:34])
    ci = socket.inet_ntoa(payload[12:16])
    if ci != "0.0.0.0":
        out["dhcp_ip"] = ci
    i = 240
    while i < len(payload):
        code = payload[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        length = payload[i + 1]
        value = payload[i + 2:i + 2 + length]
        if code == 50 and length == 4:
            out["dhcp_ip"] = socket.inet_ntoa(value)
        elif code == 12 and value:
            out["dhcp_name"] = value.decode("ascii", "replace")
        i += 2 + length
    return out


class Sniffer(threading.Thread):
    """Calls on_packet(info) for every IPv4 packet seen on the adapter with local_ip."""

    def __init__(self, local_ip, on_packet, on_error):
        super().__init__(daemon=True)
        self.local_ip = local_ip
        self.on_packet = on_packet
        self.on_error = on_error
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def run(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((self.local_ip, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            s.settimeout(0.5)
        except OSError as e:
            self.on_error(f"Could not listen on {self.local_ip}: {e}")
            return
        try:
            while not self.stop_event.is_set():
                try:
                    data = s.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    if self.stop_event.is_set():
                        break
                    continue
                info = parse_ipv4(data)
                if info:
                    self.on_packet(info)
        finally:
            try:
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
            s.close()


def _mdns_query():
    # One PTR question for "_services._dns-sd._udp.local", asking for a unicast reply.
    name = b"".join(bytes([len(p)]) + p for p in (b"_services", b"_dns-sd", b"_udp", b"local")) + b"\0"
    return struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + name + struct.pack("!HH", 12, 0x8001)


_SSDP_QUERY = (
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
).encode()


class Prober(threading.Thread):
    """Sends mDNS/SSDP queries from local_ip every `every` s and reports who answers."""

    def __init__(self, local_ip, on_reply, every=10.0):
        super().__init__(daemon=True)
        self.local_ip = local_ip
        self.on_reply = on_reply
        self.every = every
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def _socket(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.bind((self.local_ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.local_ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        s.settimeout(0.3)
        return s

    def run(self):
        try:
            s = self._socket()
        except OSError:
            return
        queries = [(_mdns_query(), ("224.0.0.251", 5353), "mDNS"),
                   (_SSDP_QUERY, ("239.255.255.250", 1900), "SSDP")]
        next_send = 0.0
        try:
            while not self.stop_event.is_set():
                if time.monotonic() >= next_send:
                    for data, addr, _ in queries:
                        try:
                            s.sendto(data, addr)
                        except OSError:
                            pass
                    next_send = time.monotonic() + self.every
                try:
                    data, (ip, port) = s.recvfrom(9000)
                except (socket.timeout, OSError):
                    continue
                if ip != self.local_ip:
                    self.on_reply(ip, "mDNS reply" if port == 5353 else "SSDP reply",
                                  _reply_name(data, port))
        finally:
            s.close()


def _reply_name(data, port):
    """A short description from an SSDP reply (SERVER header), else ''."""
    if port == 5353:
        return ""
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return ""
    for line in text.split("\r\n"):
        if line.lower().startswith("server:"):
            return line.split(":", 1)[1].strip()[:60]
    return ""


def is_interesting_source(ip, own_ips):
    if ip in own_ips:
        return False
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_multicast or a.is_loopback or ip == "255.255.255.255")


# Multicast groups devices announce themselves on, often only while starting up.
# Windows drops traffic for a group that no program on the PC has joined
# ("Not locally destined"), even for an administrator's packet listener, so Net
# Finder joins these on the chosen adapter while it searches.
DISCOVERY_GROUPS = [
    ("239.255.255.253", 427, "SLP"),
    ("239.255.255.250", 1900, "SSDP"),
    ("239.255.255.250", 3702, "WS-Discovery"),
    ("224.0.0.251", 5353, "mDNS"),
    ("224.0.0.252", 5355, "LLMNR"),
    ("224.0.1.129", 319, "PTP"),
    ("224.0.1.129", 320, "PTP"),
    ("224.0.0.233", 8708, "Dante"),
]


class GroupListener(threading.Thread):
    """Joins DISCOVERY_GROUPS on the adapter with local_ip; calls on_announce(ip, how).

    Each group gets a socket on its own port where Windows allows that (shared
    with other programs). Where the port is taken, the socket still joins the
    group, so Windows accepts the traffic and the packet listener can see it.
    """

    def __init__(self, local_ip, on_announce, groups=None):
        super().__init__(daemon=True)
        self.local_ip = local_ip
        self.on_announce = on_announce
        self.groups = groups or DISCOVERY_GROUPS
        self.stop_event = threading.Event()
        self.joined = []  # names of the groups joined, for tests and the log

    def stop(self):
        self.stop_event.set()

    def _open(self, group, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("", port))
        except OSError:
            s.bind(("", 0))  # port in use: still join, so Windows keeps the traffic
        mreq = socket.inet_aton(group) + socket.inet_aton(self.local_ip)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        s.setblocking(False)
        return s

    def run(self):
        import select
        socks = {}
        for group, port, name in self.groups:
            try:
                socks[self._open(group, port)] = name
                self.joined.append(f"{name} {group}:{port}")
            except OSError:
                continue
        try:
            while not self.stop_event.is_set() and socks:
                ready, _, _ = select.select(list(socks), [], [], 0.5)
                for s in ready:
                    try:
                        _data, (ip, _port) = s.recvfrom(9000)
                    except OSError:
                        continue
                    if ip != self.local_ip:
                        self.on_announce(ip, f"{socks[s]} announcement")
        finally:
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass
