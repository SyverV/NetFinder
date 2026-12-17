"""Art-Net discovery: ask lighting gear (Martin, MA, ...) for its IP and name.

Art-Net devices usually sit in 2.x.x.x/8 or 10.x.x.x/8, far too large to ask
address by address. Instead one ArtPoll message is broadcast, and every
Art-Net device answers with an ArtPollReply holding its IP, short name, long
name and MAC. The PC needs an address in the device's network for the answer
to reach it, so a search adds temporary addresses (as Try common subnets does).
Those get no network range (/32), so no internet traffic is routed to the cable,
and the poll goes only to 255.255.255.255 from that address (not to 2.255.255.255,
which without a route would leave through the internet connection).
Spec: Art-Net 4, Artistic Licence (art-net.org.uk).
"""
import ipaddress
import select
import socket
import struct
import time

PORT = 6454
ID = b"Art-Net\x00"
OP_POLL = 0x2000
OP_POLL_REPLY = 0x2100
# Networks Art-Net devices use by default, and the temporary address to use in each.
# (10.0.0.250 is taken by the 10.0.0.x subnet search, hence 10.255.255.x.)
NETWORKS = [("2.0.0.0/8", ["2.0.0.250", "2.0.0.249"]),
            ("10.0.0.0/8", ["10.255.255.250", "10.255.255.249"])]


def plan(adapter, other_networks):
    """Art-Net networks to poll: {network: [temporary IP candidates], or the
    adapter's own address there (str) if it already has one}. Networks used by other adapters (e.g.
    an office network in 10.x) are skipped."""
    own = [ipaddress.IPv4Interface(f"{ip}/{p}") for ip, p, _ in adapter.ips]
    result = {}
    for text, candidates in NETWORKS:
        net = ipaddress.IPv4Network(text)
        if any(n.network.overlaps(net) for n in other_networks):
            continue
        mine = next((str(n.ip) for n in own if n.ip in net), None)
        result[net] = mine if mine else list(candidates)  # str = use the existing address
    return result


def artpoll():
    """An ArtPoll: ID, OpCode (little-endian), protocol version 14, flags, priority."""
    return ID + struct.pack("<H", OP_POLL) + bytes([0, 14]) + bytes([0x00, 0x00])


def parse_reply(data):
    """ArtPollReply -> {"ip", "short_name", "long_name", "mac", "oem"} or None."""
    if len(data) < 108 or data[:8] != ID or struct.unpack("<H", data[8:10])[0] != OP_POLL_REPLY:
        return None

    def text(b):
        return b.split(b"\x00", 1)[0].decode("latin-1", "replace").strip()

    info = {"ip": socket.inet_ntoa(data[10:14]),
            "short_name": text(data[26:44]),
            "long_name": text(data[44:108]),
            "oem": f"{data[20]:02X}{data[21]:02X}",
            "mac": ""}
    if len(data) >= 207:
        mac = data[201:207]
        if any(mac):
            info["mac"] = "-".join(f"{b:02X}" for b in mac)
    return info


def broadcast_of(net):
    return str(ipaddress.IPv4Network(net).broadcast_address)


def poll(sources, seconds=4.0, rounds=3, on_reply=None, cancel=None):
    """Send ArtPoll from each source IP (to its network's broadcast and to
    255.255.255.255) and collect ArtPollReplies for `seconds`.

    sources: {network text: local IP}. Returns {device ip: info}.
    """
    found = {}
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("", PORT))
    except OSError:
        listener.bind(("", 0))
    senders = []
    for net, ip in sources.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((ip, 0))
            senders.append((s, broadcast_of(net)))
        except OSError:
            continue
    try:
        end = time.monotonic() + seconds
        next_round, done_rounds = 0.0, 0
        while time.monotonic() < end and not (cancel and cancel.is_set()):
            if done_rounds < rounds and time.monotonic() >= next_round:
                for s, _bcast in senders:
                    for dest in ("255.255.255.255",):
                        try:
                            s.sendto(artpoll(), (dest, PORT))
                        except OSError:
                            pass
                done_rounds += 1
                next_round = time.monotonic() + 1.0
            socks = [listener] + [s for s, _ in senders]
            ready, _, _ = select.select(socks, [], [], 0.2)
            for sock in ready:
                try:
                    data, (src, _port) = sock.recvfrom(2048)
                except OSError:
                    continue
                info = parse_reply(data)
                if info and info["ip"] not in sources.values():
                    if info["ip"] not in found and on_reply:
                        on_reply(info)
                    found[info["ip"]] = info
    finally:
        for s, _ in senders:
            s.close()
        listener.close()
    return found
