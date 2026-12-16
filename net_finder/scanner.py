"""Active IP scanner: ping (and ARP for local subnets) every address in a range."""
import ipaddress
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from . import winapi

MAX_ADDRESSES = 65536


class RangeError(ValueError):
    pass


def parse_ranges(text):
    """Turn user text into a sorted list of IPv4 address strings.

    Accepts, separated by commas or spaces around commas:
      192.168.1.0/24          a whole subnet (without network/broadcast)
      192.168.1.10-50         last-octet range
      192.168.1.10-192.168.2.20
      192.168.1.7             one address
    """
    found = set()
    parts = [p.strip() for p in text.replace(";", ",").split(",")]
    parts = [p for p in parts if p]
    if not parts:
        raise RangeError("Enter a range, e.g. 192.168.1.1-254 or 192.168.1.0/24")
    for part in parts:
        part = part.replace(" ", "")
        try:
            if "/" in part:
                net = ipaddress.IPv4Network(part, strict=False)
                if net.num_addresses > MAX_ADDRESSES:
                    raise RangeError(f"{part} is too large (max {MAX_ADDRESSES} addresses)")
                hosts = list(net.hosts()) if net.prefixlen < 31 else list(net)
                found.update(int(h) for h in hosts)
            elif "-" in part:
                left, right = part.split("-", 1)
                start = ipaddress.IPv4Address(left)
                if "." in right:
                    end = ipaddress.IPv4Address(right)
                else:
                    last = int(right)
                    if not 0 <= last <= 255:
                        raise RangeError(f"'{right}' is not 0-255")
                    end = ipaddress.IPv4Address((int(start) & 0xFFFFFF00) | last)
                if int(end) < int(start):
                    raise RangeError(f"{part}: the end is before the start")
                if int(end) - int(start) + 1 > MAX_ADDRESSES:
                    raise RangeError(f"{part} is too large (max {MAX_ADDRESSES} addresses)")
                found.update(range(int(start), int(end) + 1))
            else:
                found.add(int(ipaddress.IPv4Address(part)))
        except RangeError:
            raise
        except ValueError:
            raise RangeError(f"'{part}' is not an IP address or range") from None
        if len(found) > MAX_ADDRESSES:
            raise RangeError(f"Too many addresses (max {MAX_ADDRESSES})")
    return [str(ipaddress.IPv4Address(i)) for i in sorted(found)]


def check_ports(ip, ports, timeout=0.4):
    open_ports = []
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                open_ports.append(port)
        except OSError:
            pass
    return open_ports


def parse_ports(text):
    ports = []
    for p in text.replace(";", ",").split(","):
        p = p.strip()
        if not p:
            continue
        if not p.isdigit() or not 1 <= int(p) <= 65535:
            raise RangeError(f"'{p}' is not a port number")
        ports.append(int(p))
    return ports


class Scan(threading.Thread):
    """Scans addresses in the background.

    on_result(dict) is called for each host that answers; on_progress(done, total)
    now and then; on_done(cancelled) at the end. Callbacks run in worker threads.
    """

    def __init__(self, addresses, local_nets, on_result, on_progress, on_done,
                 timeout_ms=500, ports=(), resolve_names=True, workers=128):
        super().__init__(daemon=True)
        self.addresses = addresses
        self.local_nets = local_nets
        self.on_result, self.on_progress, self.on_done = on_result, on_progress, on_done
        self.timeout_ms = timeout_ms
        self.ports = list(ports)
        self.resolve_names = resolve_names
        self.workers = workers
        self.cancel_event = threading.Event()
        self._lock = threading.Lock()
        self._done = 0

    def cancel(self):
        self.cancel_event.set()

    def _on_link(self, ip):
        addr = ipaddress.IPv4Address(ip)
        return any(addr in n.network and addr != n.network.broadcast_address
                   for n in self.local_nets)

    def _probe(self, ip):
        if self.cancel_event.is_set():
            return
        try:
            rtt = winapi.ping(ip, self.timeout_ms)
            mac = winapi.arp(ip) if self._on_link(ip) else None
            if rtt is not None or mac:
                result = {"ip": ip, "rtt": rtt, "mac": mac or "", "name": "", "ports": []}
                if self.resolve_names and not self.cancel_event.is_set():
                    try:
                        result["name"] = socket.gethostbyaddr(ip)[0]
                    except OSError:
                        pass
                if self.ports and not self.cancel_event.is_set():
                    result["ports"] = check_ports(ip, self.ports)
                self.on_result(result)
        finally:
            with self._lock:
                self._done += 1
                done = self._done
            if done % 8 == 0 or done == len(self.addresses):
                self.on_progress(done, len(self.addresses))

    def run(self):
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for ip in self.addresses:
                if self.cancel_event.is_set():
                    break
                pool.submit(self._probe, ip)
        self.on_progress(self._done, len(self.addresses))
        self.on_done(self.cancel_event.is_set())
