"""'Try common subnets': find a silent device whose subnet the PC is not in.

A device with a fixed IP that never sends anything on its own can only be found
by asking its address directly, and Windows only asks (ARP) inside subnets the
PC has an address in. So for each common factory-default subnet this module:

1. gives the adapter a temporary extra address in it (Windows' active settings
   only, so it is gone after a restart even if NetFinder never removes it),
2. asks every address in the subnet "who has this IP?" (ARP), which almost
   every device answers, even ones that ignore ping,
3. removes the temporary addresses again.

Safety rules:
* Refused on an adapter that is on a real network (got its address from DHCP
  or has a gateway): extra addresses could clash with real devices there.
* A subnet that exists on another adapter (e.g. the office Wi-Fi) is skipped.
* The addresses added are saved first, and removed at the next start if Net
  Finder was closed in the middle (cleanup_leftovers).
* Changing addresses needs administrator rights.
"""
import ipaddress
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import artnet, settings, winapi

# Factory-default subnets. Brand notes from the makers' manuals (checked Dec. 2026):
#   192.168.0.x    Yamaha CL/QL consoles: 192.168.0.128 (CL/QL Editor install guides);
#                  grandMA2 onPC/VPU manual example 192.168.0.10; many routers
#   192.168.1.x    L-Acoustics amplified controllers: default L-NET subnet 192.168.1.0
#                  (LA4X manual), LS10 switch 192.168.1.200; many routers
#   192.168.100.x  MA Lighting network switch (MA help: factory defaults)
#   the rest       common defaults of other makers
# Not coverable here: grandMA3 uses DHCP, else automatic 169.254.x.x (Find device
# covers that); Art-Net gear defaults to 2.x.x.x/8 or 10.x.x.x/8, far too large to
# ask address by address: Martin and MA nodes, Robe fixtures (2.x.x.x, 255.0.0.0,
# Robe REAP manual), Chauvet Net-X II (2.x.x.x, 255.0.0.0) and Net-X (2.x or 10.x
# by its Net setting). Those are found with ArtPoll instead (artnet.py), as long
# as Art-Net is switched on; sACN-only devices do not answer it.
DEFAULT_SUBNETS = [
    "192.168.0.0/24", "192.168.1.0/24", "192.168.2.0/24", "192.168.10.0/24",
    "192.168.100.0/24", "10.0.0.0/24", "10.0.1.0/24", "172.16.0.0/24",
]
TEMP_HOSTS = (250, 249, 248, 247)   # tried in order until one is free
LEFTOVER_KEY = "temp_addresses"     # in settings: [{"index": n, "ip": "a.b.c.d"}]
_NO_WINDOW = 0x08000000


class SubnetError(Exception):
    pass


def parse_extra(text):
    """User's extra subnets ("192.168.5.0/24, 10.10.10.0") -> list of /24-or-smaller nets."""
    nets = []
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            net = ipaddress.IPv4Network(part if "/" in part else part + "/24", strict=False)
        except ValueError:
            raise SubnetError(f"'{part}' is not a subnet, e.g. 192.168.5.0/24") from None
        if net.prefixlen < 24:
            raise SubnetError(f"{part} is too large: use /24 or smaller (at most 254 addresses)")
        nets.append(str(net))
    return nets


def plan(adapter, other_networks, extra=()):
    """Which subnets to search and which temporary address to use in each.

    adapter: netinfo.Adapter to search on. other_networks: IPv4Interfaces of the
    PC's *other* adapters. Returns [(network, temp_ip or None)], where None means
    the adapter is already in that subnet (no temporary address needed).
    Raises SubnetError if the adapter is on a real network.
    """
    for ip, _prefix, origin in adapter.ips:
        if origin == "Dhcp":
            raise SubnetError(f"'{adapter.name}' got its address from a network (DHCP), so it "
                              "is connected to a real network. Try common subnets only works on "
                              "a cable straight to the device.")
    own = [ipaddress.IPv4Interface(f"{ip}/{p}") for ip, p, _ in adapter.ips]
    result, seen = [], set()
    for text in list(DEFAULT_SUBNETS) + list(extra):
        net = ipaddress.IPv4Network(text, strict=False)
        if net in seen:
            continue
        seen.add(net)
        if any(n.network.overlaps(net) for n in other_networks):
            continue  # exists on another adapter (e.g. office Wi-Fi): never touch it
        if any(net.overlaps(n.network) and n.network.prefixlen <= net.prefixlen for n in own):
            result.append((net, None))  # already reachable from this adapter
            continue
        base = int(net.network_address)
        hosts = [str(ipaddress.IPv4Address(base + h)) for h in TEMP_HOSTS
                 if ipaddress.IPv4Address(base + h) in net]
        result.append((net, hosts))
    return result


def _powershell(script, timeout=60):
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                         capture_output=True, text=True, timeout=timeout,
                         creationflags=_NO_WINDOW)
    return out.stdout.strip(), out.stderr.strip()


def _remember(entries):
    settings.set(LEFTOVER_KEY, entries)


def add_temporary(index, candidates_by_net, prefix_of=None):
    """Add one temporary address per subnet. Returns {network: ip} of the ones that work.

    prefix_of(network) gives the prefix length to use (default: the network's own).

    Each subnet tries its candidates in turn; an address Windows reports as a
    duplicate (another device has it) is removed and the next one tried.
    """
    if not winapi.is_admin():
        raise SubnetError("Try common subnets needs administrator rights.")
    added = {}
    pending = {net: list(c) for net, c in candidates_by_net.items() if c}
    while pending:
        batch = {net: c.pop(0) for net, c in pending.items()}
        _remember([{"index": index, "ip": ip} for ip in list(added.values()) + list(batch.values())])
        script = "; ".join(
            f"New-NetIPAddress -InterfaceIndex {int(index)} -IPAddress {ip} -PrefixLength "
            f"{prefix_of(net) if prefix_of else net.prefixlen} -PolicyStore ActiveStore "
            "-ErrorAction SilentlyContinue | Out-Null"
            for net, ip in batch.items())
        _powershell(script)
        states = _address_states(index, list(batch.values()), wait=8)
        bad = []
        for net, ip in batch.items():
            if states.get(ip) == "Preferred":
                added[net] = ip
                pending.pop(net)
            else:
                bad.append(ip)
                if not pending[net]:
                    pending.pop(net)  # no free address left in this subnet: skip it
        if bad:
            remove_temporary(index, bad, forget=False)
    _remember([{"index": index, "ip": ip} for ip in added.values()])
    return added


def _address_states(index, ips, wait):
    """Wait until Windows has finished checking the new addresses for duplicates.

    Returns {ip: AddressState}; 'Preferred' means the address is free and in use.
    """
    deadline = time.monotonic() + wait
    states = {}
    while True:
        out, _ = _powershell(
            f"Get-NetIPAddress -InterfaceIndex {int(index)} -AddressFamily IPv4 "
            "-ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress + '=' + $_.AddressState }")
        states = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        settled = all(states.get(ip) not in (None, "Tentative") for ip in ips)
        if settled or time.monotonic() >= deadline:
            return states
        time.sleep(0.5)


def remove_temporary(index, ips, forget=True):
    if ips:
        script = "; ".join(
            f"Remove-NetIPAddress -InterfaceIndex {int(index)} -IPAddress {ip} -PolicyStore "
            "ActiveStore -Confirm:$false -ErrorAction SilentlyContinue" for ip in ips)
        _powershell(script)
    if forget:
        _remember([])


def _ipv4_addresses(index):
    out, _ = _powershell(
        f"Get-NetIPAddress -InterfaceIndex {int(index)} -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue | Where-Object AddressState -eq 'Preferred' | "
        "ForEach-Object { $_.IPAddress }")
    return out.split()


def dhcp_enabled(index):
    out, _ = _powershell(f"(Get-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv4).Dhcp")
    return out.strip() == "Enabled"


def restore_automatic_address(index, alias, wait=lambda s: time.sleep(s), on_status=None):
    """Switch automatic addressing back on and get the 169.254 address back.

    Adding an address to an adapter on automatic addressing makes Windows switch
    the adapter to manual (DHCP off) and drop its automatic address; removing the
    address again does not undo either. Returns the automatic address, or None.
    """
    def automatic():
        return next((ip for ip in _ipv4_addresses(index) if ip.startswith("169.254.")), None)

    def poll(seconds):
        for _ in range(int(seconds * 2)):
            ip = automatic()
            if ip and dhcp_enabled(index):
                return ip
            wait(0.5)
        return None

    if on_status:
        on_status("Switching the adapter back to automatic addressing...")
    _powershell(f"Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv4 -Dhcp Enabled")
    ip = poll(20)
    if ip:
        return ip
    try:
        subprocess.run(["ipconfig", "/renew", alias], capture_output=True, timeout=45,
                       creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        pass
    ip = poll(15)
    if ip:
        return ip
    _powershell(f"Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv4 -Dhcp Disabled; "
                f"Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv4 -Dhcp Enabled")
    return poll(30)


def cleanup_leftovers():
    """Remove temporary addresses a search left behind (NetFinder closed mid-search)."""
    left = settings.get(LEFTOVER_KEY) or []
    if not left or not winapi.is_admin():
        return []
    by_index = {}
    for e in left:
        by_index.setdefault(int(e["index"]), []).append(e["ip"])
    for index, ips in by_index.items():
        remove_temporary(index, ips, forget=False)
    _remember([])
    return [e["ip"] for e in left]


def sweep(networks, sources, on_found, cancel, workers=192, on_progress=None):
    """ARP every host of each network, asking from sources[network] (or Windows' choice).

    on_found(ip, mac, network) and on_progress(done, total) are called from
    worker threads.
    """
    jobs = []
    for net in networks:
        src = sources.get(net)
        for host in net.hosts():
            if str(host) != src:
                jobs.append((str(host), src, net))

    lock = threading.Lock()
    done = [0]

    def probe(job):
        try:
            if cancel.is_set():
                return
            ip, src, net = job
            mac = winapi.arp(ip, src)
            if mac:
                on_found(ip, mac, net)
        finally:
            with lock:
                done[0] += 1
                n = done[0]
            if on_progress and (n % 16 == 0 or n == len(jobs)):
                on_progress(n, len(jobs))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(probe, jobs))


class SubnetSearch(threading.Thread):
    """The whole search in the background. Callbacks run in this thread.

    on_status(text), on_found(ip, mac, network), on_done(error_text_or_None).
    """

    def __init__(self, adapter, other_networks, extra, on_status, on_found, on_done,
                 on_progress=None, on_artnet=None):
        super().__init__(daemon=True)
        self.on_artnet = on_artnet  # (info) per Art-Net device; None = no Art-Net poll
        self.on_progress = on_progress  # (done, total) while asking; None = no measure
        self.adapter = adapter
        self.other_networks = other_networks
        self.extra = extra
        self.on_status, self.on_found, self.on_done = on_status, on_found, on_done
        self.cancel = threading.Event()
        self.restored = None  # automatic address given back after the search, if any

    def stop(self):
        self.cancel.set()

    def run(self):
        added = {}
        error = None
        try:
            todo = plan(self.adapter, self.other_networks, self.extra)
            if not todo:
                raise SubnetError("No subnets left to try (they all exist on other adapters).")
            need = {net: c for net, c in todo if c}
            art = artnet.plan(self.adapter, self.other_networks) if self.on_artnet else {}
            need.update({net: c for net, c in art.items() if isinstance(c, list)})
            self.on_status(f"Adding {len(need)} temporary address(es)...")
            # Art-Net addresses get no network range (/32): a /8 would route every
            # 2.x.x.x / 10.x.x.x address to the cable, and 2.x holds big parts of the
            # internet (Akamai; Windows' own internet check resolved to 2.23.13.x and
            # failed, showing "No internet" for minutes).
            added = add_temporary(self.adapter.index, need,
                                  prefix_of=lambda n: 32 if n in art else n.prefixlen) if need else {}
            networks = [net for net, c in todo if c is None or net in added]
            if not networks:
                raise SubnetError("Windows did not accept the temporary addresses.")
            names = ", ".join(".".join(str(n.network_address).split(".")[:3]) + ".x"
                              if n.prefixlen == 24 else str(n) for n in networks)
            self.on_status(f"Asking every address in {names}...")
            time.sleep(1)  # let Windows finish setting up the new subnets
            sweep(networks, added, self.on_found, self.cancel, on_progress=self.on_progress)
            sources = {str(net): added.get(net) or (c if isinstance(c, str) else None)
                       for net, c in art.items()}
            sources = {net: ip for net, ip in sources.items() if ip}
            if sources and not self.cancel.is_set():
                self.on_status("Asking Art-Net devices (ArtPoll, e.g. Martin, MA)...")
                artnet.poll(sources, seconds=4, rounds=3, on_reply=self.on_artnet,
                            cancel=self.cancel)
        except SubnetError as e:
            error = str(e)
        except Exception as e:  # noqa: BLE001 - shown to the user, addresses still removed
            error = f"Try common subnets failed: {e}"
        finally:
            if added:
                self.on_status("Removing the temporary addresses...")
                remove_temporary(self.adapter.index, list(added.values()))
                if self.adapter.dhcp:  # it was on automatic: put it back exactly so
                    back = restore_automatic_address(self.adapter.index, self.adapter.name,
                                                     on_status=self.on_status)
                    self.restored = back
                    if not back and not error:
                        error = ("Done, but Windows has not switched the adapter back to "
                                 "automatic addressing yet. Unplug and replug the cable, then "
                                 "press Refresh.")
            self.on_done(error)

