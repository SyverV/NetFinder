"""This PC's network adapters and ARP (neighbour) table, read through PowerShell."""
import ipaddress
import json
import subprocess

_NO_WINDOW = 0x08000000

_PS_ADAPTERS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$ips = @(Get-NetIPAddress -AddressFamily IPv4)
$ifs = @(Get-NetIPInterface -AddressFamily IPv4)
$list = @(Get-NetAdapter | Where-Object { $_.Status -ne 'Not Present' } | ForEach-Object {
  $i = $_.ifIndex
  [pscustomobject]@{
    name = [string]$_.Name
    description = [string]$_.InterfaceDescription
    index = [int]$i
    status = [string]$_.Status
    mac = [string]$_.MacAddress
    speed = [string]$_.LinkSpeed
    media = [string]$_.PhysicalMediaType
    virtual = [bool]$_.Virtual
    dhcp = [string](($ifs | Where-Object { $_.ifIndex -eq $i } | Select-Object -First 1).Dhcp)
    ips = @($ips | Where-Object { $_.ifIndex -eq $i } | ForEach-Object {
      [pscustomobject]@{ ip = [string]$_.IPAddress; prefix = [int]$_.PrefixLength; origin = [string]$_.PrefixOrigin }
    })
  }
})
ConvertTo-Json -InputObject $list -Depth 4 -Compress
"""

_PS_NEIGHBOURS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$list = @(Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex {index} | ForEach-Object {
  [pscustomobject]@{ ip = [string]$_.IPAddress; mac = [string]$_.LinkLayerAddress; state = [string]$_.State }
})
ConvertTo-Json -InputObject $list -Compress
"""


def _powershell(script, timeout=30):
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, timeout=timeout, creationflags=_NO_WINDOW,
    )
    text = out.stdout.decode("utf-8", "replace").strip().lstrip("﻿")
    return json.loads(text) if text else []


class Adapter:
    def __init__(self, d):
        self.name = d.get("name") or ""
        self.description = d.get("description") or ""
        self.index = int(d.get("index") or 0)
        self.status = d.get("status") or ""
        self.mac = d.get("mac") or ""
        self.speed = d.get("speed") or ""
        self.media = d.get("media") or ""
        self.virtual = bool(d.get("virtual"))
        self.dhcp = (d.get("dhcp") or "") == "Enabled"
        self.ips = [
            (i["ip"], int(i["prefix"]), i.get("origin") or "")
            for i in (d.get("ips") or []) if i and i.get("ip")
        ]

    @property
    def up(self):
        return self.status == "Up"

    @property
    def wired(self):
        return self.media == "802.3" and not self.virtual

    def networks(self):
        return [ipaddress.ip_interface(f"{ip}/{p}") for ip, p, _ in self.ips]

    def label(self):
        state = "connected" if self.up else self.status.lower()
        return f"{self.name}  ({self.description}, {state})"


def list_adapters():
    """All present adapters, wired and connected first."""
    adapters = [Adapter(d) for d in _powershell(_PS_ADAPTERS)]
    adapters.sort(key=lambda a: (not a.wired, not a.up, a.virtual, a.name.lower()))
    return adapters


def neighbours(index):
    """Real entries of the ARP table for one adapter: [(ip, mac, state)].

    Read straight from Windows (milliseconds); PowerShell only if that fails.
    """
    try:
        from .winapi import arp_table
        return [(ip, mac, "Dynamic") for ip, mac in arp_table(index)
                if is_unicast_host(ip) and mac not in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF")]
    except OSError:
        pass
    rows = []
    for d in _powershell(_PS_NEIGHBOURS.replace("{index}", str(int(index)))):
        ip, mac, state = d.get("ip"), d.get("mac") or "", d.get("state") or ""
        if not ip or state in ("Unreachable", "Incomplete", "Permanent"):
            continue
        if not is_unicast_host(ip) or mac in ("", "00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF"):
            continue
        rows.append((ip, mac, state))
    return rows


def is_unicast_host(ip):
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_multicast or a.is_unspecified or a.is_loopback
                or a == ipaddress.IPv4Address("255.255.255.255")
                or ip == "169.254.169.254")


def local_networks(adapters):
    """[(IPv4Interface, adapter)] for every address this PC has."""
    out = []
    for a in adapters:
        for n in a.networks():
            if not n.ip.is_loopback:
                out.append((n, a))
    return out


def on_link(ip, networks):
    """True if ip sits inside one of the given IPv4Interfaces' subnets (not its broadcast)."""
    addr = ipaddress.IPv4Address(ip)
    for n in networks:
        net = n.network
        if addr in net and addr != net.broadcast_address and addr != net.network_address:
            return True
    return False


def suggest_pc_address(device_ip):
    """An address the PC could use to reach a device in another subnet (same /24)."""
    dev = ipaddress.IPv4Address(device_ip)
    if dev.is_link_local:
        return None
    base = int(dev) & 0xFFFFFF00
    for host in (250, 251, 249, 200):
        if base + host != int(dev):
            return f"{ipaddress.IPv4Address(base + host)} / 255.255.255.0"
    return None


def other_adapter_networks(adapters, searched):
    """Subnets of the PC's other connected adapters (not link-local 169.254).

    A sender inside one of these is on another network (e.g. the office Wi-Fi),
    not on the cable being searched.
    """
    nets = []
    for a in adapters:
        if a.index == searched.index or not a.up:
            continue
        for n in a.networks():
            if not n.ip.is_link_local and not n.ip.is_loopback:
                nets.append(n.network)
    return nets


def from_other_network(ip, own_networks, other_networks):
    """True if ip belongs to another adapter's subnet and not to the searched one."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if any(addr in n.network for n in own_networks):
        return False
    return any(addr in net for net in other_networks)
