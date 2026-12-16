"""Small Windows helpers through ctypes: ping (ICMP), ARP lookup, admin rights.

Both ping and ARP work without administrator rights.
"""
import ctypes
import os
import socket
import struct
import sys
from ctypes import wintypes

_iphlp = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32.dll", use_last_error=True)

_iphlp.IcmpCreateFile.restype = wintypes.HANDLE
_iphlp.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
_iphlp.IcmpSendEcho.argtypes = [
    wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, wintypes.WORD,
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
]
_iphlp.IcmpSendEcho.restype = wintypes.DWORD
_iphlp.SendARP.argtypes = [
    ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
]
_iphlp.SendARP.restype = wintypes.DWORD

_INVALID_HANDLE = wintypes.HANDLE(-1).value


class _IpOptionInformation(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p),
    ]


class _IcmpEchoReply(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_ulong), ("Status", ctypes.c_ulong),
        ("RoundTripTime", ctypes.c_ulong), ("DataSize", ctypes.c_ushort),
        ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p),
        ("Options", _IpOptionInformation),
    ]


def _addr(ip):
    """IPv4 text to the ULONG Windows wants (network byte order in memory)."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def ping(ip, timeout_ms=500):
    """Return the round-trip time in ms, or None when there is no reply."""
    handle = _iphlp.IcmpCreateFile()
    if not handle or handle == _INVALID_HANDLE:
        return None
    try:
        data = b"netfinder-ping!!"
        size = ctypes.sizeof(_IcmpEchoReply) + len(data) + 64
        buf = ctypes.create_string_buffer(size)
        count = _iphlp.IcmpSendEcho(handle, _addr(ip), data, len(data), None,
                                    buf, size, int(timeout_ms))
        if not count:
            return None
        reply = _IcmpEchoReply.from_buffer(buf)
        if reply.Status != 0 or reply.Address != _addr(ip):
            return None
        return int(reply.RoundTripTime)
    finally:
        _iphlp.IcmpCloseHandle(handle)


def arp(ip, source=None):
    """Ask on the wire for the MAC address of an on-link IP. Returns 'AA-BB-..' or None.

    Only call this for addresses inside one of this PC's own subnets. `source`
    picks which of the PC's addresses asks (default: Windows chooses).
    """
    mac = (ctypes.c_ulong * 2)()
    length = ctypes.c_ulong(6)
    src = _addr(source) if source else 0
    if _iphlp.SendARP(_addr(ip), src, mac, ctypes.byref(length)) != 0 or length.value != 6:
        return None
    raw = bytes(mac)[:6]
    if raw == b"\0" * 6:
        return None
    return "-".join(f"{b:02X}" for b in raw)


def is_admin():
    try:
        return bool(_shell32.IsUserAnAdmin())
    except OSError:
        return False


ELEVATED_FLAG = "--elevated"


def relaunch_as_admin():
    """Start this program again with administrator rights (Windows asks the user).

    Returns True if the new copy was started, False if the user said no.
    Starts NetFinder.pyw by its full path, because an elevated program does not
    always get the working folder it was asked for.
    """
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(pyw):
        exe = pyw
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    launcher = os.path.join(root, "NetFinder.pyw")
    _shell32.ShellExecuteW.restype = ctypes.c_void_p
    _shell32.ShellExecuteW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                       wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int]
    result = _shell32.ShellExecuteW(None, "runas", exe, f'"{launcher}" {ELEVATED_FLAG}', root, 1)
    return (result or 0) > 32
