"""Thin wrapper around /proc/net/arp and /proc/net/route."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ArpEntry:
    ip: str
    mac: str
    interface: str


def read_arp_table() -> list[ArpEntry]:
    """Parse /proc/net/arp into ArpEntry list, excluding incomplete entries.

    Example: read_arp_table() -> [ArpEntry(ip='192.168.1.1', mac='aa:bb:cc:dd:ee:ff', interface='wlan0')]
    """
    lines = Path("/proc/net/arp").read_text().splitlines()[1:]  # skip header
    entries: list[ArpEntry] = []
    for line in lines:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw_type, flags, mac, _mask, iface = parts[:6]
        # flags=0x0 means incomplete — ignore
        if mac == "00:00:00:00:00:00":
            continue
        entries.append(ArpEntry(ip=ip, mac=mac.lower(), interface=iface))
    return entries


def read_default_gateway_ip() -> str:
    """Return the default gateway IP from /proc/net/route.

    Raises RuntimeError if no default gateway is found.

    Example: read_default_gateway_ip() -> '192.168.1.1'
    """
    lines = Path("/proc/net/route").read_text().splitlines()[1:]
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        _iface, destination, gateway = parts[:3]
        # default route: destination == 00000000
        if destination == "00000000" and gateway != "00000000":
            # gateway is little-endian hex
            raw = int(gateway, 16)
            return socket.inet_ntoa(struct.pack("<I", raw))
    raise RuntimeError("No default gateway found in /proc/net/route")
