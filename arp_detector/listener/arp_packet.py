"""ARP packet parser for raw Ethernet frames captured via AF_PACKET."""
from __future__ import annotations

import struct
from dataclasses import dataclass

# Ethernet header: 6 dst + 6 src + 2 ethertype = 14 bytes
_ETH_HEADER_LEN = 14
_ETHERTYPE_ARP = 0x0806

# ARP header layout (after Ethernet header):
# 2  htype   hardware type (1 = Ethernet)
# 2  ptype   protocol type (0x0800 = IPv4)
# 1  hlen    hardware address length (6)
# 1  plen    protocol address length (4)
# 2  oper    operation (1 = request, 2 = reply)
# 6  sha     sender hardware address
# 4  spa     sender protocol address
# 6  tha     target hardware address
# 4  tpa     target protocol address
_ARP_STRUCT = struct.Struct("!HHBBH6s4s6s4s")
_ARP_OPER_REQUEST = 1
_ARP_OPER_REPLY = 2


@dataclass(frozen=True)
class ArpPacket:
    operation: int       # 1 = request, 2 = reply
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str

    @property
    def is_reply(self) -> bool:
        return self.operation == _ARP_OPER_REPLY

    @property
    def is_request(self) -> bool:
        return self.operation == _ARP_OPER_REQUEST

    def is_gratuitous(self) -> bool:
        """Gratuitous ARP: sender_ip == target_ip (announcement, not a query)."""
        return self.sender_ip == self.target_ip


def parse_arp_frame(raw: bytes) -> ArpPacket | None:
    """Parse a raw Ethernet frame and return an ArpPacket, or None if not ARP/IPv4.

    Example:
        pkt = parse_arp_frame(raw_bytes)
        if pkt and pkt.is_gratuitous():
            ...
    """
    if len(raw) < _ETH_HEADER_LEN + _ARP_STRUCT.size:
        return None

    ethertype = struct.unpack_from("!H", raw, 12)[0]
    if ethertype != _ETHERTYPE_ARP:
        return None

    payload = raw[_ETH_HEADER_LEN:]
    htype, ptype, hlen, plen, oper, sha, spa, tha, tpa = _ARP_STRUCT.unpack_from(payload)

    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        return None

    return ArpPacket(
        operation=oper,
        sender_mac=_mac_to_str(sha),
        sender_ip=_ip_to_str(spa),
        target_mac=_mac_to_str(tha),
        target_ip=_ip_to_str(tpa),
    )


def _mac_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ip_to_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)
