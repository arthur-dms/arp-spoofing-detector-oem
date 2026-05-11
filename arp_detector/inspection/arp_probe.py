"""Unicast ARP probe to verify if the original gateway MAC is still reachable."""
from __future__ import annotations

import select
import socket
import struct
import time

from arp_detector.listener.arp_packet import ArpPacket, parse_arp_frame

_ETHERTYPE_ARP = 0x0806
_ARP_REPLY = 2


def _build_arp_request(
    src_mac: str,
    src_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    def mac_b(m: str) -> bytes:
        return bytes(int(x, 16) for x in m.split(":"))

    def ip_b(i: str) -> bytes:
        return bytes(int(x) for x in i.split("."))

    eth = mac_b(target_mac) + mac_b(src_mac) + struct.pack("!H", _ETHERTYPE_ARP)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 1,          # htype, ptype, hlen, plen, oper=request
        mac_b(src_mac), ip_b(src_ip),
        mac_b(target_mac), ip_b(target_ip),
    )
    return eth + arp


def probe_gateway(
    interface: str,
    src_mac: str,
    src_ip: str,
    target_mac: str,
    target_ip: str,
    timeout_seconds: float = 2.0,
) -> bool:
    """Send a unicast ARP Request to target_mac and return True if it replies.

    Silence is inconclusive — see README for full discussion. A True return
    means the original gateway is still reachable and responding.

    Example:
        alive = probe_gateway('ens33', src_mac, src_ip, gw_mac, gw_ip)
    """
    frame = _build_arp_request(src_mac, src_ip, target_mac, target_ip)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETHERTYPE_ARP))
    try:
        sock.bind((interface, 0))
        sock.send(frame)
        deadline = time.monotonic() + timeout_seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            ready, _, _ = select.select([sock], [], [], remaining)
            if not ready:
                return False
            raw = sock.recv(65535)
            pkt = parse_arp_frame(raw)
            if (
                pkt is not None
                and pkt.operation == _ARP_REPLY
                and pkt.sender_mac == target_mac
                and pkt.sender_ip == target_ip
            ):
                return True
    finally:
        sock.close()
