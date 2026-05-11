"""Tests for listener/arp_packet.py — raw frame parser."""
from __future__ import annotations

import struct

from arp_detector.listener.arp_packet import ArpPacket, parse_arp_frame

# Helpers to build synthetic Ethernet+ARP frames

def _mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def _build_arp_frame(
    oper: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
    ethertype: int = 0x0806,
) -> bytes:
    eth = (
        _mac_bytes("ff:ff:ff:ff:ff:ff")   # dst
        + _mac_bytes(sender_mac)           # src
        + struct.pack("!H", ethertype)
    )
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, oper,
        _mac_bytes(sender_mac), _ip_bytes(sender_ip),
        _mac_bytes(target_mac), _ip_bytes(target_ip),
    )
    return eth + arp


SENDER_MAC = "aa:bb:cc:dd:ee:ff"
SENDER_IP  = "10.0.0.5"
TARGET_MAC = "11:22:33:44:55:66"
TARGET_IP  = "10.0.0.1"


def test_parse_arp_reply_returns_packet() -> None:
    frame = _build_arp_frame(2, SENDER_MAC, SENDER_IP, TARGET_MAC, TARGET_IP)
    pkt = parse_arp_frame(frame)
    assert pkt is not None
    assert pkt.is_reply
    assert pkt.sender_mac == SENDER_MAC
    assert pkt.sender_ip == SENDER_IP


def test_parse_arp_request_is_not_reply() -> None:
    frame = _build_arp_frame(1, SENDER_MAC, SENDER_IP, TARGET_MAC, TARGET_IP)
    pkt = parse_arp_frame(frame)
    assert pkt is not None
    assert pkt.is_request
    assert not pkt.is_reply


def test_parse_non_arp_ethertype_returns_none() -> None:
    frame = _build_arp_frame(2, SENDER_MAC, SENDER_IP, TARGET_MAC, TARGET_IP, ethertype=0x0800)
    assert parse_arp_frame(frame) is None


def test_parse_short_frame_returns_none() -> None:
    assert parse_arp_frame(b"\x00" * 10) is None


def test_gratuitous_arp_detected() -> None:
    # sender_ip == target_ip → gratuitous
    frame = _build_arp_frame(2, SENDER_MAC, SENDER_IP, TARGET_MAC, SENDER_IP)
    pkt = parse_arp_frame(frame)
    assert pkt is not None
    assert pkt.is_gratuitous()


def test_non_gratuitous_arp() -> None:
    frame = _build_arp_frame(2, SENDER_MAC, SENDER_IP, TARGET_MAC, TARGET_IP)
    pkt = parse_arp_frame(frame)
    assert pkt is not None
    assert not pkt.is_gratuitous()
