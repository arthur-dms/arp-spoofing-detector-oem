"""Tests for inspection/arp_probe.py — ARP request frame builder."""
from __future__ import annotations

import struct

from arp_detector.inspection.arp_probe import _build_arp_request

SRC_MAC    = "cc:dd:ee:ff:00:01"
SRC_IP     = "10.0.0.4"
TARGET_MAC = "aa:bb:cc:dd:ee:ff"
TARGET_IP  = "10.0.0.1"


def _parse_frame(frame: bytes) -> dict:
    assert len(frame) >= 42, "frame too short"
    eth_dst  = ":".join(f"{b:02x}" for b in frame[0:6])
    eth_src  = ":".join(f"{b:02x}" for b in frame[6:12])
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    _, _, _, _, oper, sha, spa, tha, tpa = struct.unpack_from("!HHBBH6s4s6s4s", frame, 14)
    return {
        "eth_dst": eth_dst,
        "eth_src": eth_src,
        "ethertype": ethertype,
        "oper": oper,
        "sender_mac": ":".join(f"{b:02x}" for b in sha),
        "sender_ip":  ".".join(str(b) for b in spa),
        "target_mac": ":".join(f"{b:02x}" for b in tha),
        "target_ip":  ".".join(str(b) for b in tpa),
    }


def test_frame_ethertype_is_arp() -> None:
    f = _parse_frame(_build_arp_request(SRC_MAC, SRC_IP, TARGET_MAC, TARGET_IP))
    assert f["ethertype"] == 0x0806


def test_frame_is_arp_request() -> None:
    f = _parse_frame(_build_arp_request(SRC_MAC, SRC_IP, TARGET_MAC, TARGET_IP))
    assert f["oper"] == 1


def test_frame_destination_is_target_mac() -> None:
    # unicast — Ethernet dst must be the original gateway MAC, not broadcast
    f = _parse_frame(_build_arp_request(SRC_MAC, SRC_IP, TARGET_MAC, TARGET_IP))
    assert f["eth_dst"] == TARGET_MAC


def test_frame_sender_fields() -> None:
    f = _parse_frame(_build_arp_request(SRC_MAC, SRC_IP, TARGET_MAC, TARGET_IP))
    assert f["sender_mac"] == SRC_MAC
    assert f["sender_ip"]  == SRC_IP


def test_frame_target_fields() -> None:
    f = _parse_frame(_build_arp_request(SRC_MAC, SRC_IP, TARGET_MAC, TARGET_IP))
    assert f["target_mac"] == TARGET_MAC
    assert f["target_ip"]  == TARGET_IP
