"""Tests for listener/layer2.py — signal detection logic."""
from __future__ import annotations

import struct

from arp_detector.listener.arp_packet import ArpPacket
from arp_detector.listener.layer2 import _detect_signals
from arp_detector.listener.rate_tracker import ReplyRateTracker
from arp_detector.scorer.window import Signal, SuspicionScorer
from arp_detector.tofu.snapshot import NetworkSnapshot

BSSID        = "10.0.0.1/aa:bb:cc:dd:ee:ff"
GATEWAY_IP   = "10.0.0.1"
GATEWAY_MAC  = "aa:bb:cc:dd:ee:ff"
ATTACKER_MAC = "11:22:33:44:55:66"   # present in TOFU ARP map
UNKNOWN_MAC  = "de:ad:be:ef:00:01"
VICTIM_IP    = "10.0.0.4"


def _snapshot(extra: dict[str, str] | None = None) -> NetworkSnapshot:
    arp_map = {GATEWAY_IP: GATEWAY_MAC, VICTIM_IP: "cc:dd:ee:ff:00:01"}
    if extra:
        arp_map.update(extra)
    return NetworkSnapshot(
        bssid=BSSID,
        gateway_ip=GATEWAY_IP,
        gateway_mac=GATEWAY_MAC,
        arp_map=arp_map,
    )


def _pkt(
    oper: int,
    sender_mac: str,
    sender_ip: str,
    target_ip: str | None = None,
) -> ArpPacket:
    return ArpPacket(
        operation=oper,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac="00:00:00:00:00:00",
        target_ip=target_ip or sender_ip,   # target_ip == sender_ip → gratuitous
    )


def _run(pkt: ArpPacket, snapshot: NetworkSnapshot | None = None) -> SuspicionScorer:
    sc = SuspicionScorer()
    rt = ReplyRateTracker(window_seconds=10, threshold=3)
    _detect_signals(pkt, snapshot or _snapshot(), sc, rt)
    return sc


# ── GARP ─────────────────────────────────────────────────────────────────────

def test_garp_for_gateway_with_wrong_mac_records_signal() -> None:
    pkt = _pkt(2, ATTACKER_MAC, GATEWAY_IP)   # sender_ip == target_ip → gratuitous
    sc = _run(pkt)
    assert Signal.GARP_UNSOLICITED in sc.active_signals()


def test_garp_for_gateway_with_correct_mac_no_signal() -> None:
    pkt = _pkt(2, GATEWAY_MAC, GATEWAY_IP)
    sc = _run(pkt)
    assert Signal.GARP_UNSOLICITED not in sc.active_signals()


def test_garp_for_non_gateway_ip_no_signal() -> None:
    pkt = _pkt(2, ATTACKER_MAC, VICTIM_IP)
    sc = _run(pkt)
    assert Signal.GARP_UNSOLICITED not in sc.active_signals()


# ── MAC change via ARP Reply ──────────────────────────────────────────────────

def test_reply_with_known_attacker_mac_records_known_signal() -> None:
    snap = _snapshot(extra={"10.0.0.50": ATTACKER_MAC})
    pkt = _pkt(2, ATTACKER_MAC, GATEWAY_IP, target_ip="10.0.0.4")
    sc = SuspicionScorer()
    rt = ReplyRateTracker(window_seconds=10, threshold=3)
    _detect_signals(pkt, snap, sc, rt)
    assert Signal.GATEWAY_MAC_CHANGED_TO_KNOWN in sc.active_signals()


def test_reply_with_unknown_mac_records_unknown_signal() -> None:
    pkt = _pkt(2, UNKNOWN_MAC, GATEWAY_IP, target_ip="10.0.0.4")
    sc = _run(pkt)
    assert Signal.GATEWAY_MAC_CHANGED_TO_UNKNOWN in sc.active_signals()


# ── Rate threshold ────────────────────────────────────────────────────────────

def test_reply_rate_above_threshold_records_signal() -> None:
    sc = SuspicionScorer()
    rt = ReplyRateTracker(window_seconds=10, threshold=2)
    pkt = _pkt(2, ATTACKER_MAC, GATEWAY_IP, target_ip="10.0.0.4")
    for _ in range(4):
        _detect_signals(pkt, _snapshot(), sc, rt)
    assert Signal.ARP_REPLY_RATE_HIGH in sc.active_signals()


# ── Duplicate MAC ─────────────────────────────────────────────────────────────

def test_gateway_mac_on_different_ip_records_duplicate_signal() -> None:
    # gateway MAC appearing as sender for a non-gateway IP → suspicious
    pkt = _pkt(2, GATEWAY_MAC, VICTIM_IP, target_ip="10.0.0.99")
    sc = _run(pkt)
    assert Signal.GATEWAY_IP_DUPLICATE_MAC in sc.active_signals()


def test_gateway_mac_on_gateway_ip_no_duplicate_signal() -> None:
    pkt = _pkt(2, GATEWAY_MAC, GATEWAY_IP, target_ip="10.0.0.4")
    sc = _run(pkt)
    assert Signal.GATEWAY_IP_DUPLICATE_MAC not in sc.active_signals()
