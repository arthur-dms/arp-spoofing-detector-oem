"""Tests for poll/layer1.py — the Layer 1 poll logic."""
from __future__ import annotations

from arp_detector.network.arp_table import ArpEntry
from arp_detector.poll.layer1 import poll_once
from arp_detector.scorer.window import Signal, SuspicionScorer
from arp_detector.tofu.snapshot import NetworkSnapshot

BSSID = "aa:bb:cc:00:00:01"
GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"
ATTACKER_MAC = "11:22:33:44:55:66"  # already in TOFU ARP map
UNKNOWN_MAC = "de:ad:be:ef:00:01"


def _make_snapshot(extra_hosts: dict[str, str] | None = None) -> NetworkSnapshot:
    arp_map = {GATEWAY_IP: GATEWAY_MAC}
    if extra_hosts:
        arp_map.update(extra_hosts)
    return NetworkSnapshot(
        bssid=BSSID,
        gateway_ip=GATEWAY_IP,
        gateway_mac=GATEWAY_MAC,
        arp_map=arp_map,
    )


def _arp_reader(entries: list[ArpEntry]):
    return lambda: entries


def test_poll_once_no_change_returns_none() -> None:
    snapshot = _make_snapshot()
    scorer = SuspicionScorer()
    entries = [ArpEntry(ip=GATEWAY_IP, mac=GATEWAY_MAC, interface="wlan0")]
    result = poll_once(snapshot, scorer, read_arp=_arp_reader(entries))
    assert result is None
    assert scorer.current_score() == 0


def test_poll_once_mac_changed_to_known_records_high_weight_signal() -> None:
    # attacker MAC was already in the TOFU ARP map
    snapshot = _make_snapshot(extra_hosts={"192.168.1.50": ATTACKER_MAC})
    scorer = SuspicionScorer()
    entries = [ArpEntry(ip=GATEWAY_IP, mac=ATTACKER_MAC, interface="wlan0")]
    result = poll_once(snapshot, scorer, read_arp=_arp_reader(entries))
    assert result == ATTACKER_MAC
    assert Signal.GATEWAY_MAC_CHANGED_TO_KNOWN in scorer.active_signals()
    assert scorer.current_score() == 60


def test_poll_once_mac_changed_to_unknown_records_lower_weight_signal() -> None:
    snapshot = _make_snapshot()
    scorer = SuspicionScorer()
    entries = [ArpEntry(ip=GATEWAY_IP, mac=UNKNOWN_MAC, interface="wlan0")]
    result = poll_once(snapshot, scorer, read_arp=_arp_reader(entries))
    assert result == UNKNOWN_MAC
    assert Signal.GATEWAY_MAC_CHANGED_TO_UNKNOWN in scorer.active_signals()
    assert scorer.current_score() == 30


def test_poll_once_gateway_absent_from_arp_returns_none() -> None:
    snapshot = _make_snapshot()
    scorer = SuspicionScorer()
    entries = [ArpEntry(ip="192.168.1.50", mac=ATTACKER_MAC, interface="wlan0")]
    result = poll_once(snapshot, scorer, read_arp=_arp_reader(entries))
    assert result is None
    assert scorer.current_score() == 0


def test_poll_once_multiple_calls_accumulate_score() -> None:
    snapshot = _make_snapshot(extra_hosts={"192.168.1.50": ATTACKER_MAC})
    scorer = SuspicionScorer()
    entries = [ArpEntry(ip=GATEWAY_IP, mac=ATTACKER_MAC, interface="wlan0")]
    reader = _arp_reader(entries)
    poll_once(snapshot, scorer, read_arp=reader)
    poll_once(snapshot, scorer, read_arp=reader)
    assert scorer.current_score() == 120
