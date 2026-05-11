"""Tests for tofu/snapshot.py."""
from __future__ import annotations

import pytest

from arp_detector.network.arp_table import ArpEntry
from arp_detector.tofu.snapshot import InMemorySnapshotStore, build_snapshot


ENTRIES = [
    ArpEntry(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff", interface="wlan0"),
    ArpEntry(ip="192.168.1.50", mac="11:22:33:44:55:66", interface="wlan0"),
]


def test_build_snapshot_sets_gateway_mac() -> None:
    snap = build_snapshot("aa:bb:cc:00:00:01", "192.168.1.1", ENTRIES)
    assert snap.gateway_mac == "aa:bb:cc:dd:ee:ff"


def test_build_snapshot_includes_full_arp_map() -> None:
    snap = build_snapshot("aa:bb:cc:00:00:01", "192.168.1.1", ENTRIES)
    assert snap.arp_map["192.168.1.50"] == "11:22:33:44:55:66"


def test_build_snapshot_raises_when_gateway_missing() -> None:
    with pytest.raises(ValueError, match="192.168.1.254"):
        build_snapshot("aa:bb:cc:00:00:01", "192.168.1.254", ENTRIES)


def test_in_memory_store_roundtrip() -> None:
    store = InMemorySnapshotStore()
    snap = build_snapshot("aa:bb:cc:00:00:01", "192.168.1.1", ENTRIES)
    store.save(snap)
    loaded = store.load("aa:bb:cc:00:00:01")
    assert loaded == snap


def test_in_memory_store_returns_none_for_unknown_bssid() -> None:
    store = InMemorySnapshotStore()
    assert store.load("ff:ff:ff:ff:ff:ff") is None
