"""TOFU snapshot: records and persists the trusted ARP state per BSSID."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from arp_detector.network.arp_table import ArpEntry


@dataclass(frozen=True)
class NetworkSnapshot:
    bssid: str
    gateway_ip: str
    gateway_mac: str
    # full ARP table at trust time: ip -> mac
    arp_map: dict[str, str] = field(default_factory=dict)


class SnapshotStore(Protocol):
    def load(self, bssid: str) -> NetworkSnapshot | None: ...
    def save(self, snapshot: NetworkSnapshot) -> None: ...


class InMemorySnapshotStore:
    """SnapshotStore backed by a plain dict. Suitable for PoC use.

    Example:
        store = InMemorySnapshotStore()
        store.save(snapshot)
        store.load('aa:bb:cc:dd:ee:ff')  # -> snapshot
    """

    def __init__(self) -> None:
        self._store: dict[str, NetworkSnapshot] = {}

    def load(self, bssid: str) -> NetworkSnapshot | None:
        return self._store.get(bssid)

    def save(self, snapshot: NetworkSnapshot) -> None:
        self._store[bssid := snapshot.bssid] = snapshot
        _ = bssid  # explicit discard


def build_snapshot(
    bssid: str,
    gateway_ip: str,
    arp_entries: list[ArpEntry],
) -> NetworkSnapshot:
    """Build a NetworkSnapshot from raw ARP entries.

    Raises ValueError if gateway_ip has no entry in arp_entries.

    Example:
        build_snapshot('aa:bb:cc:dd:ee:ff', '192.168.1.1', entries)
    """
    arp_map = {e.ip: e.mac for e in arp_entries}
    gateway_mac = arp_map.get(gateway_ip)
    if gateway_mac is None:
        raise ValueError(
            f"Gateway IP {gateway_ip!r} not found in ARP entries. "
            f"Known IPs: {list(arp_map.keys())}"
        )
    return NetworkSnapshot(
        bssid=bssid,
        gateway_ip=gateway_ip,
        gateway_mac=gateway_mac,
        arp_map=arp_map,
    )
