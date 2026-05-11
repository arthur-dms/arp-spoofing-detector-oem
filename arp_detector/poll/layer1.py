"""Layer 1: lightweight periodic ARP poll against the TOFU snapshot."""
from __future__ import annotations

import time
from typing import Callable

from arp_detector.network.arp_table import ArpEntry, read_arp_table
from arp_detector.scorer.window import Signal, SuspicionScorer
from arp_detector.tofu.snapshot import NetworkSnapshot


# Callable that receives the current ARP table — injected for testability
ArpTableReader = Callable[[], list[ArpEntry]]


def _classify_mac_change(
    observed_mac: str,
    snapshot: NetworkSnapshot,
) -> Signal:
    """Return the appropriate signal depending on whether the new MAC was already known."""
    if observed_mac in snapshot.arp_map.values():
        return Signal.GATEWAY_MAC_CHANGED_TO_KNOWN
    return Signal.GATEWAY_MAC_CHANGED_TO_UNKNOWN


def poll_once(
    snapshot: NetworkSnapshot,
    scorer: SuspicionScorer,
    read_arp: ArpTableReader = read_arp_table,
) -> str | None:
    """Read ARP table once and feed any anomaly into the scorer.

    Returns the observed gateway MAC if it diverges from TOFU, else None.

    Example:
        observed = poll_once(snapshot, scorer)
        if observed:
            print(f"Gateway MAC diverged: {observed}")
    """
    entries = read_arp()
    arp_map = {e.ip: e.mac for e in entries}

    observed_mac = arp_map.get(snapshot.gateway_ip)
    if observed_mac is None:
        # gateway not in ARP table yet — no signal, not an attack indicator
        return None

    if observed_mac == snapshot.gateway_mac:
        return None

    signal = _classify_mac_change(observed_mac, snapshot)
    scorer.record(signal)
    return observed_mac


def run_poll_loop(
    snapshot: NetworkSnapshot,
    scorer: SuspicionScorer,
    on_score_change: Callable[[int, str | None], None],
    interval_seconds: float = 5.0,
    read_arp: ArpTableReader = read_arp_table,
) -> None:
    """Poll /proc/net/arp every interval_seconds and notify on score change.

    on_score_change(current_score, observed_mac_or_none) is called after every poll
    where observed_mac is not None (i.e. a divergence was detected).

    Runs indefinitely — caller is responsible for running in a thread/process.
    """
    while True:
        observed = poll_once(snapshot=snapshot, scorer=scorer, read_arp=read_arp)
        if observed is not None:
            on_score_change(scorer.current_score(), observed)
        time.sleep(interval_seconds)
