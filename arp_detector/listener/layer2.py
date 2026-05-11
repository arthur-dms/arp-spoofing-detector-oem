"""Layer 2: ARP packet listener. Active when suspicion score > 30."""
from __future__ import annotations

import socket
import threading
from typing import Callable

from arp_detector.listener.arp_packet import ArpPacket, parse_arp_frame
from arp_detector.listener.rate_tracker import ReplyRateTracker
from arp_detector.listener.raw_socket import open_arp_socket
from arp_detector.scorer.window import Signal, SuspicionScorer
from arp_detector.tofu.snapshot import NetworkSnapshot

# Callable injected for testability — receives each parsed ARP packet
PacketHandler = Callable[[ArpPacket], None]


def _detect_signals(
    pkt: ArpPacket,
    snapshot: NetworkSnapshot,
    scorer: SuspicionScorer,
    rate_tracker: ReplyRateTracker,
) -> None:
    """Evaluate one ARP packet against the snapshot and feed signals into scorer."""
    gateway_ip = snapshot.gateway_ip

    # Signal: gratuitous ARP claiming to be the gateway
    if pkt.is_gratuitous() and pkt.sender_ip == gateway_ip:
        if pkt.sender_mac != snapshot.gateway_mac:
            scorer.record(Signal.GARP_UNSOLICITED)

    # Signal: ARP Reply rate spike for the gateway IP
    if pkt.is_reply and pkt.sender_ip == gateway_ip:
        rate_tracker.record(gateway_ip)
        if rate_tracker.is_above_threshold(gateway_ip):
            scorer.record(Signal.ARP_REPLY_RATE_HIGH)

    # Signal: gateway IP appearing with a different MAC in any ARP packet
    if pkt.sender_ip == gateway_ip and pkt.sender_mac != snapshot.gateway_mac:
        observed_in_tofu = pkt.sender_mac in snapshot.arp_map.values()
        signal = (
            Signal.GATEWAY_MAC_CHANGED_TO_KNOWN
            if observed_in_tofu
            else Signal.GATEWAY_MAC_CHANGED_TO_UNKNOWN
        )
        scorer.record(signal)

    # Signal: duplicate MAC — same MAC claiming multiple IPs including gateway
    if (
        pkt.sender_mac == snapshot.gateway_mac
        and pkt.sender_ip != gateway_ip
    ):
        scorer.record(Signal.GATEWAY_IP_DUPLICATE_MAC)


class Layer2Listener:
    """Manages the ARP listener lifecycle: start, stop, and signal detection.

    Runs in a background thread. Stops cleanly when stop() is called.

    Example:
        listener = Layer2Listener('ens33', snapshot, scorer, rate_tracker)
        listener.start()
        # ... later ...
        listener.stop()
    """

    def __init__(
        self,
        interface: str,
        snapshot: NetworkSnapshot,
        scorer: SuspicionScorer,
        rate_tracker: ReplyRateTracker,
        # injectable socket factory for testing
        socket_factory: Callable[..., object] = open_arp_socket,
    ) -> None:
        self._interface = interface
        self._snapshot = snapshot
        self._scorer = scorer
        self._rate_tracker = rate_tracker
        self._socket_factory = socket_factory
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3.0)

    def _run(self) -> None:
        with self._socket_factory(self._interface) as sock:
            while not self._stop_event.is_set():
                try:
                    raw = sock.recv(65535)
                except socket.timeout:
                    continue
                pkt = parse_arp_frame(raw)
                if pkt is not None:
                    _detect_signals(pkt, self._snapshot, self._scorer, self._rate_tracker)
