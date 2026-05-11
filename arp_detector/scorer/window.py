"""Suspicion scorer: cumulative score with a sliding time window."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum


class Signal(Enum):
    GATEWAY_MAC_CHANGED_TO_KNOWN = 60
    GATEWAY_MAC_CHANGED_TO_UNKNOWN = 30
    GARP_UNSOLICITED = 40
    ARP_REPLY_RATE_HIGH = 30
    RTT_SPIKE_WITH_MAC_CHANGE = 20
    GATEWAY_IP_DUPLICATE_MAC = 25


@dataclass
class ScoredEvent:
    signal: Signal
    recorded_at: float = field(default_factory=time.monotonic)


class SuspicionScorer:
    """Sliding-window suspicion scorer.

    Accumulates signal weights over a configurable window. Events older
    than window_seconds are ignored when computing the current score.

    Example:
        scorer = SuspicionScorer(window_seconds=30)
        scorer.record(Signal.GATEWAY_MAC_CHANGED_TO_KNOWN)
        scorer.current_score()  # -> 60
    """

    def __init__(self, window_seconds: float = 30.0) -> None:
        self._window = window_seconds
        self._events: list[ScoredEvent] = []

    def record(self, signal: Signal) -> None:
        self._events.append(ScoredEvent(signal=signal))

    def current_score(self) -> int:
        cutoff = time.monotonic() - self._window
        active = [e for e in self._events if e.recorded_at >= cutoff]
        self._events = active
        return sum(e.signal.value for e in active)

    def active_signals(self) -> list[Signal]:
        self.current_score()  # triggers pruning
        return [e.signal for e in self._events]
