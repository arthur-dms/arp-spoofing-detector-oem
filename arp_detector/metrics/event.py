"""Detection event metrics: timing and contributing signals."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from arp_detector.scorer.window import Signal


@dataclass
class DetectionMetrics:
    bssid: str
    gateway_mac_tofu: str
    gateway_mac_observed: str
    peak_score: int
    signals: list[Signal]
    # both set via mark_triggered() / mark_confirmed()
    time_to_trigger_ms: float | None = None
    time_to_confirm_ms: float | None = None
    _first_signal_at: float = field(default_factory=time.monotonic, repr=False)
    _triggered_at: float | None = field(default=None, repr=False)

    def mark_triggered(self) -> None:
        """Call when score first crosses the alert threshold (≥ 70)."""
        self._triggered_at = time.monotonic()
        self.time_to_trigger_ms = (self._triggered_at - self._first_signal_at) * 1000

    def mark_confirmed(self) -> None:
        """Call when Layer 3 confirms or discards the attack."""
        if self._triggered_at is None:
            raise RuntimeError("mark_triggered() must be called before mark_confirmed()")
        self.time_to_confirm_ms = (time.monotonic() - self._triggered_at) * 1000

    def to_log_dict(self, event_type: str, timestamp: str) -> dict[str, object]:
        return {
            "timestamp": timestamp,
            "event_type": event_type,
            "bssid": self.bssid,
            "peak_score": self.peak_score,
            "time_to_trigger_ms": self.time_to_trigger_ms,
            "time_to_confirm_ms": self.time_to_confirm_ms,
            "gateway_mac_tofu": self.gateway_mac_tofu,
            "gateway_mac_observed": self.gateway_mac_observed,
            "signals": [{"name": s.name.lower(), "weight": s.value} for s in self.signals],
        }
