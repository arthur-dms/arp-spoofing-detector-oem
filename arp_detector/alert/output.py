"""Dual output: structured JSON log + plain-text CLI alert."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

from arp_detector.metrics.event import DetectionMetrics


def emit_alert(metrics: DetectionMetrics, event_type: str = "attack_detected") -> None:
    """Write structured JSON to stdout and a plain warning to stderr.

    Example:
        emit_alert(metrics, event_type='attack_detected')
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    log_entry = metrics.to_log_dict(event_type=event_type, timestamp=timestamp)
    print(json.dumps(log_entry), flush=True)

    print(
        f"\n[ALERT] Possible ARP poisoning detected on network {metrics.bssid}\n"
        f"        Gateway MAC changed from {metrics.gateway_mac_tofu} "
        f"to {metrics.gateway_mac_observed}\n"
        f"        This network may be compromised.",
        file=sys.stderr,
        flush=True,
    )
