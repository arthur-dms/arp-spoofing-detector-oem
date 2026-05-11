"""Layer 3: active inspection — confirms or discards a suspected attack."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable

from arp_detector.inspection.arp_probe import probe_gateway
from arp_detector.inspection.ttl_monitor import TtlMonitor
from arp_detector.tofu.snapshot import NetworkSnapshot


class Verdict(Enum):
    ATTACK_CONFIRMED = "attack_confirmed"
    ATTACK_DISCARDED = "attack_discarded"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class InspectionResult:
    verdict: Verdict
    gateway_probe_responded: bool | None  # None = not attempted
    ttl_anomalous: bool | None            # None = insufficient data
    observed_mac: str


# Injectable probe function for testing
ProbeGatewayFn = Callable[[str, str, str, str, str, float], bool]


def inspect(
    interface: str,
    src_mac: str,
    src_ip: str,
    observed_mac: str,
    snapshot: NetworkSnapshot,
    ttl_monitor: TtlMonitor,
    probe_fn: ProbeGatewayFn = probe_gateway,
    probe_timeout: float = 2.0,
) -> InspectionResult:
    """Run Layer 3 inspection and return a verdict.

    Logic:
      - If the original gateway responds to a unicast probe → ATTACK_DISCARDED
        (legitimate gateway is alive; MAC change may be transient)
      - If TTL is anomalous AND probe silent → ATTACK_CONFIRMED
      - Otherwise → INCONCLUSIVE (alert was already emitted at score ≥ 70;
        inconclusive means we cannot add further evidence either way)

    Silence on the probe is never treated as confirmation — see README.

    Example:
        result = inspect('ens33', src_mac, src_ip, observed_mac, snapshot, ttl_monitor)
    """
    probe_responded = probe_fn(
        interface, src_mac, src_ip,
        snapshot.gateway_mac, snapshot.gateway_ip,
        probe_timeout,
    )

    if probe_responded:
        return InspectionResult(
            verdict=Verdict.ATTACK_DISCARDED,
            gateway_probe_responded=True,
            ttl_anomalous=None,
            observed_mac=observed_mac,
        )

    ttl_anomalous = ttl_monitor.is_ttl_anomalous()

    verdict = (
        Verdict.ATTACK_CONFIRMED
        if ttl_anomalous is True
        else Verdict.INCONCLUSIVE
    )

    return InspectionResult(
        verdict=verdict,
        gateway_probe_responded=False,
        ttl_anomalous=ttl_anomalous,
        observed_mac=observed_mac,
    )
