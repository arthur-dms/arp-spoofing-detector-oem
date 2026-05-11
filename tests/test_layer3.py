"""Tests for inspection/layer3.py — verdict logic."""
from __future__ import annotations

from unittest.mock import MagicMock

from arp_detector.inspection.layer3 import Verdict, inspect
from arp_detector.tofu.snapshot import NetworkSnapshot

BSSID       = "10.0.0.1/aa:bb:cc:dd:ee:ff"
GATEWAY_IP  = "10.0.0.1"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"
OBSERVED    = "11:22:33:44:55:66"
SRC_MAC     = "cc:dd:ee:ff:00:01"
SRC_IP      = "10.0.0.4"


def _snapshot() -> NetworkSnapshot:
    return NetworkSnapshot(
        bssid=BSSID,
        gateway_ip=GATEWAY_IP,
        gateway_mac=GATEWAY_MAC,
        arp_map={GATEWAY_IP: GATEWAY_MAC},
    )


def _ttl_monitor(anomalous: bool | None) -> MagicMock:
    m = MagicMock()
    m.is_ttl_anomalous.return_value = anomalous
    return m


def _probe(responds: bool):
    return lambda *_args, **_kwargs: responds


def test_probe_responds_yields_attack_discarded() -> None:
    result = inspect(
        "ens33", SRC_MAC, SRC_IP, OBSERVED, _snapshot(),
        _ttl_monitor(anomalous=True),
        probe_fn=_probe(True),
    )
    assert result.verdict == Verdict.ATTACK_DISCARDED
    assert result.gateway_probe_responded is True
    assert result.ttl_anomalous is None   # not checked when probe responds


def test_probe_silent_ttl_anomalous_yields_confirmed() -> None:
    result = inspect(
        "ens33", SRC_MAC, SRC_IP, OBSERVED, _snapshot(),
        _ttl_monitor(anomalous=True),
        probe_fn=_probe(False),
    )
    assert result.verdict == Verdict.ATTACK_CONFIRMED
    assert result.gateway_probe_responded is False
    assert result.ttl_anomalous is True


def test_probe_silent_ttl_normal_yields_inconclusive() -> None:
    result = inspect(
        "ens33", SRC_MAC, SRC_IP, OBSERVED, _snapshot(),
        _ttl_monitor(anomalous=False),
        probe_fn=_probe(False),
    )
    assert result.verdict == Verdict.INCONCLUSIVE


def test_probe_silent_ttl_none_yields_inconclusive() -> None:
    # TTL monitor has no data yet
    result = inspect(
        "ens33", SRC_MAC, SRC_IP, OBSERVED, _snapshot(),
        _ttl_monitor(anomalous=None),
        probe_fn=_probe(False),
    )
    assert result.verdict == Verdict.INCONCLUSIVE


def test_observed_mac_preserved_in_result() -> None:
    result = inspect(
        "ens33", SRC_MAC, SRC_IP, OBSERVED, _snapshot(),
        _ttl_monitor(anomalous=None),
        probe_fn=_probe(False),
    )
    assert result.observed_mac == OBSERVED
