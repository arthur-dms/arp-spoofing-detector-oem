"""Tests for inspection/ttl_monitor.py — TTL baseline logic."""
from __future__ import annotations

from arp_detector.inspection.ttl_monitor import TtlBaseline


def test_baseline_not_ready_before_five_samples() -> None:
    b = TtlBaseline(gateway_ip="10.0.0.1")
    for _ in range(4):
        b.record_sample(64)
    assert not b.is_ready()


def test_baseline_ready_after_five_samples() -> None:
    b = TtlBaseline(gateway_ip="10.0.0.1")
    for _ in range(5):
        b.record_sample(64)
    assert b.is_ready()
    assert b.reference_ttl == 64


def test_baseline_uses_median_not_mean() -> None:
    b = TtlBaseline(gateway_ip="10.0.0.1")
    for ttl in [64, 64, 64, 128, 128]:
        b.record_sample(ttl)
    # median of [64,64,64,128,128] = 64
    assert b.reference_ttl == 64


def test_anomalous_ttl_outside_tolerance() -> None:
    b = TtlBaseline(gateway_ip="10.0.0.1")
    for _ in range(5):
        b.record_sample(64)
    assert b.is_anomalous(128)   # differs by 64 — attacker machine


def test_normal_ttl_within_tolerance() -> None:
    b = TtlBaseline(gateway_ip="10.0.0.1")
    for _ in range(5):
        b.record_sample(64)
    assert not b.is_anomalous(62)  # within ±5 tolerance


def test_anomaly_not_raised_before_baseline_ready() -> None:
    b = TtlBaseline(gateway_ip="10.0.0.1")
    assert not b.is_anomalous(1)
