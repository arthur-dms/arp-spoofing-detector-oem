"""Tests for listener/rate_tracker.py."""
from __future__ import annotations

import time

from arp_detector.listener.rate_tracker import ReplyRateTracker


def test_below_threshold_returns_false() -> None:
    tracker = ReplyRateTracker(window_seconds=10, threshold=5)
    for _ in range(3):
        tracker.record("10.0.0.1")
    assert not tracker.is_above_threshold("10.0.0.1")


def test_above_threshold_returns_true() -> None:
    tracker = ReplyRateTracker(window_seconds=10, threshold=3)
    for _ in range(5):
        tracker.record("10.0.0.1")
    assert tracker.is_above_threshold("10.0.0.1")


def test_expired_events_not_counted() -> None:
    tracker = ReplyRateTracker(window_seconds=0.05, threshold=3)
    for _ in range(5):
        tracker.record("10.0.0.1")
    time.sleep(0.1)
    assert not tracker.is_above_threshold("10.0.0.1")


def test_unknown_ip_returns_false() -> None:
    tracker = ReplyRateTracker(window_seconds=10, threshold=3)
    assert not tracker.is_above_threshold("10.0.0.99")


def test_different_ips_tracked_independently() -> None:
    tracker = ReplyRateTracker(window_seconds=10, threshold=3)
    for _ in range(5):
        tracker.record("10.0.0.1")
    assert tracker.is_above_threshold("10.0.0.1")
    assert not tracker.is_above_threshold("10.0.0.2")
