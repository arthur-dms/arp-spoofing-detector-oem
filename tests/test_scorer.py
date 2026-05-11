"""Tests for scorer/window.py."""
from __future__ import annotations

import time

from arp_detector.scorer.window import Signal, SuspicionScorer


def test_single_signal_contributes_correct_weight() -> None:
    scorer = SuspicionScorer(window_seconds=30)
    scorer.record(Signal.GATEWAY_MAC_CHANGED_TO_KNOWN)
    assert scorer.current_score() == 60


def test_multiple_signals_accumulate() -> None:
    scorer = SuspicionScorer(window_seconds=30)
    scorer.record(Signal.GATEWAY_MAC_CHANGED_TO_KNOWN)
    scorer.record(Signal.GARP_UNSOLICITED)
    assert scorer.current_score() == 100


def test_expired_events_are_excluded() -> None:
    scorer = SuspicionScorer(window_seconds=0.05)  # 50ms window
    scorer.record(Signal.GATEWAY_MAC_CHANGED_TO_KNOWN)
    time.sleep(0.1)
    assert scorer.current_score() == 0


def test_active_signals_returns_only_live_events() -> None:
    scorer = SuspicionScorer(window_seconds=30)
    scorer.record(Signal.GARP_UNSOLICITED)
    assert Signal.GARP_UNSOLICITED in scorer.active_signals()


def test_score_never_goes_negative() -> None:
    scorer = SuspicionScorer(window_seconds=30)
    assert scorer.current_score() == 0
