"""Sliding-window rate tracker for ARP Reply events per sender IP."""
from __future__ import annotations

import time
from collections import deque


class ReplyRateTracker:
    """Count ARP Replies from a specific IP within a sliding time window.

    Example:
        tracker = ReplyRateTracker(window_seconds=10, threshold=5)
        tracker.record('192.168.1.1')
        tracker.is_above_threshold('192.168.1.1')  # -> False (only 1 event)
    """

    def __init__(self, window_seconds: float = 10.0, threshold: int = 10) -> None:
        self._window = window_seconds
        self._threshold = threshold
        # ip -> deque of monotonic timestamps
        self._buckets: dict[str, deque[float]] = {}

    def record(self, sender_ip: str) -> None:
        bucket = self._buckets.setdefault(sender_ip, deque())
        bucket.append(time.monotonic())

    def is_above_threshold(self, sender_ip: str) -> bool:
        bucket = self._buckets.get(sender_ip)
        if bucket is None:
            return False
        cutoff = time.monotonic() - self._window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return len(bucket) > self._threshold
