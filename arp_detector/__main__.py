"""ARP Detector daemon entry point.

Orchestrates the three-layer detection pipeline:
  Layer 1 — always active, light poll every 5s
  Layer 2 — activated when score > 30
  Layer 3 — activated when score >= 70, emits alert

Usage:
  sudo python -m arp_detector              # normal mode
  sudo python -m arp_detector --dry-run   # observe only, no alerts or Layer 2/3 sockets
"""
from __future__ import annotations

import argparse
import logging
import signal
import socket
import subprocess
import sys
import threading
import time

from arp_detector import config
from arp_detector.alert.output import emit_alert
from arp_detector.inspection.layer3 import Verdict, inspect
from arp_detector.inspection.ttl_monitor import TtlMonitor
from arp_detector.listener.layer2 import Layer2Listener
from arp_detector.listener.rate_tracker import ReplyRateTracker
from arp_detector.metrics.event import DetectionMetrics
from arp_detector.network.arp_table import read_arp_table, read_default_gateway_ip
from arp_detector.network.wifi import resolve_network_id
from arp_detector.poll.layer1 import poll_once
from arp_detector.scorer.window import SuspicionScorer
from arp_detector.tofu.snapshot import InMemorySnapshotStore, NetworkSnapshot, build_snapshot


def _get_src_mac(interface: str) -> str:
    """Read the MAC address of our own interface from /sys/class/net."""
    path = f"/sys/class/net/{interface}/address"
    try:
        return open(path).read().strip()
    except OSError as exc:
        raise RuntimeError(
            f"Cannot read MAC for interface '{interface}': {exc}"
        ) from exc


def _get_src_ip() -> str:
    """Derive our own routable IP via a connectionless UDP socket."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]


def _build_tofu(interface: str, store: InMemorySnapshotStore) -> NetworkSnapshot:
    """Discover network state and fix the TOFU snapshot."""
    gateway_ip = read_default_gateway_ip()
    entries = read_arp_table()

    # Gateway may not be in ARP table yet — trigger resolution via ping
    if not any(e.ip == gateway_ip for e in entries):
        subprocess.run(
            ["ping", "-c", "1", "-W", "1", gateway_ip],
            capture_output=True,
        )
        entries = read_arp_table()

    gateway_mac = next(e.mac for e in entries if e.ip == gateway_ip)
    snapshot = build_snapshot(
        bssid=resolve_network_id(
            interface=interface,
            gateway_ip=gateway_ip,
            gateway_mac=gateway_mac,
            use_bssid=config.USE_BSSID_AS_NETWORK_ID,
        ),
        gateway_ip=gateway_ip,
        arp_entries=entries,
    )
    store.save(snapshot)
    print(
        f"[TOFU] Network {snapshot.bssid} — "
        f"gateway {snapshot.gateway_ip} ({snapshot.gateway_mac})",
        file=sys.stderr,
    )
    return snapshot


def _run_layer3(
    interface: str,
    src_mac: str,
    src_ip: str,
    observed_mac: str,
    snapshot: NetworkSnapshot,
    metrics: DetectionMetrics,
    dry_run: bool,
) -> None:
    """Run Layer 3 inspection (executes in a dedicated thread)."""
    if dry_run:
        metrics.mark_confirmed()
        print(
            f"[DRY-RUN] Layer 3 would inspect: "
            f"probe {snapshot.gateway_mac} @ {snapshot.gateway_ip}, "
            f"then compare TTL baseline.",
            file=sys.stderr,
        )
        print(
            f"[DRY-RUN] Alert suppressed — "
            f"peak_score={metrics.peak_score} "
            f"time_to_trigger={metrics.time_to_trigger_ms:.0f}ms",
            file=sys.stderr,
        )
        return

    ttl_monitor = TtlMonitor(interface=interface, gateway_ip=snapshot.gateway_ip)
    ttl_monitor.build_baseline(sample_count=5, timeout=10.0)

    result = inspect(
        interface=interface,
        src_mac=src_mac,
        src_ip=src_ip,
        observed_mac=observed_mac,
        snapshot=snapshot,
        ttl_monitor=ttl_monitor,
    )
    metrics.mark_confirmed()
    emit_alert(metrics, event_type=result.verdict.value)

    status = {
        Verdict.ATTACK_CONFIRMED: "[INFO] Attack confirmed — TTL anomaly detected, probe silent.",
        Verdict.ATTACK_DISCARDED: "[INFO] Attack discarded — original gateway responded to probe.",
        Verdict.INCONCLUSIVE:     "[INFO] Inconclusive — alert emitted, monitoring continues.",
    }
    print(status[result.verdict], file=sys.stderr)


def _run(interface: str, dry_run: bool) -> None:
    store = InMemorySnapshotStore()
    snapshot = _build_tofu(interface, store)

    src_mac = _get_src_mac(interface)
    src_ip = _get_src_ip()

    scorer = SuspicionScorer(window_seconds=config.SCORE_WINDOW_SECONDS)
    rate_tracker = ReplyRateTracker(window_seconds=10.0, threshold=10)

    layer2 = Layer2Listener(
        interface=interface,
        snapshot=snapshot,
        scorer=scorer,
        rate_tracker=rate_tracker,
    )

    calibrating = True
    calibration_end = time.monotonic() + config.CALIBRATION_SECONDS
    alert_threshold = int(config.SCORE_ALERT_THRESHOLD * config.CALIBRATION_MULTIPLIER)
    listener_threshold = int(config.SCORE_LISTENER_THRESHOLD * config.CALIBRATION_MULTIPLIER)

    mode_label = " [DRY-RUN]" if dry_run else ""
    print(
        f"[CALIBRATION]{mode_label} Observing baseline for "
        f"{int(config.CALIBRATION_SECONDS)}s "
        f"(thresholds: listener={listener_threshold}, alert={alert_threshold})",
        file=sys.stderr,
    )
    print(
        f"[INFO]{mode_label} Layer 1 active — polling every "
        f"{config.POLL_INTERVAL_SECONDS}s",
        file=sys.stderr,
    )

    layer2_active = False
    layer3_active = False
    layer3_thread: threading.Thread | None = None
    first_signal_at: float | None = None

    while True:
        if calibrating and time.monotonic() >= calibration_end:
            calibrating = False
            alert_threshold = config.SCORE_ALERT_THRESHOLD
            listener_threshold = config.SCORE_LISTENER_THRESHOLD
            print(f"[CALIBRATION]{mode_label} Complete — normal thresholds active.",
                  file=sys.stderr)

        observed_mac = poll_once(snapshot=snapshot, scorer=scorer)

        if observed_mac is not None and first_signal_at is None:
            first_signal_at = time.monotonic()

        score = scorer.current_score()

        if observed_mac is not None:
            print(
                f"[SCORE]{mode_label} score={score} "
                f"observed_mac={observed_mac} "
                f"signals={[s.name for s in scorer.active_signals()]}",
                file=sys.stderr,
            )

        # Layer 2 lifecycle
        if score > listener_threshold and not layer2_active:
            if dry_run:
                print(
                    f"[DRY-RUN] Layer 2 would activate (score={score}) — "
                    "AF_PACKET socket suppressed.",
                    file=sys.stderr,
                )
            else:
                layer2.start()
            layer2_active = True
            if not dry_run:
                print(f"[INFO] Layer 2 active (score={score})", file=sys.stderr)

        elif score <= config.SCORE_LISTENER_THRESHOLD and layer2_active:
            if not dry_run:
                layer2.stop()
                print("[INFO] Layer 2 deactivated — score decayed.", file=sys.stderr)
            else:
                print("[DRY-RUN] Layer 2 would deactivate — score decayed.",
                      file=sys.stderr)
            layer2_active = False
            first_signal_at = None

        # Layer 3 lifecycle
        if score >= alert_threshold and not layer3_active:
            if layer3_thread is None or not layer3_thread.is_alive():
                metrics = DetectionMetrics(
                    bssid=snapshot.bssid,
                    gateway_mac_tofu=snapshot.gateway_mac,
                    gateway_mac_observed=observed_mac or "unknown",
                    peak_score=score,
                    signals=scorer.active_signals(),
                    _first_signal_at=first_signal_at or time.monotonic(),
                )
                metrics.mark_triggered()
                layer3_active = True
                layer3_thread = threading.Thread(
                    target=_run_layer3,
                    args=(interface, src_mac, src_ip,
                          observed_mac or "unknown",
                          snapshot, metrics, dry_run),
                    daemon=True,
                )
                layer3_thread.start()
                label = "[DRY-RUN]" if dry_run else "[INFO]"
                print(f"{label} Layer 3 active (score={score})", file=sys.stderr)

        if layer3_active and layer3_thread and not layer3_thread.is_alive():
            layer3_active = False
            layer3_thread = None

        time.sleep(config.POLL_INTERVAL_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.WARNING)

    parser = argparse.ArgumentParser(
        prog="arp_detector",
        description="ARP poisoning detector — runs as a continuous daemon.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Observe and score without opening Layer 2/3 sockets or emitting alerts. "
            "Useful for validating TOFU and scorer behaviour on a clean network."
        ),
    )
    args = parser.parse_args()

    def _handle_signal(sig: int, _frame: object) -> None:
        print("\n[INFO] Shutting down.", file=sys.stderr)
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    try:
        _run(config.INTERFACE, dry_run=args.dry_run)
    except PermissionError:
        print(
            "[ERROR] Permission denied. Run with sudo or CAP_NET_RAW.",
            file=sys.stderr,
        )
        sys.exit(1)
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
