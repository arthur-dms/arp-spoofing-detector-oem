# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Python PoC for detecting classic ARP poisoning on Wi-Fi networks. Intended to validate the detection logic before a production OEM implementation on Android. The goal is to detect, measure, and alert — not to neutralize the attack.

## Commands

```bash
# Install dependencies
pip install -r requirements.txt

# Run the detector (requires CAP_NET_RAW or root)
sudo python -m arp_detector

# Run in dry-run mode — no sockets opened, no alerts emitted
sudo python -m arp_detector --dry-run

# Run all tests
pytest

# Run a single test
pytest tests/test_layer1.py::test_poll_once_mac_changed_to_known_records_high_weight_signal

# Lint + type-check
ruff check . && mypy .

# Format
black .
```

## Architecture

The system operates in three progressive layers activated by the **suspicion scorer** — a cumulative score with a 30-second sliding window.

```
LAYER 1 — Light poll (always active)
├── Reads /proc/net/arp every 5 seconds
├── Compares gateway MAC against TOFU snapshot
├── No raw socket — negligible cost
└── Primary defense against gradual/patient adversaries

LAYER 2 — ARP listener (score > 30)
├── AF_PACKET socket with BPF filter restricted to ARP packets
├── Detects GARPs, anomalous Reply rate, MAC duplication
└── Deactivates when score stays below 30 for 60 consecutive seconds

LAYER 3 — Active inspection (score ≥ 70)
├── Unicast ARP probe to the original gateway MAC
├── TTL comparison of IP packets from the alleged gateway
├── Does not feed the score — only confirms or discards
└── Stays active while score ≥ 70
```

### Suspicion Scorer

Cumulative score that decays naturally as events leave the 30s window. Never manually reset.

| Signal | Weight |
|---|---|
| Gateway MAC changed to a MAC already present in the ARP table | 60 |
| Gateway MAC changed to an unknown MAC | 30 |
| Unsolicited GARP announcing the gateway IP | 40 |
| ARP Reply rate for gateway IP above threshold | 30 |
| RTT increased ≥3× in the same window as a MAC change | 20 |
| Gateway IP mapped to 2 different MACs simultaneously | 25 |

Thresholds: **> 30** activates Layer 2 · **≥ 70** activates Layer 3 + alert  
Initial 60s calibration period: thresholds × 1.4 (42 and 98).

### TOFU (Trust On First Use)

- Network identifier: **BSSID** (not SSID — trivially spoofable)
- On first contact with a network: full `/proc/net/arp` snapshot fixed as ground truth
- Return to known network: compares current gateway MAC with the recorded one; divergence + unanswered probe → new TOFU cycle
- State persisted in SQLite (production) / memory (this PoC)

## Deployment Environments

All environment-specific settings live in `arp_detector/config.py` — the only file that changes between environments.

| Setting | Virtual Lab | Physical Lab |
|---|---|---|
| `ENVIRONMENT` | `VIRTUAL_LAB` | `PHYSICAL_LAB` |
| `INTERFACE` | `ens33` (Ethernet, no 802.11) | `wlan0` or equivalent |
| `USE_BSSID_AS_NETWORK_ID` | `False` (auto) | `True` (auto) |

**Virtual lab topology:** 3 VMs — victim (Linux Mint, `ens33`, `10.0.0.4`), attacker (Kali), destination (Linux Mint) — connected via a Cisco C7200 router (`10.0.0.1`). Victim and attacker share a virtual switch. No BSSID: network identity = `"gateway_ip/gateway_mac"`.

**Physical lab:** 3 real machines on Wi-Fi. Network identity = BSSID.

## Module Structure

```
arp_detector/
  __main__.py   # Daemon entry point — orchestrates all three layers
  config.py     # Single source of truth for environment, interface, thresholds
  tofu/         # Initial snapshot, per-network-id persistence, return-visit logic
  poll/         # Layer 1: periodic /proc/net/arp reader
  listener/     # Layer 2: AF_PACKET + BPF filter, ARP parsers, rate tracker
  inspection/   # Layer 3: unicast ARP probe, TTL baseline + anomaly detection
  scorer/       # Suspicion scorer: sliding window, weights, thresholds
  alert/        # Dual output: structured JSON (stdout) + plain-text CLI (stderr)
  metrics/      # DetectionMetrics: time_to_trigger_ms, time_to_confirm_ms
  network/      # Thin wrappers: /proc/net/arp, /proc/net/route, wifi identity
tests/
```

## Daemon Orchestration (`__main__.py`)

The main loop runs in the foreground thread and drives layer transitions:

```
startup
  └── _build_tofu()         discover gateway, fix ARP snapshot
  └── calibration (60s)     thresholds × 1.4, scorer runs but gates are raised

poll loop (every 5s)
  └── poll_once()           Layer 1 — reads /proc/net/arp
      ├── score > 30  →  Layer2Listener.start()   (background thread)
      ├── score < 30  →  Layer2Listener.stop()    (thread joins within 3s)
      ├── score ≥ 70  →  _run_layer3()            (separate thread)
      │     ├── TtlMonitor.build_baseline()
      │     ├── inspect()  → Verdict
      │     ├── metrics.mark_confirmed()
      │     └── emit_alert()  →  JSON stdout + plain stderr
      └── layer3 thread done → gate resets, monitoring continues
```

**Dry-run flag** propagates from `main()` → `_run()` → `_run_layer3()`. In dry-run:
- Layer 1 poll and scorer run normally — all score lines printed to stderr.
- Layer 2 socket is never opened; activation is logged as `[DRY-RUN]`.
- Layer 3 thread runs but skips probe/TTL/`emit_alert`; prints timing metrics instead.

Key design decisions:
- Layer 3 runs in a thread so the 5s poll loop never blocks.
- `Layer2Listener` runs as a daemon thread — stopped explicitly when score decays.
- Score is never manually reset; it decays via the 30s sliding window.
- JSON goes to stdout; all `[INFO]`/`[ALERT]`/`[ERROR]` lines go to stderr — separable with `> attacks.json`.

## Code Style

- Functions: 4–20 lines. Split if longer.
- Files: under 500 lines. Split by responsibility.
- One thing per function, one responsibility per module (SRP).
- Names: specific and unique. Avoid `data`, `handler`, `Manager`. Prefer names that return <5 grep hits.
- Types: explicit. No `Any`, no bare `Dict`, no unannotated functions. Use `from __future__ import annotations`.
- No code duplication. Extract shared logic into a function/module.
- Early returns over nested ifs. Max 2 levels of indentation.
- Exception messages must include the offending value and expected shape.

## Comments

- Keep existing comments — they carry intent and provenance.
- Write WHY, not WHAT.
- Docstrings on public functions: intent + one usage example.
- Reference issue numbers / commit SHAs when a line exists because of a specific bug or upstream constraint.

## Tests

- Every new function gets a test. Bug fixes get a regression test.
- Mock external I/O (raw socket, `/proc/net/arp`, ping) with named fake classes, not inline stubs.
- Tests must be F.I.R.S.T: fast, independent, repeatable, self-validating, timely.

## Dependencies

- Inject dependencies through constructor/parameter, not global/import.
- Wrap third-party libs (subprocess, ctypes) behind a thin interface owned by this project. Note: scapy is intentionally absent — all ARP parsing uses stdlib struct only.

## Logging & Alerts

- **Internal log:** structured JSON with fields: `timestamp`, `bssid`, `event_type`, `peak_score`, `signals`, `time_to_trigger_ms`, `time_to_confirm_ms`, `gateway_mac_tofu`, `gateway_mac_observed`.
- **User-facing alert:** plain text to CLI — no JSON, no stack traces.
- `time_to_trigger_ms`: elapsed time from the first signal feeding the scorer to the moment score crosses 70.
- `time_to_confirm_ms`: elapsed time from score crossing 70 to Layer 3 confirmation or discard.

## Constraints

- No static ARP entries as a mitigation strategy — not applicable on Wi-Fi; out of scope for this PoC.
- Wi-Fi RTT varies naturally — never use RTT alone as a signal; only as correlation.
- Unicast ARP probe to the original MAC is a **positive reinforcement signal only** — silence is inconclusive (see README).
- This is a PoC: no Android-specific details, no native UI integration.
