"""Runtime configuration for arp-detector.

Two deployment environments are supported:

  VIRTUAL LAB   — 3 VMs connected via an emulated Cisco C7200 router.
                  No Wi-Fi: interface is ens33 (Ethernet).
                  Network identity uses (gateway_ip, gateway_mac) instead of BSSID.

  PHYSICAL LAB  — 3 physical machines on real Wi-Fi.
                  Interface is a real 802.11 adapter.
                  Network identity uses BSSID (MAC of the access point).

Set ENVIRONMENT to select behaviour. All other fields can be overridden
per-deployment without touching detection logic.
"""
from __future__ import annotations

from enum import Enum


class Environment(Enum):
    VIRTUAL_LAB = "virtual_lab"
    PHYSICAL_LAB = "physical_lab"


# ── Active environment ────────────────────────────────────────────────────────
ENVIRONMENT: Environment = Environment.VIRTUAL_LAB

# ── Network interface ─────────────────────────────────────────────────────────
# Virtual lab: ens33 (VMware/VirtualBox Ethernet, no 802.11 support)
# Physical lab: wlan0 or equivalent Wi-Fi adapter
INTERFACE: str = "ens33"

# ── Scorer thresholds ─────────────────────────────────────────────────────────
SCORE_LISTENER_THRESHOLD: int = 30   # activates Layer 2
SCORE_ALERT_THRESHOLD: int = 70      # activates Layer 3 + emits alert
SCORE_WINDOW_SECONDS: float = 30.0   # sliding window duration

# ── Calibration ───────────────────────────────────────────────────────────────
CALIBRATION_SECONDS: float = 60.0    # observation period before scorer is sensitised
CALIBRATION_MULTIPLIER: float = 1.4  # threshold multiplier during calibration

# ── Layer 1 poll ─────────────────────────────────────────────────────────────
POLL_INTERVAL_SECONDS: float = 5.0

# ── Network identity strategy ─────────────────────────────────────────────────
# VIRTUAL_LAB  → identity key = (gateway_ip, gateway_mac)  — no BSSID available
# PHYSICAL_LAB → identity key = bssid
#
# This is the only place the two environments diverge in detection logic.
# The rest of the codebase is environment-agnostic.
USE_BSSID_AS_NETWORK_ID: bool = ENVIRONMENT == Environment.PHYSICAL_LAB
