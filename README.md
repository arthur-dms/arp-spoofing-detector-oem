# ARP Detector

Python PoC for detecting classic ARP poisoning on Wi-Fi networks. Intended for security researchers to evaluate the detection logic before a production OEM implementation on Android.

**Goal:** detect, measure, and alert — not neutralize the attack.

---

## Deployment Environments

This PoC is validated across two sequential environments. Detection logic is identical in both; only network identity and interface differ.

### Environment 1 — Virtual Lab (current)

| Property | Value |
|---|---|
| Machines | 3 VMs: victim (Linux Mint), attacker (Kali), destination (Linux Mint) |
| Network | Two LANs separated by a Cisco C7200 router |
| Victim LAN | victim + attacker on the same virtual switch |
| Victim interface | `ens33` (VMware/VirtualBox Ethernet — **no 802.11 support**) |
| Gateway IP | `10.0.0.1` (C7200 LAN-facing interface) |
| Victim IP | `10.0.0.4` |
| Attack tool | `ettercap` from the Kali VM |

**Critical difference from production:** `ens33` is an emulated Ethernet interface. There is no BSSID. Network identity in this environment is derived from the pair `(gateway_ip, gateway_mac)` instead of BSSID. This is the **only** place detection logic diverges from the Wi-Fi target.

`iw` and BSSID-related calls are not available in this environment and will fail if invoked. The `config.py` flag `USE_BSSID_AS_NETWORK_ID = False` disables all BSSID paths.

### Environment 2 — Physical Lab (next)

| Property | Value |
|---|---|
| Machines | 3 physical devices on real Wi-Fi |
| Network identity | BSSID (MAC of the access point) |
| Interface | Real 802.11 adapter (e.g. `wlan0`) |

Set `ENVIRONMENT = Environment.PHYSICAL_LAB` and `INTERFACE = "wlan0"` (or equivalent) in `config.py` before running in this environment.

---

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Required permissions (on the victim machine):**

The detector needs `CAP_NET_RAW` to open `AF_PACKET` sockets. Verify before running:

```bash
# Must print "AF_PACKET OK" — if it raises PermissionError, run with sudo
python3 -c "import socket; s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0); print('AF_PACKET OK'); s.close()"

# Confirm gateway is visible in routing table
ip route show default

# Confirm ARP table has gateway entry
cat /proc/net/arp
```

Run with root or `CAP_NET_RAW`:

```bash
sudo .venv/bin/python -m arp_detector             # normal mode
sudo .venv/bin/python -m arp_detector --dry-run   # observe only
```

### Dry-run mode

`--dry-run` runs the full detection pipeline — TOFU, calibration, Layer 1 poll, scorer — but suppresses all actions that have side effects:

| Component | Normal | Dry-run |
|---|---|---|
| Layer 1 poll (`/proc/net/arp`) | active | active |
| Scorer | active | active |
| Layer 2 AF_PACKET socket | opened | suppressed |
| Layer 3 ARP probe / TTL capture | executed | suppressed |
| JSON alert (stdout) | emitted | suppressed |
| Score and signal lines (stderr) | emitted | emitted |

Use it to verify that TOFU resolves the correct gateway and that the scorer reacts as expected on a clean network before running live against an attacker.

```
[TOFU]         Network 10.0.0.1/aa:bb:cc:dd:ee:ff — gateway 10.0.0.1 (aa:bb:cc:dd:ee:ff)
[CALIBRATION] [DRY-RUN] Observing baseline for 60s ...
[SCORE]        [DRY-RUN] score=60 observed_mac=11:22:33:44:55:66 signals=[GATEWAY_MAC_CHANGED_TO_KNOWN]
[DRY-RUN]      Layer 2 would activate (score=60) — AF_PACKET socket suppressed.
[DRY-RUN]      Layer 3 active (score=100)
[DRY-RUN]      Alert suppressed — peak_score=100 time_to_trigger=5200ms
```

### Daemon lifecycle

```
[TOFU]        Network 10.0.0.1/aa:bb:cc:dd:ee:ff — gateway 10.0.0.1 (aa:bb:cc:dd:ee:ff)
[CALIBRATION] Observing baseline for 60s (thresholds: listener=42, alert=98)
[CALIBRATION] Complete — normal thresholds active.
[INFO]        Layer 1 active — polling every 5.0s
[INFO]        Layer 2 active (score=60)
[INFO]        Layer 3 active (score=100)
[ALERT]       Possible ARP poisoning detected on network 10.0.0.1/aa:bb:cc:dd:ee:ff
              Gateway MAC changed from aa:bb:cc:dd:ee:ff to 11:22:33:44:55:66
              This network may be compromised.
```

JSON log is written to stdout; human-readable status lines go to stderr. To separate them:

```bash
sudo .venv/bin/python -m arp_detector > attacks.json
```

---

## Threat Model

Scope is limited to **classic ARP poisoning**: an attacker already present on the network poisons the victim's ARP cache to position themselves as MITM between the victim and the gateway.

Reference tools: `ettercap`, `bettercap`. The modeled adversary ranges from standard use of these tools to a sophisticated adversary capable of acting gradually and filtering verification packets.

**Out of scope (v1):**
- **Evil Twin** — rogue AP with the same SSID. Detectable by BSSID change on reconnection, but requires separate logic.
- **Rogue DHCP** — fake gateway announced via DHCP before the legitimate server responds. The ARP cache never diverges from TOFU, making it undetectable by the current approach.

---

## Detection Logic

### Trust On First Use (TOFU)

On first contact with a network, the system records a full ARP table snapshot as its trusted ground truth.

**Network identity:**
- Physical lab: **BSSID** (access point MAC — not SSID, which is trivially spoofable)
- Virtual lab: **`(gateway_ip, gateway_mac)`** pair — no BSSID available on Ethernet

**Known limitation:** if the attack is already active at TOFU time, the corrupted state is registered as ground truth. Alternative validation strategies (multiple reads before fixing the snapshot) were evaluated and discarded — a consistent attacker appears stably across reads, making oscillation-based detection ineffective.

**Return to known network:** the system validates the current gateway MAC against the recorded one. On divergence, it sends a unicast ARP probe to the original MAC. No confirmatory response → new TOFU cycle.

### Suspicion Scorer

Rather than binary triggers, each observable signal contributes a numeric weight to a cumulative score with a **30-second sliding window**. The score decays naturally as events leave the window — never manually reset.

| Signal | Weight | Rationale |
|---|---|---|
| Gateway MAC changed to a MAC already in the ARP table | 60 | Classic ettercap signature: attacker was already on the network |
| Gateway MAC changed to an unknown MAC | 30 | May be legitimate (router replacement) — lower certainty |
| Unsolicited GARP for gateway IP | 40 | Active poisoning tool caught in the act |
| ARP Reply rate for gateway IP above threshold | 30 | Continuous re-poisoning to keep cache corrupted |
| RTT increased ≥3× in the same window as a MAC change | 20 | Traffic passing through an extra hop — correlation only |
| Gateway IP mapped to 2 different MACs simultaneously | 25 | Inconsistent state in the local ARP table |

**RTT alone never triggers any action** — on Wi-Fi, natural jitter, channel contention, and roaming cause legitimate latency spikes.

### Three-Layer Architecture

Layers are activated progressively by the score, balancing resource consumption against detection granularity.

```
Score 0–30   →  Layer 1: passive poll every 5s (reads /proc/net/arp)
Score 30–70  →  Layer 2: ARP listener via AF_PACKET with BPF filter
Score ≥ 70   →  Layer 3: active inspection + alert emitted
```

**Layer 1 — Light poll (always active)**
Reads `/proc/net/arp` every 5 seconds without opening a raw socket. Primary defense against gradual and patient adversaries who keep their poisoning rate below event-based detection thresholds.

**Layer 2 — ARP listener**
Opens an `AF_PACKET` socket with a BPF filter restricted to ARP packets. ARP volume on normal networks is low (dozens per minute), so the battery cost is acceptable. Detects GARPs in real time, rate spikes, and MAC duplication. Deactivates when the score stays below 30 for 60 consecutive seconds.

**Layer 3 — Active inspection**
Activated when score ≥ 70. Sends a unicast ARP probe to the original gateway MAC and compares the TTL of received IP packets against the TOFU baseline. Remains active while the score stays elevated.

### Calibration Period

For the first 60 seconds after TOFU, thresholds are multiplied by 1.4 (Layer 2 activation at 42, alert at 98). This allows the system to observe the baseline rate of legitimate GARPs and ARPs on the network before sensitising the scorer.

---

## Known Limitations and Open Discussion

### ARP Probe Silence Is Inconclusive

The absence of a response from the legitimate gateway to a unicast ARP probe **does not confirm an attack**. Three reasons:

1. Routers may ignore unicast ARP by internal security policy.
2. A sophisticated adversary can selectively filter packets directed at the original gateway MAC, blocking verification.
3. In mesh networks or multi-AP setups, Layer 2 transitions may introduce temporary ambiguity.

The probe therefore functions only as **positive reinforcement**: a response from the original MAC increases confidence that no attack is occurring; silence does not change the score.

### Wi-Fi Roaming Does Not Affect the Gateway MAC (L3)

Technical research confirmed that across all relevant architectures — bridge mode with repeaters, mesh networks (Google Nest, Eero, TP-Link Deco), and 802.11r Fast BSS Transition — the gateway MAC at Layer 3 remains fixed during roaming. What changes is the BSSID (Layer 2). Therefore, a gateway MAC change is a signal with **high specificity** and a low roaming-induced false positive rate.

**Documented exception:** Proxy ARP enabled on enterprise APs. In this configuration, the AP responds to ARP requests on behalf of the gateway using its own MAC, which appears to the detector as a legitimate gateway MAC change. Rare on home networks; common on managed enterprise networks.

### 5-Second Blind Window

The Layer 1 poll creates a window of up to 5 seconds where a poisoning event may go undetected. Tools like ettercap re-poison continuously (typically every 1–2 seconds), so the next poll captures the corrupted state. Against adversaries that poison once and stop, the blind window is a relevant limitation.

### TOFU Under a Pre-Existing Attack

If the attack is already active at the moment of first connection, the corrupted state is registered as ground truth and the detector will not emit alerts. This is a fundamental limitation of the TOFU model, explicitly accepted in this PoC.

### Virtual Lab: No BSSID

In the virtual lab, network identity is `(gateway_ip, gateway_mac)` instead of BSSID. This means a network cannot be distinguished from another network that happens to use the same gateway IP and MAC — acceptable for a controlled lab, not for production.

---

## Running Tests

```bash
source .venv/bin/activate
pytest           # full suite
pytest tests/test_layer3.py -v   # single module
```

All tests are fully offline — no raw sockets, no network access. External I/O is replaced by named fake classes and injected callables.

## Configuration

All environment-specific settings live in `arp_detector/config.py`. No other file needs to change between environments.

| Setting | Virtual Lab | Physical Lab |
|---|---|---|
| `ENVIRONMENT` | `VIRTUAL_LAB` | `PHYSICAL_LAB` |
| `INTERFACE` | `ens33` | `wlan0` (or equivalent) |
| `USE_BSSID_AS_NETWORK_ID` | `False` (auto) | `True` (auto) |

---

## Metrics

For each detection or discard event:

| Field | Description |
|---|---|
| `time_to_trigger_ms` | From the first signal feeding the scorer to score crossing 70 |
| `time_to_confirm_ms` | From score crossing 70 to Layer 3 confirmation or discard |
| `signals` | Signals that contributed to the score, with individual weights |
| `peak_score` | Maximum score reached during the event |
| `bssid` | Network identity (BSSID or `gateway_ip/gateway_mac` depending on environment) |
| `gateway_mac_tofu` | Trusted MAC recorded at TOFU time |
| `gateway_mac_observed` | MAC observed during the event |

---

## Output

**Structured log (JSON) → stdout:**
```json
{
  "timestamp": "2026-05-08T21:00:00Z",
  "event_type": "attack_confirmed",
  "bssid": "10.0.0.1/aa:bb:cc:dd:ee:ff",
  "peak_score": 100,
  "time_to_trigger_ms": 5200,
  "time_to_confirm_ms": 2140,
  "gateway_mac_tofu": "aa:bb:cc:dd:ee:ff",
  "gateway_mac_observed": "11:22:33:44:55:66",
  "signals": [
    {"name": "gateway_mac_changed_to_known", "weight": 60},
    {"name": "garp_unsolicited", "weight": 40}
  ]
}
```

Possible `event_type` values: `attack_confirmed`, `attack_discarded`, `inconclusive`.

**User-facing alert (CLI) → stderr:**
```
[ALERT] Possible ARP poisoning detected on network 10.0.0.1/aa:bb:cc:dd:ee:ff
        Gateway MAC changed from aa:bb:cc:dd:ee:ff to 11:22:33:44:55:66
        This network may be compromised.
```
