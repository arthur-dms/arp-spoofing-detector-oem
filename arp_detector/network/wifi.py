"""Network identity resolution — BSSID (physical) or gateway pair (virtual)."""
from __future__ import annotations

import re
import subprocess


def read_bssid(interface: str) -> str:
    """Return the BSSID of the currently associated AP on a real Wi-Fi interface.

    Uses `iw dev <interface> link` — only available on 802.11 interfaces.
    Raises RuntimeError if not associated or iw output is unexpected.

    Example: read_bssid('wlan0') -> 'aa:bb:cc:dd:ee:ff'
    """
    result = subprocess.run(
        ["iw", "dev", interface, "link"],
        capture_output=True,
        text=True,
    )
    match = re.search(r"Connected to ([0-9a-f:]{17})", result.stdout, re.IGNORECASE)
    if not match:
        raise RuntimeError(
            f"Could not read BSSID on interface '{interface}': "
            f"not associated or iw output unexpected. stdout={result.stdout!r}"
        )
    return match.group(1).lower()


def make_virtual_network_id(gateway_ip: str, gateway_mac: str) -> str:
    """Return a stable network identity string for environments without BSSID.

    Used in the virtual lab where the interface is Ethernet (e.g. ens33)
    and iw / 802.11 primitives are unavailable.

    Example: make_virtual_network_id('10.0.0.1', 'aa:bb:cc:dd:ee:ff')
             -> '10.0.0.1/aa:bb:cc:dd:ee:ff'
    """
    return f"{gateway_ip}/{gateway_mac}"


def resolve_network_id(
    interface: str,
    gateway_ip: str,
    gateway_mac: str,
    use_bssid: bool,
) -> str:
    """Return the network identity string appropriate for the current environment.

    use_bssid=True  → calls read_bssid(interface)   [physical lab]
    use_bssid=False → calls make_virtual_network_id  [virtual lab]

    Example:
        resolve_network_id('ens33', '10.0.0.1', 'aa:bb:cc:dd:ee:ff', use_bssid=False)
        -> '10.0.0.1/aa:bb:cc:dd:ee:ff'
    """
    if use_bssid:
        return read_bssid(interface)
    return make_virtual_network_id(gateway_ip, gateway_mac)
