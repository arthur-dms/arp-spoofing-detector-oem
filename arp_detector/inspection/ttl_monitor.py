"""TTL baseline comparator for IP packets sourced from the gateway."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

# IP header: version+ihl (1), dscp (1), total_len (2), id (2),
#            flags+frag (2), ttl (1), proto (1), checksum (2),
#            src (4), dst (4) = 20 bytes minimum
_IP_TTL_OFFSET = 8
_ETHERTYPE_IP = 0x0800
_ETH_HEADER_LEN = 14


@dataclass
class TtlBaseline:
    gateway_ip: str
    # observed TTL values during baseline window — median used as reference
    _samples: list[int] = field(default_factory=list, repr=False)
    reference_ttl: int | None = None

    def record_sample(self, ttl: int) -> None:
        self._samples.append(ttl)
        if len(self._samples) >= 5:
            sorted_samples = sorted(self._samples)
            self.reference_ttl = sorted_samples[len(sorted_samples) // 2]

    def is_ready(self) -> bool:
        return self.reference_ttl is not None

    def is_anomalous(self, observed_ttl: int, tolerance: int = 5) -> bool:
        """Return True if observed_ttl deviates from baseline beyond tolerance.

        Tolerance of 5 accounts for minor routing variations while flagging
        a meaningful hop difference (attacker machine typically differs by 64).
        """
        if self.reference_ttl is None:
            return False
        return abs(observed_ttl - self.reference_ttl) > tolerance


def _extract_ttl_if_from_gateway(raw: bytes, gateway_ip: str) -> int | None:
    """Return the TTL of an IP packet if its source is gateway_ip, else None."""
    if len(raw) < _ETH_HEADER_LEN + 20:
        return None
    ethertype = struct.unpack_from("!H", raw, 12)[0]
    if ethertype != _ETHERTYPE_IP:
        return None
    ip_start = _ETH_HEADER_LEN
    ttl = raw[ip_start + _IP_TTL_OFFSET]
    src_ip = ".".join(str(b) for b in raw[ip_start + 12: ip_start + 16])
    if src_ip != gateway_ip:
        return None
    return ttl


class TtlMonitor:
    """Capture IP packets from the gateway and detect TTL anomalies.

    Used during Layer 3 inspection to correlate with a MAC change.
    A TTL shift suggests packets now originate from a different machine.

    Example:
        monitor = TtlMonitor('ens33', '10.0.0.1')
        monitor.build_baseline(sample_count=5, timeout=5.0)
        monitor.is_ttl_anomalous()
    """

    def __init__(self, interface: str, gateway_ip: str) -> None:
        self._interface = interface
        self._baseline = TtlBaseline(gateway_ip=gateway_ip)

    def build_baseline(self, sample_count: int = 5, timeout: float = 10.0) -> bool:
        """Collect TTL samples from gateway traffic to establish baseline.

        Returns True if enough samples were collected within timeout.
        """
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.bind((self._interface, 0))
        sock.settimeout(1.0)
        collected = 0
        import time
        deadline = time.monotonic() + timeout
        try:
            while collected < sample_count and time.monotonic() < deadline:
                try:
                    raw = sock.recv(65535)
                except socket.timeout:
                    continue
                ttl = _extract_ttl_if_from_gateway(raw, self._baseline.gateway_ip)
                if ttl is not None:
                    self._baseline.record_sample(ttl)
                    collected += 1
        finally:
            sock.close()
        return self._baseline.is_ready()

    def check_current_ttl(self, timeout: float = 3.0) -> int | None:
        """Capture one IP packet from the gateway and return its TTL, or None."""
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.bind((self._interface, 0))
        sock.settimeout(1.0)
        import time
        deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < deadline:
                try:
                    raw = sock.recv(65535)
                except socket.timeout:
                    continue
                ttl = _extract_ttl_if_from_gateway(raw, self._baseline.gateway_ip)
                if ttl is not None:
                    return ttl
        finally:
            sock.close()
        return None

    def is_ttl_anomalous(self) -> bool | None:
        """Compare current TTL against baseline. Returns None if data insufficient."""
        if not self._baseline.is_ready():
            return None
        current = self.check_current_ttl()
        if current is None:
            return None
        return self._baseline.is_anomalous(current)

    @property
    def reference_ttl(self) -> int | None:
        return self._baseline.reference_ttl
