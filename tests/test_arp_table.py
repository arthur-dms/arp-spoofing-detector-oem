"""Tests for network/arp_table.py parsers."""
from __future__ import annotations

from unittest.mock import patch

from arp_detector.network.arp_table import ArpEntry, read_arp_table, read_default_gateway_ip

FAKE_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
192.168.1.50     0x1         0x2         11:22:33:44:55:66     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
"""

FAKE_ROUTE = """\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
"""


def test_read_arp_table_parses_valid_entries() -> None:
    with patch("arp_detector.network.arp_table.Path.read_text", return_value=FAKE_ARP):
        entries = read_arp_table()
    assert len(entries) == 2  # incomplete entry excluded
    assert ArpEntry(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff", interface="wlan0") in entries


def test_read_arp_table_excludes_incomplete() -> None:
    with patch("arp_detector.network.arp_table.Path.read_text", return_value=FAKE_ARP):
        entries = read_arp_table()
    ips = [e.ip for e in entries]
    assert "192.168.1.99" not in ips


def test_read_default_gateway_ip_decodes_little_endian() -> None:
    # 0101A8C0 little-endian -> 192.168.1.1
    with patch("arp_detector.network.arp_table.Path.read_text", return_value=FAKE_ROUTE):
        gw = read_default_gateway_ip()
    assert gw == "192.168.1.1"


def test_read_default_gateway_ip_raises_when_missing() -> None:
    empty_route = "Iface\tDestination\tGateway\n"
    with patch("arp_detector.network.arp_table.Path.read_text", return_value=empty_route):
        try:
            read_default_gateway_ip()
            assert False, "expected RuntimeError"
        except RuntimeError:
            pass
