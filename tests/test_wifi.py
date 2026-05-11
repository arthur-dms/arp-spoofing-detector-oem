"""Tests for network/wifi.py — network identity resolution."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from arp_detector.network.wifi import make_virtual_network_id, resolve_network_id


def test_make_virtual_network_id_format() -> None:
    result = make_virtual_network_id("10.0.0.1", "aa:bb:cc:dd:ee:ff")
    assert result == "10.0.0.1/aa:bb:cc:dd:ee:ff"


def test_resolve_network_id_virtual_does_not_call_iw() -> None:
    with patch("arp_detector.network.wifi.subprocess.run") as mock_run:
        result = resolve_network_id("ens33", "10.0.0.1", "aa:bb:cc:dd:ee:ff", use_bssid=False)
    mock_run.assert_not_called()
    assert result == "10.0.0.1/aa:bb:cc:dd:ee:ff"


def test_resolve_network_id_physical_calls_iw_and_returns_bssid() -> None:
    mock_result = MagicMock()
    mock_result.stdout = "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n"
    with patch("arp_detector.network.wifi.subprocess.run", return_value=mock_result):
        result = resolve_network_id("wlan0", "192.168.1.1", "aa:bb:cc:dd:ee:ff", use_bssid=True)
    assert result == "aa:bb:cc:dd:ee:ff"


def test_resolve_network_id_physical_raises_when_not_associated() -> None:
    mock_result = MagicMock()
    mock_result.stdout = "Not connected.\n"
    with patch("arp_detector.network.wifi.subprocess.run", return_value=mock_result):
        with pytest.raises(RuntimeError, match="BSSID"):
            resolve_network_id("wlan0", "192.168.1.1", "aa:bb:cc:dd:ee:ff", use_bssid=True)
