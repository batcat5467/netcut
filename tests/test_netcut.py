"""Unit tests for the pure logic in netcut.py.

Nothing here touches the network: OUI lookup, device classification, the
EUI-64 derivation, netmask decoding, the human-readable formatter, the
token-bucket rate limiter and target resolution are all deterministic.
"""

from __future__ import annotations

import netcut
from netcut import (
    Config,
    Engine,
    Host,
    _eui64_link_local,
    _human,
    _mask_from_int,
    classify_device,
    load_oui_csv,
    oui_lookup,
)


# --- OUI ---------------------------------------------------------------------
def test_oui_known_prefix():
    assert oui_lookup("A4:83:E7:11:22:33") == "Apple"
    assert oui_lookup("b8:27:eb:00:00:01") == "Raspberry Pi"


def test_oui_unknown_prefix_is_blank():
    assert oui_lookup("00:00:00:00:00:00") == ""


def test_oui_extra_table_wins_and_is_case_insensitive():
    extra = {"AA:BB:CC": "Acme"}
    assert oui_lookup("aa:bb:cc:dd:ee:ff", extra) == "Acme"


# --- device classification ---------------------------------------------------
def test_classify_gateway_is_router():
    assert classify_device("", "", is_gateway=True) == "Router"


def test_classify_by_vendor():
    assert classify_device("Wyze Labs", "") == "Camera"
    assert classify_device("Espressif", "") == "IoT"
    assert classify_device("Canon", "") == "Printer"
    assert classify_device("Nintendo", "") == "Console"
    assert classify_device("Roku", "") == "TV / media"
    assert classify_device("Ubiquiti", "") == "Network"
    assert classify_device("Apple", "") == "Phone / tablet"
    assert classify_device("Intel", "") == "Computer"


def test_classify_falls_back_to_hostname():
    assert classify_device("", "someones-iPhone") == "Phone / tablet"
    assert classify_device("", "living-room-tv") == "TV / media"
    assert classify_device("", "mystery-box") == "Device"


# --- EUI-64 link-local -------------------------------------------------------
def test_eui64_link_local():
    assert _eui64_link_local("00:11:22:33:44:55") == "fe80::211:22ff:fe33:4455"


def test_eui64_invalid_mac_is_blank():
    assert _eui64_link_local("not-a-mac") == ""
    assert _eui64_link_local("00:11:22") == ""


# --- netmask decoding --------------------------------------------------------
def test_mask_from_int_big_endian():
    assert _mask_from_int(0xFFFFFF00) == "255.255.255.0"


def test_mask_from_int_accepts_byteswapped():
    # value arrives little-endian from some drivers; still a valid /24
    assert _mask_from_int(0x00FFFFFF) == "255.255.255.0"


def test_mask_from_int_rejects_non_mask():
    assert _mask_from_int(0x12345678) is None


# --- human readable rate -----------------------------------------------------
def test_human_rate():
    assert _human(0) == "0B/s"
    assert _human(1536) == "1.5KB/s"
    assert _human(5 * 1024 * 1024) == "5.0MB/s"


# --- OUI csv loader ----------------------------------------------------------
def test_load_oui_csv(tmp_path):
    path = tmp_path / "oui.csv"
    path.write_text("AA-BB-CC,Foo Corp\n11:22:33,Bar Inc\nbad-line\n", encoding="utf-8")
    table = load_oui_csv(str(path))
    assert table["AA:BB:CC"] == "Foo Corp"
    assert table["11:22:33"] == "Bar Inc"
    assert "bad-line" not in table


# --- engine helpers without the network thread -------------------------------
def _bare_engine() -> Engine:
    """An Engine with just the attributes a helper needs, no threads started."""
    eng = Engine.__new__(Engine)
    return eng


def _cfg() -> Config:
    return Config(
        iface="eth0", ip="192.168.1.2", mac="aa:aa:aa:aa:aa:aa",
        gateway_ip="192.168.1.1", gateway_mac="bb:bb:bb:bb:bb:bb",
        netmask="255.255.255.0", cidr="192.168.1.0/24",
    )


def test_resolve_targets():
    import threading

    eng = _bare_engine()
    eng._lock = threading.Lock()
    eng.hosts = {
        "192.168.1.1": Host(ip="192.168.1.1", mac="bb:bb:bb:bb:bb:bb", protected=True),
        "192.168.1.5": Host(ip="192.168.1.5", mac="cc:cc:cc:cc:cc:cc"),
        "192.168.1.9": Host(ip="192.168.1.9", mac="dd:dd:dd:dd:dd:dd"),
    }
    assert eng.resolve_targets("192.168.1.5") == ["192.168.1.5"]
    assert eng.resolve_targets("0") == ["192.168.1.1"]       # index into sorted
    assert set(eng.resolve_targets("all")) == {"192.168.1.5", "192.168.1.9"}
    assert eng.resolve_targets("no.such.host") == []


def test_token_bucket_allows_then_blocks():
    import threading

    eng = _bare_engine()
    eng._rate_lock = threading.Lock()
    eng._buckets = {}
    eng.hosts = {"10.0.0.5": Host(ip="10.0.0.5", mac="ee:ee:ee:ee:ee:ee", limit_kbps=8.0)}
    # 8 kbps == 1000 bytes/s; bucket starts full.
    assert eng._allow("10.0.0.5", "in", 500) is True     # fits
    assert eng._allow("10.0.0.5", "in", 10_000) is False  # far over the ceiling


def test_token_bucket_unlimited_host_is_not_relayed():
    import threading

    eng = _bare_engine()
    eng._rate_lock = threading.Lock()
    eng._buckets = {}
    eng.hosts = {"10.0.0.6": Host(ip="10.0.0.6", mac="ff:ff:ff:ff:ff:ff", limit_kbps=0.0)}
    assert eng._allow("10.0.0.6", "out", 100) is False
