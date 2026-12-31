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
    # Vendor strings differ between the bundled fallback table and the full
    # IEEE table fetched at build time, so match on the stable prefix.
    assert oui_lookup("A4:83:E7:11:22:33").startswith("Apple")
    assert oui_lookup("b8:27:eb:00:00:01").startswith("Raspberry Pi")


def test_oui_unknown_prefix_is_blank():
    # locally-administered address: the IEEE never assigns it, so it stays blank
    assert oui_lookup("02:00:00:00:00:00") == ""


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


# --- IPv6 cut ----------------------------------------------------------------
def _v6_engine() -> Engine:
    import threading

    eng = _bare_engine()
    eng.cfg = _cfg()
    eng._v6_lock = threading.Lock()
    eng._v6_by_mac = {}
    eng._ll_by_mac = {}
    eng._gateway_ll = ""
    return eng


def test_v6_poison_fires_without_learned_global_addresses():
    # Regression: the old build returned no frames (and so never cut IPv6)
    # unless it had already observed the victim's global IPv6 traffic. The
    # victim's router neighbour entry must be poisoned regardless.
    eng = _v6_engine()
    host = Host(ip="192.168.1.5", mac="cc:cc:cc:cc:cc:cc")
    frames = eng._v6_poison_frames(host)
    assert len(frames) >= 1
    assert eng._v6_restore_frames(host)  # and it can be undone


def test_v6_poison_prefers_learned_link_local():
    eng = _v6_engine()
    host = Host(ip="192.168.1.5", mac="cc:cc:cc:cc:cc:cc")
    # a randomized link-local that EUI-64 could never guess
    eng._ll_by_mac["cc:cc:cc:cc:cc:cc"] = "fe80::dead:beef:cafe:1"
    assert eng._victim_link_local(host) == "fe80::dead:beef:cafe:1"


def test_v6_poison_needs_a_gateway():
    eng = _v6_engine()
    eng.cfg.gateway_mac = ""  # nothing to impersonate
    host = Host(ip="192.168.1.5", mac="cc:cc:cc:cc:cc:cc")
    assert eng._v6_poison_frames(host) == []


def test_gateway_link_local_prefers_learned():
    eng = _v6_engine()
    assert eng.gateway_link_local().startswith("fe80::")  # EUI-64 fallback
    eng._gateway_ll = "fe80::1"
    assert eng.gateway_link_local() == "fe80::1"


# --- priority (favour a device by throttling everyone else) ------------------
def _priority_engine() -> tuple[Engine, dict]:
    """Bare engine wired for priority logic. set_limit/release are replaced by
    recorders so nothing touches the network."""
    import threading

    eng = _bare_engine()
    eng._lock = threading.Lock()
    eng._priority_limited = set()
    eng.state = {"priority": []}
    eng._save_state = lambda: None
    calls = {"limit": [], "release": []}

    def fake_limit(ip, kbps):
        calls["limit"].append((ip, kbps))
        host = eng.hosts.get(ip)
        if host and kbps > 0:
            host.poisoned = True
            host.limit_kbps = kbps
        return f"limit {ip}"

    def fake_release(ip):
        calls["release"].append(ip)
        host = eng.hosts.get(ip)
        if host:
            host.poisoned = False
        return f"release {ip}"

    eng.set_limit = fake_limit
    eng.release = fake_release
    return eng, calls


def test_priority_eligibility_rules():
    eng, _ = _priority_engine()
    plain = Host(ip="10.0.0.5", mac="cc:cc:cc:cc:cc:cc")
    assert eng._eligible_for_priority_throttle(plain) is True
    assert eng._eligible_for_priority_throttle(
        Host(ip="10.0.0.1", mac="bb:bb:bb:bb:bb:bb", protected=True)) is False
    assert eng._eligible_for_priority_throttle(
        Host(ip="10.0.0.6", mac="dd:dd:dd:dd:dd:dd", whitelisted=True)) is False
    assert eng._eligible_for_priority_throttle(
        Host(ip="10.0.0.7", mac="ee:ee:ee:ee:ee:ee", priority=True)) is False
    # a host the user cut/limited by hand is left alone...
    manual = Host(ip="10.0.0.8", mac="ff:ff:ff:ff:ff:ff", poisoned=True)
    assert eng._eligible_for_priority_throttle(manual) is False
    # ...but one we throttled for priority stays ours to manage
    eng._priority_limited.add("10.0.0.8")
    assert eng._eligible_for_priority_throttle(manual) is True


def test_apply_priority_caps_only_the_others():
    eng, calls = _priority_engine()
    eng.hosts = {
        "10.0.0.1": Host(ip="10.0.0.1", mac="bb:bb:bb:bb:bb:bb", protected=True),
        "10.0.0.5": Host(ip="10.0.0.5", mac="cc:cc:cc:cc:cc:cc", priority=True),
        "10.0.0.6": Host(ip="10.0.0.6", mac="dd:dd:dd:dd:dd:dd"),
        "10.0.0.7": Host(ip="10.0.0.7", mac="ee:ee:ee:ee:ee:ee", whitelisted=True),
    }
    eng._apply_priority()
    capped = {ip for ip, _ in calls["limit"]}
    assert capped == {"10.0.0.6"}                       # only the plain peer
    assert all(kbps == netcut.PRIORITY_OTHERS_KBPS for _, kbps in calls["limit"])
    assert eng._priority_limited == {"10.0.0.6"}


def test_priority_off_restores_the_others():
    eng, calls = _priority_engine()
    eng.hosts = {
        "10.0.0.5": Host(ip="10.0.0.5", mac="cc:cc:cc:cc:cc:cc", priority=True),
        "10.0.0.6": Host(ip="10.0.0.6", mac="dd:dd:dd:dd:dd:dd"),
    }
    eng._apply_priority()
    assert eng._priority_limited == {"10.0.0.6"}
    # drop priority and reconcile: our cap must be lifted again
    eng.hosts["10.0.0.5"].priority = False
    eng._apply_priority()
    assert "10.0.0.6" in calls["release"]
    assert eng._priority_limited == set()
    assert eng.hosts["10.0.0.6"].limit_kbps == 0.0


def test_set_priority_refuses_protected_and_persists():
    eng, _ = _priority_engine()
    eng.hosts = {
        "10.0.0.1": Host(ip="10.0.0.1", mac="bb:bb:bb:bb:bb:bb", protected=True),
        "10.0.0.5": Host(ip="10.0.0.5", mac="cc:cc:cc:cc:cc:cc"),
    }
    assert "refusing" in eng.set_priority("10.0.0.1", True)
    assert eng.hosts["10.0.0.1"].priority is False

    eng.set_priority("10.0.0.5", True)
    assert eng.hosts["10.0.0.5"].priority is True
    assert "cc:cc:cc:cc:cc:cc" in eng.state["priority"]

    eng.set_priority("10.0.0.5", False)
    assert eng.hosts["10.0.0.5"].priority is False
    assert eng.state["priority"] == []
