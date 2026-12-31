"""Unit tests for the pure name-cleaning and parsing helpers in
netcut_resolver.py. The live sniffing/socket paths are not exercised here.
"""

from __future__ import annotations

from netcut_resolver import _ip_from_arpa, _looks_like_ip, clean_name


# --- clean_name --------------------------------------------------------------
def test_clean_name_strips_local_suffixes():
    assert clean_name("studio-mac.local") == "studio-mac"
    assert clean_name("printer.lan") == "printer"
    assert clean_name("nas.home.") == "nas"


def test_clean_name_drops_service_instances():
    assert clean_name("_airplay._tcp") == ""
    assert clean_name("host._googlecast._tcp.local") == ""


def test_clean_name_drops_underscore_junk():
    assert clean_name("a_b_c") == ""  # two or more underscores -> junk


def test_clean_name_handles_bytes_and_none():
    assert clean_name(b"Desktop-PC") == "Desktop-PC"
    assert clean_name(None) == ""


def test_clean_name_rejects_overlong():
    assert clean_name("x" * 64) == ""


def test_clean_name_unescapes_spaces():
    assert clean_name("Living\\032Room") == "Living Room"


# --- _ip_from_arpa -----------------------------------------------------------
def test_ip_from_arpa():
    assert _ip_from_arpa("4.3.2.1.in-addr.arpa") == "1.2.3.4"
    assert _ip_from_arpa("50.1.168.192.in-addr.arpa.") == "192.168.1.50"


def test_ip_from_arpa_rejects_non_arpa():
    assert _ip_from_arpa("example.com") is None
    assert _ip_from_arpa("1.2.3.in-addr.arpa") is None  # wrong octet count


# --- _looks_like_ip ----------------------------------------------------------
def test_looks_like_ip():
    assert _looks_like_ip("192.168.0.1") is True
    assert _looks_like_ip("255.255.255.255") is True


def test_looks_like_ip_rejects_bad():
    assert _looks_like_ip("1.2.3") is False
    assert _looks_like_ip("999.1.1.1") is False
    assert _looks_like_ip("a.b.c.d") is False
