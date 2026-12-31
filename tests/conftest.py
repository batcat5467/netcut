"""Test bootstrap.

The engine and resolver import scapy at module load. Scapy needs Npcap/libpcap
and (for anything live) admin rights, none of which belong in a unit test. The
functions exercised here are pure, so when scapy is not installed we drop a
minimal stand-in into sys.modules purely so the modules import. CI installs the
real scapy, in which case this stub never activates.
"""

from __future__ import annotations

import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _install_scapy_stub() -> None:
    try:
        import scapy  # noqa: F401
        import scapy.all  # noqa: F401
        return  # real scapy present; use it
    except Exception:
        pass

    scapy = types.ModuleType("scapy")
    scapy.__path__ = []  # mark as package

    allmod = types.ModuleType("scapy.all")

    class _Packet:
        def __init__(self, *args, **kwargs):
            pass

        def __truediv__(self, other):
            return self

        def __contains__(self, item):
            return False

    for name in (
        "ARP", "Ether", "ICMPv6EchoRequest", "ICMPv6ND_NA", "ICMPv6ND_RS",
        "ICMPv6NDOptDstLLAddr", "ICMPv6NDOptSrcLLAddr",
        "IP", "IPv6", "Raw", "BOOTP", "DNS", "DNSQR", "UDP",
    ):
        setattr(allmod, name, type(name, (_Packet,), {}))

    def _noop(*args, **kwargs):
        return None

    allmod.in6_getifaddr = lambda *a, **k: []

    class _AsyncSniffer:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

        def stop(self):
            pass

    class _Route:
        routes: list = []

        @staticmethod
        def route(_dest):
            return ("eth0", "0.0.0.0", "0.0.0.0")

    class _Conf:
        route = _Route()

    allmod.AsyncSniffer = _AsyncSniffer
    allmod.sendp = _noop
    allmod.srp = _noop
    allmod.get_if_addr = lambda *a, **k: ""
    allmod.get_if_hwaddr = lambda *a, **k: ""
    allmod.conf = _Conf()

    archmod = types.ModuleType("scapy.arch")
    archmod.get_if_netmask = lambda *a, **k: "255.255.255.0"

    scapy.all = allmod
    sys.modules["scapy"] = scapy
    sys.modules["scapy.all"] = allmod
    sys.modules["scapy.arch"] = archmod


_install_scapy_stub()
