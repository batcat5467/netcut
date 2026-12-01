#!/usr/bin/env python3
"""
netcut_resolver.py - best-effort LAN hostname resolution.

LAN devices rarely publish reverse DNS, so this combines several sources:
  * reverse DNS (PTR)
  * NetBIOS Node Status over UDP 137
  * active multicast DNS / LLMNR reverse queries
  * passive mDNS / LLMNR / DHCP / NetBIOS harvesting

Everything is time-boxed and failure-tolerant; a device with no advertised
name simply stays blank.
"""

from __future__ import annotations

import concurrent.futures
import socket
import struct
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET

from scapy.all import (
    BOOTP,
    DNS,
    DNSQR,
    IP,
    AsyncSniffer,
    Ether,
    UDP,
    sendp,
)

SERVICE_HINTS = (
    "_tcp",
    "_udp",
    "_spotify",
    "_airplay",
    "_raop",
    "_googlecast",
    "_ipp",
    "_printer",
    "_smb",
    "_device-info",
    "_workstation",
    "_services",
    "_dns-sd",
    "_sleep-proxy",
    "_companion-link",
    "_rdlink",
    "_homekit",
    "_hap",
)


def clean_name(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("ascii", "ignore")
    name = str(value).strip().strip(".").strip()
    if not name:
        return ""
    lower = name.lower()
    if any(hint in lower for hint in SERVICE_HINTS):
        return ""
    name = name.replace("\\032", " ").strip(". ")
    for suffix in (".local", ".lan", ".home", ".localdomain"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    name = name.strip(". ")
    if not name or len(name) > 63:
        return ""
    # mDNS service instances look like "<guid>_something"; drop junk
    if name.count("_") >= 2:
        return ""
    return name


def _answers(dns):
    an = dns.an
    if an is None:
        return []
    if isinstance(an, list):
        return an
    if an.__class__.__name__ == "_list":
        return list(an)
    try:
        return list(an)
    except TypeError:
        return [an]


def _ip_from_arpa(name: str):
    name = name.rstrip(".").lower()
    if not name.endswith("in-addr.arpa"):
        return None
    parts = name.split(".")[:-2]
    if len(parts) != 4:
        return None
    return ".".join(reversed(parts))


def _consume_dns(packet, results: dict, lock: threading.Lock) -> None:
    if DNS not in packet:
        return
    dns = packet[DNS]
    for rr in _answers(dns):
        try:
            rrtype = rr.type
            rrname = rr.rrname
            if isinstance(rrname, bytes):
                rrname = rrname.decode("ascii", "ignore")
            rrname = str(rrname)
            if rrtype == 12:  # PTR
                ip = _ip_from_arpa(rrname)
                name = clean_name(rr.rdata)
                if ip and name:
                    with lock:
                        results.setdefault(ip, name)
            elif rrtype == 1:  # A
                rdata = rr.rdata
                if isinstance(rdata, bytes):
                    rdata = rdata.decode("ascii", "ignore")
                ip = str(rdata).strip()
                name = clean_name(rrname)
                if ip and name and _looks_like_ip(ip):
                    with lock:
                        results.setdefault(ip, name)
            elif rrtype == 33:  # SRV -> target host
                name = clean_name(rr.rdata)
                # SRV has no address; ignore
                _ = name
        except Exception:
            continue


def _looks_like_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _safe_reverse(ip: str) -> str:
    try:
        return clean_name(socket.gethostbyaddr(ip)[0])
    except Exception:
        return ""


def reverse_dns(ip: str) -> str:
    try:
        return clean_name(socket.gethostbyaddr(ip)[0])
    except Exception:
        return ""


def nbns_lookup(ip: str, timeout: float = 1.0) -> str:
    """Send a NetBIOS Node Status (NBSTAT) query to UDP/137."""
    transaction = 0x4E43
    header = struct.pack("!HHHHHH", transaction, 0x0000, 1, 0, 0, 0)
    # wildcard name "*" encoded as 16 pairs of 0x43 0x4B
    qname = bytes([0x20]) + bytes([0x43, 0x4B]) * 16 + b"\x00"
    question = qname + struct.pack("!HH", 0x0021, 0x0001)
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, 137))
        data, _addr = sock.recvfrom(4096)
    except Exception:
        return ""
    finally:
        sock.close()

    try:
        if len(data) < 12:
            return ""
        offset = 12
        if data[offset] & 0xC0 == 0xC0:
            offset += 2
        else:
            while offset < len(data) and data[offset] != 0:
                offset += data[offset] + 1
            offset += 1
        if offset + 10 > len(data):
            return ""
        _rtype, _rclass, _ttl, rdlen = struct.unpack(
            "!HHIH", data[offset : offset + 10]
        )
        offset += 10
        if offset >= len(data):
            return ""
        count = data[offset]
        offset += 1
        if count < 1 or offset + 15 > len(data):
            return ""
        raw = data[offset : offset + 15]
        name = raw.rstrip(b"\x00 ").decode("latin-1").strip()
        return clean_name(name)
    except Exception:
        return ""


def _send_reverse_queries(
    iface: str,
    ips: list[str],
    dest: str,
    dest_mac: str,
    timeout: float = 1.5,
) -> dict[str, str]:
    if not ips:
        return {}
    results: dict[str, str] = {}
    lock = threading.Lock()

    def collect(packet) -> None:
        _consume_dns(packet, results, lock)

    try:
        sniffer = AsyncSniffer(
            iface=iface, filter="udp port 5353 or udp port 5355", store=False, prn=collect
        )
        sniffer.start()
    except Exception:
        return {}

    try:
        time.sleep(0.25)
        frames = []
        for ip in ips:
            qname = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            frame = (
                Ether(dst=dest_mac)
                / IP(dst=dest, ttl=255)
                / UDP(sport=5353, dport=5353)
                / DNS(id=0, qr=0, qd=DNSQR(qname=qname, qtype="PTR"))
            )
            frames.append(frame)
        for start in range(0, len(frames), 32):
            sendp(frames[start : start + 32], iface=iface, verbose=0)
            time.sleep(0.03)
        time.sleep(timeout)
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass
    return results


def harvest_passive(iface: str, duration: float = 10.0) -> dict[str, str]:
    """Listen for ambient mDNS / LLMNR / DHCP / NetBIOS name traffic."""
    results: dict[str, str] = {}
    lock = threading.Lock()

    def handle(packet) -> None:
        try:
            if BOOTP in packet and IP in packet:
                for option in packet[BOOTP].options:
                    try:
                        key, value = option
                    except Exception:
                        continue
                    if key in ("hostname", 12) and value:
                        name = clean_name(value)
                        if name:
                            with lock:
                                results.setdefault(
                                    packet[IP].src, name
                                )
                                if packet[BOOTP].yiaddr:
                                    results.setdefault(
                                        packet[BOOTP].yiaddr, name
                                    )
            if DNS in packet:
                _consume_dns(packet, results, lock)
        except Exception:
            pass

    try:
        sniffer = AsyncSniffer(
            iface=iface,
            filter=(
                "udp port 5353 or udp port 5355 or udp port 137 "
                "or udp port 67 or udp port 68"
            ),
            store=False,
            prn=handle,
        )
        sniffer.start()
    except Exception:
        return results

    try:
        time.sleep(duration)
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass
    return results


def _run_bounded(tasks, timeout: float) -> dict[str, str]:
    """Run (ip, fn) lookups on daemon threads with a hard wall-clock budget."""
    results: dict[str, str] = {}
    lock = threading.Lock()

    def runner(ip: str, fn) -> None:
        try:
            name = fn(ip)
        except Exception:
            name = ""
        if name:
            with lock:
                results.setdefault(ip, name)

    threads = [
        threading.Thread(target=runner, args=(ip, fn), daemon=True)
        for ip, fn in tasks
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    return dict(results)


def ssdp_discover(timeout: float = 2.5) -> dict[str, str]:
    """Find UPnP devices and read their friendly names from the description XML."""
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")

    locations: dict[str, str] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.35)
        sock.sendto(message, ("239.255.255.250", 1900))
    except Exception:
        return {}

    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except Exception:
                break
            text = data.decode("latin-1", "ignore")
            location = ""
            for line in text.splitlines():
                key, _, value = line.partition(":")
                if key.strip().lower() == "location":
                    location = value.strip()
                    break
            if location:
                locations.setdefault(addr[0], location)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    results: dict[str, str] = {}

    def fetch(item: tuple[str, str]) -> None:
        ip, url = item
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "netcut/1.0"})
            with urllib.request.urlopen(request, timeout=1.5) as response:
                payload = response.read(262144)
            root = ET.fromstring(payload)
            friendly = ""
            model = ""
            for element in root.iter():
                tag = element.tag.rsplit("}", 1)[-1].lower()
                if tag == "friendlyname" and element.text:
                    friendly = element.text.strip()
                elif tag == "modelname" and element.text:
                    model = element.text.strip()
            name = clean_name(friendly) or clean_name(model)
            if name:
                with lock:
                    results.setdefault(ip, name)
        except Exception:
            pass

    lock = threading.Lock()
    threads = [
        threading.Thread(target=fetch, args=(item,), daemon=True)
        for item in locations.items()
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(2.0)
    return dict(results)


def resolve_hosts(
    iface: str,
    ips: list[str],
    deep: bool = False,
    passive_seconds: float = 10.0,
) -> dict[str, str]:
    """Return {ip: hostname} using every available source."""
    if not ips:
        return {}
    results: dict[str, str] = {}

    for ip, name in _run_bounded(
        [(ip, reverse_dns) for ip in ips], 2.5
    ).items():
        results.setdefault(ip, name)
    for ip, name in _run_bounded(
        [(ip, nbns_lookup) for ip in ips], 1.5
    ).items():
        results.setdefault(ip, name)

    # active multicast reverse queries
    try:
        for dest, mac in (
            ("224.0.0.251", "01:00:5e:00:00:fb"),
            ("224.0.0.252", "01:00:5e:00:00:fc"),
        ):
            found = _send_reverse_queries(iface, ips, dest, mac, timeout=1.2)
            for ip, name in found.items():
                results.setdefault(ip, name)
    except Exception:
        pass

    if deep:
        try:
            for ip, name in harvest_passive(iface, passive_seconds).items():
                results.setdefault(ip, name)
        except Exception:
            pass
        try:
            for ip, name in ssdp_discover().items():
                results.setdefault(ip, name)
        except Exception:
            pass

    return {ip: name for ip, name in results.items() if name}
