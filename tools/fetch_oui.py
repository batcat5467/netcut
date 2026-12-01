#!/usr/bin/env python3
"""
Download a full MAC OUI vendor table into data/.

    python tools/fetch_oui.py

Tries several mirrors and writes the first one that succeeds. netcut.py loads
data/nmap-mac-prefixes, data/oui.csv or data/manuf automatically at startup.
"""

from __future__ import annotations

import os
import sys
import urllib.request

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

SOURCES = [
    ("nmap-mac-prefixes", "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes"),
    ("manuf", "https://www.wireshark.org/download/automated/data/manuf"),
    ("oui.csv", "https://standards-oui.ieee.org/oui/oui.csv"),
]


def main() -> int:
    os.makedirs(DATA_DIR, exist_ok=True)
    for name, url in SOURCES:
        target = os.path.join(DATA_DIR, name)
        print(f"trying {url}")
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "netcut-fetch/1.0"})
            with urllib.request.urlopen(request, timeout=45) as response:
                payload = response.read()
            if len(payload) < 100_000:
                print(f"  too small ({len(payload)} bytes), skipping")
                continue
            with open(target, "wb") as fh:
                fh.write(payload)
            print(f"  saved {name} ({len(payload):,} bytes)")
            return 0
        except Exception as exc:
            print(f"  failed: {exc}")
    print("no source worked; netcut will fall back to its built-in OUI subset")
    return 1


if __name__ == "__main__":
    sys.exit(main())
