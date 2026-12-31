# netcut

[![Download](https://img.shields.io/github/v/release/batcat5467/netcut?label=download&color=22d3ee)](https://github.com/batcat5467/netcut/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-8b5cf6.svg)](LICENSE)

A free, open-source LAN control panel for your own network. Scan every device,
cut or throttle any of them, whitelist what must never be touched, and watch
live throughput — all from one dark desktop window.

No router login. No cloud. No accounts. Just ARP.

> **Use only on networks you own or are explicitly allowed to administer.**
> Cutting or throttling someone else's traffic may be illegal and can disrupt
> emergency access. netcut is a network-owner tool, not a weapon.

## Get the app

### Windows — download the ready build

**[⬇ Download netcut v1.0.0 for Windows (64-bit)](https://github.com/batcat5467/netcut/releases/latest)**

1. Install **[Npcap](https://npcap.com/#download)** and tick
   **“Install Npcap in WinPcap API-compatible Mode”**.
2. Unzip the download, run **`Netcut.exe`**, and accept the administrator prompt.
   That is all — Python is not required.

The exe is a single portable file. Settings are stored per user in
`%APPDATA%\netcut\netcut_state.json`.

### From source

```
python -m pip install -r requirements.txt
python netcut_gui.py
```

![netcut desktop app](docs/screenshot.png)

## Features

- **Device discovery** — ARP sweep of the subnet, full vendor lookup, device
  type inference, gateway/self marked and protected.
- **Readable names** — reverse DNS, NetBIOS (NBSTAT), active mDNS and LLMNR
  reverse queries, UPnP/SSDP friendly names, plus passive mDNS/LLMNR/DHCP
  harvesting on *Deep Scan*. Devices with no advertised name get a stable
  human label from vendor + type (e.g. “Wyze Camera”, “Device .44”).
- **Cut** — poison a device off the LAN in about a second. Covers both IPv4
  (ARP) and IPv6 (neighbor discovery), so a phone streaming over IPv6 is cut too.
- **Throttle** — cap a device to any kbps ceiling through an in-process L2
  relay with per-direction token buckets, for IPv4 and IPv6.
- **Timed cut** — right-click → *Cut for 60 seconds / 5 min / 15 min* and it
  restores itself automatically.
- **Priority** — mark a device *Priority* and every other controllable device
  is capped so the favoured one keeps the shared uplink. A router-free tool
  cannot raise one device's priority directly, so it makes room by throttling
  the rest; clearing priority lifts exactly those caps. Persisted by MAC.
- **Ping** — live latency per device, refreshed in the background, with a Ping
  action for an immediate check.
- **Wake-on-LAN** — wake a sleeping device straight from the table.
- **Pause All** — hand the whole network back instantly while remembering your
  targets; resume re-applies.
- **Whitelist** — devices that can never be cut, persisted by MAC.
- **Rename** — persistent aliases keyed by MAC.
- **Protect** — pin your own and the gateway's ARP entries and auto-correct if
  someone tries to poison you.
- **Live throughput** — per-device Down/Up in KB/s, Mb/s or B/s, plus a
  network-wide total and a running activity log.
- **New-device alerts** — rescans report any device that just joined.
- **Search, sortable columns, context menu**, keyboard shortcuts,
  auto-rescan, JSON/CSV export.
- **Safe resume** - releasing a device sends the real ARP mappings and keeps
  forwarding its traffic at full speed while its cache updates.

## Requirements

| | |
|---|---|
| Python (source build) | 3.10+ |
| Library | `scapy` (`pip install -r requirements.txt`) |
| Windows | [Npcap](https://npcap.com/) with **WinPcap API-compatible Mode** |
| Linux/macOS | libpcap (`apt install libpcap-dev` on Debian/Ubuntu) |
| Privileges | Administrator on Windows, root on Linux |
| Prebuilt exe | Windows 10/11 x64 + Npcap (no Python needed) |

Tkinter ships with the standard Python installer on Windows. On Linux install
`python3-tk`.

The prebuilt `Netcut.exe` bundles Python and scapy, so end users only need
Npcap and administrator rights.

## Build the Windows executable

```powershell
python -m pip install -r requirements.txt
python -m pip install pyinstaller pillow
powershell -ExecutionPolicy Bypass -File build_exe.ps1
```

Output: `dist\Netcut.exe` (~26 MB), single file, windowed, with an embedded
`requireAdministrator` manifest. Npcap is **not** bundled (its installer is
separate); the app blocks with a clear message if it is missing. The bundled
OUI vendor table and the app icon are added by `netcut.spec`.


## Install

```bash
git clone <your-repo> netcut
cd netcut
python -m pip install -r requirements.txt
```

Optional full vendor database (1.3 MB):

```bash
python tools/fetch_oui.py
```

This downloads an OUI table into `data/`. Ships with a built-in subset, so the
app works without it — you just get more vendor names with it.

## Run

```bash
# Windows: open an elevated terminal first
python netcut_gui.py

# CLI
python netcut.py
```

### GUI

- **Scan LAN** — sweep the subnet.
- **Deep Scan (names)** — also listen ~10 s for multicast/DHCP name traffic and
  query UPnP devices.
- Select a device to open the detail panel: rename, limit, cut/resume, ping,
  wake, whitelist, copy IP/MAC.
- Right-click any row for quick limits (64 / 256 / 1024 / 4096 kbps), timed
  cuts, ping, Wake-on-LAN and rename.
- Double-click a row to toggle cut/resume.
- `Delete` cuts the selected device, `Return` toggles it.

### CLI

```text
python netcut.py scan
python netcut.py cut 192.168.1.50
python netcut.py resume all
python netcut.py watch
python netcut.py protect
```

Interactive commands: `scan`, `list`, `cut <ip|index|all>`, `resume <ip|index|all>`,
`priority <ip> [on|off]`, `protect on|off`, `watch`, `export <file>`, `info`, `reset`, `quit`.

## How it works

**No router login.** Devices on a LAN reach each other through ARP (IPv4) and
neighbor discovery (IPv6) — unauthenticated link-layer protocols that any host on
the segment may speak. netcut answers on the gateway's behalf, telling the target
"the gateway is at my MAC" and telling the gateway "the target is at my MAC", so
the traffic flows through this PC. Nothing is configured on the router and no
credentials are ever used.

**Discovery.** A broadcast ARP request is sent to every address in the subnet;
replies are parsed directly from the ARP layer (some Windows Wi-Fi captures wrap
replies in a synthetic 802.1Q header that breaks request/response pairing).

**Cutting.** The target is told the gateway lives at this machine's MAC, and the
gateway is told the target lives here too. With forwarding off, the target's
traffic arrives and dies.

IPv6 is cut the same way over neighbor discovery. Because the IPv6 default route
points at the router's *link-local* address, netcut overrides the target's
neighbor entry for that link-local with an unsolicited, router-flagged neighbor
advertisement — so everything the device routes to the internet comes here and
dies, even if it has never shown us one of its own global addresses. To address
those advertisements correctly it first maps the neighborhood: pinging the
all-nodes multicast makes every on-link device answer from its real link-local
(which randomized interface identifiers otherwise hide), and a router
solicitation pulls a fresh advertisement carrying the router's link-local. Resume
sends the real ARP and NDP mappings back several times.

**Resume on Wi-Fi.** Many access points drop frames whose Ethernet source MAC is
not the sending station. The classic "real gateway" ARP reply, which spoofs the
gateway's source, is therefore dropped (wired LANs are unaffected). netcut sends
a source-compatible restore (our real MAC on the wire, the correct MAC in the
ARP/NDP payload) and also keeps relaying the target at full speed while its own
cache ages out, so pause and resume are instant and the device reconnects on its
own. A device may keep using this PC instead of the gateway until it reconnects;
toggling its Wi-Fi or restarting it forces a clean re-resolve.

**Throttling.** The target is poisoned the same way, but packets are relayed in
userspace instead of dropped. A token bucket per direction enforces the kbps
ceiling; over-budget packets are dropped, so TCP backs off. The relay understands
802.1Q-tagged frames and rewrites the L2 source to this machine, which is what
lets it work on Wi-Fi. Tight caps also slow downloads because upload ACKs are
limited. This is a hard ceiling, not smooth shaping, and it runs at Python
speeds — great for low caps, not for saturating a gigabit link.

**Protection.** Gateway and self ARP entries are pinned (`arp -s` on Windows,
`ip neigh ... permanent` on Linux), correct gratuitous ARPs are broadcast, and a
sniffer re-asserts if a foreign MAC claims either address.

**Persistence.** Aliases, whitelist entries and learned hostnames live in
`netcut_state.json`, keyed by MAC so they survive DHCP changes. In the packaged
exe the file is written to `%APPDATA%\netcut\netcut_state.json`.

## Limitations

- Same L2 segment only. Routed subnets, VLAN-separated devices and access points
  with client isolation won't appear or can't be controlled.
- IPv4 and IPv6 are steered. Other L2 protocols (e.g. raw Ethernet industrial
  traffic) are not.
- Wi-Fi access points that enforce source MACs may ignore forged ARP/NDP replies
  sent to the victim. Cutting still works; the gateway's entry is restored with
  a source-compatible frame, and the victim's own entry is covered by the
  built-in full-speed relay until it refreshes. Wired LANs restore instantly.
  See "Resume on Wi-Fi" above.
- Use it on networks you own. Cutting a device can interrupt updates and
  emergency access; keep the gateway and yourself protected (netcut does).
- Throttle throughput is bounded by the userspace relay.
- Devices that never advertise a name stay unnamed — netcut shows a stable
  vendor/type label instead, and you can rename them once and the alias is
  remembered.
- Randomised/private MAC addresses have no vendor entry by design.

## Project layout

```
netcut.py            core engine + CLI
netcut_gui.py        Tkinter desktop app
netcut_resolver.py   hostname resolution (DNS, NetBIOS, mDNS, LLMNR, DHCP)
netcut.spec          PyInstaller configuration
build_exe.ps1        one-command Windows exe build
tools/fetch_oui.py   optional vendor database downloader
tools/make_icon.py   regenerates assets/netcut.ico
assets/netcut.ico    app + exe icon
assets/version_info.txt  Windows version metadata
data/                local vendor database
docs/screenshot.png  desktop app screenshot
tests/               unit tests (pure logic, no network)
```

## Development

Run the unit tests — they cover the parts that don't need a network card
(vendor lookup, device classification, EUI-64 derivation, netmask decoding,
the throttle's token bucket, target resolution and hostname cleaning). scapy is
stubbed out when it isn't installed, so the suite runs anywhere, no admin or
Npcap required:

```
pip install -r requirements-dev.txt
pytest
```

CI runs the same suite on Linux and Windows across Python 3.11–3.13 on every
push and pull request (`.github/workflows/ci.yml`).

## License

MIT. See [LICENSE](LICENSE).
