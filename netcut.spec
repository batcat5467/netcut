# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the netcut GUI.

Build:
    python -m PyInstaller netcut.spec --noconfirm --clean

The result is a single self-contained dist/Netcut.exe that requests
administrator rights through its embedded manifest.
"""

from PyInstaller.utils.hooks import collect_all, collect_submodules

scapy_datas, scapy_binaries, scapy_hidden = collect_all("scapy")

datas = [
    ("data/nmap-mac-prefixes", "data"),
    ("assets/netcut.ico", "assets"),
] + scapy_datas

binaries = scapy_binaries

hiddenimports = scapy_hidden + collect_submodules("scapy") + [
    "netcut_resolver",
]

a = Analysis(
    ["netcut_gui.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["matplotlib", "numpy", "PyQt5", "PyQt6", "PySide6", "IPython"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Netcut",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="assets/netcut.ico",
    version="assets/version_info.txt",
    uac_admin=True,
)
