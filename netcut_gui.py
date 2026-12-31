#!/usr/bin/env python3
"""
netcut_gui.py - netcut desktop app.

A dark, single-window LAN control panel: discover devices, resolve names from
mDNS / LLMNR / NetBIOS / DHCP, cut or throttle them, whitelist what must never
be touched, and watch live throughput.

Run as administrator / root:
    python netcut_gui.py
"""

from __future__ import annotations

import csv
import ipaddress
import os
import platform
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from netcut import Engine, _require_privilege, detect_network, load_oui_csv

# -- palette -----------------------------------------------------------------
BG = "#070b12"
BG_ALT = "#0a1019"
SIDEBAR = "#0a0f18"
PANEL = "#0e1521"
PANEL2 = "#131c2b"
PANEL3 = "#1a2536"
BORDER = "#1d2a3d"
BORDER_HI = "#2a3b55"
TEXT = "#e9f1fb"
MUTED = "#7e8ea6"
DIM = "#46566e"
ACCENT = "#22d3ee"
ACCENT_DK = "#0e7490"
ACCENT2 = "#8b5cf6"
GREEN = "#34d399"
RED = "#fb7185"
AMBER = "#fbbf24"
BLUE = "#60a5fa"
PINK = "#f472b6"

FONT = "Segoe UI"
MONO = "Consolas"


def asset_path(name: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, "assets", name)


def human_rate(bytes_per_sec: float, units: str) -> str:
    if units == "Mb/s":
        return f"{bytes_per_sec * 8.0 / 1_000_000.0:.2f}"
    if units == "KB/s":
        return f"{bytes_per_sec / 1024.0:.1f}"
    return f"{bytes_per_sec:.0f}"


class App:
    def __init__(self, root: tk.Tk, cfg, interval: float, oui: dict):
        self.root = root
        self.engine = Engine(cfg, interval=interval, oui=oui)
        self.engine.start_stats()
        self.prev: dict[str, tuple[float, int, int]] = {}
        self.rates: dict[str, tuple[float, float]] = {}
        self.scanning = False
        self.closing = False
        self.last_auto_scan = time.monotonic()
        self.sort_col = "ip"
        self.sort_desc = False
        self.search_var = tk.StringVar()
        self.rate_units = tk.StringVar(value="KB/s")
        self.auto_scan = tk.BooleanVar(value=False)
        self.auto_scan_secs = tk.IntVar(value=30)
        self.interval_var = tk.StringVar(value=f"{interval:g}")
        self.limit_var = tk.StringVar(value="512")
        self.cut_for_var = tk.StringVar(value="60")
        self.alias_var = tk.StringVar()
        self.whitelist_var = tk.BooleanVar(value=False)
        self.priority_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar()
        self.detail_title = tk.StringVar(value="No device selected")
        self.detail_meta = tk.StringVar(value="Pick a row to see details and controls.")
        self.selected_ip: str | None = None
        self.first_scan_done = False
        self.ping_running = False
        self.last_ping_at = 0.0
        self.scan_btn = None
        self.deep_btn = None
        self.pause_btn = None
        self.protect_btn = None
        self.resume_all_btn = None
        self.settings_win = None
        self.header_state = None
        self.scan_status = None
        self.avatar = None
        self.avatar_glyph = None
        self.stat_devices = None
        self.stat_controlled = None
        self.stat_throttled = None
        self.stat_traffic = None
        self.dot_images: dict[str, tk.PhotoImage] = {}
        self._hover_iid = None

        self._setup_style()
        try:
            self.root.iconbitmap(asset_path("netcut.ico"))
        except Exception:
            pass
        self._build()
        self.root.after(250, self.request_scan)
        self.root.after(900, self._tick)

    # -- theming -------------------------------------------------------------
    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", background=BG, foreground=TEXT, font=(FONT, 10))
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("Side.TFrame", background=SIDEBAR)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("Dim.TLabel", background=BG, foreground=DIM)
        style.configure("Panel.TLabel", background=PANEL, foreground=TEXT)
        style.configure("PanelMuted.TLabel", background=PANEL, foreground=MUTED)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=(FONT, 20, "bold"))
        style.configure("Eyebrow.TLabel", background=BG, foreground=ACCENT,
                        font=(FONT, 8, "bold"))
        style.configure("H1.TLabel", background=PANEL, foreground=TEXT,
                        font=(FONT, 14, "bold"))
        style.configure("Chip.TLabel", background=PANEL2, foreground=MUTED,
                        font=(FONT, 8, "bold"), padding=(8, 3))
        style.configure("Accent.TButton", background=ACCENT_DK, foreground="#04121a",
                        borderwidth=0, focusthickness=0, padding=(14, 8),
                        font=(FONT, 10, "bold"))
        style.map("Accent.TButton",
                  background=[("active", ACCENT), ("pressed", "#67e8f9"),
                              ("disabled", "#123243")],
                  foreground=[("disabled", DIM)])
        style.configure("TButton", background=PANEL2, foreground=TEXT, borderwidth=0,
                        focusthickness=0, padding=(12, 7))
        style.map("TButton",
                  background=[("active", PANEL3), ("pressed", BORDER_HI),
                              ("disabled", "#0f1722")],
                  foreground=[("disabled", DIM)])
        style.configure("Ghost.TButton", background=PANEL, foreground=MUTED,
                        borderwidth=0, focusthickness=0, padding=(12, 7))
        style.map("Ghost.TButton", background=[("active", PANEL2)],
                  foreground=[("active", TEXT)])
        style.configure("Danger.TButton", background="#3a1620", foreground="#fda4af",
                        borderwidth=0, padding=(12, 7), font=(FONT, 10, "bold"))
        style.map("Danger.TButton", background=[("active", "#541c2a")],
                  foreground=[("active", "#fecdd3")])
        style.configure("Success.TButton", background="#0d2b22", foreground=GREEN,
                        borderwidth=0, padding=(12, 7), font=(FONT, 10, "bold"))
        style.map("Success.TButton", background=[("active", "#124034")])
        style.configure("Side.TButton", background=PANEL, foreground=TEXT,
                        borderwidth=0, focusthickness=0, padding=(13, 9), anchor="w")
        style.map("Side.TButton", background=[("active", PANEL2)],
                  foreground=[("active", TEXT)])
        style.configure("SideAccent.TButton", background=ACCENT_DK, foreground="#04121a",
                        borderwidth=0, padding=(13, 10), anchor="w",
                        font=(FONT, 10, "bold"))
        style.map("SideAccent.TButton",
                  background=[("active", ACCENT), ("pressed", "#67e8f9")])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, borderwidth=0, rowheight=32, font=(FONT, 10))
        style.configure("Treeview.Heading", background=BG_ALT, foreground=MUTED,
                        borderwidth=0, relief="flat", font=(FONT, 8, "bold"),
                        padding=(8, 9))
        style.map("Treeview.Heading", background=[("active", PANEL2)],
                  foreground=[("active", TEXT)])
        style.map("Treeview", background=[("selected", "#0f3a4a")],
                  foreground=[("selected", "#ffffff")])
        style.configure("TEntry", fieldbackground=PANEL2, foreground=TEXT,
                        borderwidth=0, insertcolor=ACCENT, padding=7)
        style.configure("TCombobox", fieldbackground=PANEL2, background=PANEL2,
                        foreground=TEXT, borderwidth=0, arrowcolor=MUTED, padding=5)
        style.map("TCombobox",
                  fieldbackground=[("readonly", PANEL2), ("active", PANEL2)],
                  foreground=[("readonly", TEXT)],
                  selectbackground=[("readonly", PANEL2)],
                  selectforeground=[("readonly", TEXT)])
        self.root.option_add("*TCombobox*Listbox.background", PANEL2)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT_DK)
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#04121a")
        style.configure("TSpinbox", fieldbackground=PANEL2, foreground=TEXT,
                        borderwidth=0, arrowcolor=MUTED, padding=5)
        style.configure("TCheckbutton", background=BG, foreground=TEXT)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("Panel.TCheckbutton", background=PANEL, foreground=TEXT)
        style.map("Panel.TCheckbutton", background=[("active", PANEL)])
        style.configure("Vertical.TScrollbar", background=PANEL2, troughcolor=BG_ALT,
                        borderwidth=0, arrowcolor=MUTED)
        style.configure("Horizontal.TScrollbar", background=PANEL2, troughcolor=BG_ALT,
                        borderwidth=0, arrowcolor=MUTED)
        style.configure("TSeparator", background=BORDER)

    # -- layout --------------------------------------------------------------
    def _build(self) -> None:
        self.root.title("netcut — LAN control")
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        width = min(1408, max(1100, screen_w - 40))
        height = min(900, max(640, screen_h - 90))
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(1100, 640)
        self.root.configure(bg=BG)
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(1, weight=1)

        self._build_sidebar()
        self._build_main()
        self._bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _bind_shortcuts(self) -> None:
        self.root.bind("<Control-f>", self._focus_search)
        self.root.bind("<Control-r>", lambda _e: self.request_scan())
        self.root.bind("<Control-e>", lambda _e: self.export())
        self.root.bind("<F5>", lambda _e: self.request_scan())
        self.root.bind("<Escape>", self._escape)
        self.tree.bind("<space>", lambda _e: self.toggle_pause())
        self.tree.bind("<Control-c>", lambda _e: self.copy_ip())

    def _focus_search(self, _event=None) -> None:
        self._search.focus_set()
        self._search.select_range(0, "end")
        return "break"

    def _escape(self, _event=None) -> None:
        if self.search_var.get():
            self.search_var.set("")
        else:
            self.tree.focus_set()

    def _build_sidebar(self) -> None:
        side = tk.Frame(self.root, bg=SIDEBAR, width=236)
        side.grid(row=0, column=0, sticky="ns")
        side.grid_propagate(False)
        side.pack_propagate(False)

        brand = tk.Frame(side, bg=SIDEBAR)
        brand.pack(fill="x", padx=18, pady=(18, 14))
        logo = tk.Canvas(brand, width=40, height=40, bg=SIDEBAR, highlightthickness=0)
        logo.pack(side="left", padx=(0, 10))
        self._draw_logo(logo)
        text = tk.Frame(brand, bg=SIDEBAR)
        text.pack(side="left")
        word = tk.Frame(text, bg=SIDEBAR)
        word.pack(anchor="w")
        tk.Label(word, text="netcut", bg=SIDEBAR, fg=TEXT,
                 font=(FONT, 21, "bold")).pack(side="left")
        tk.Label(word, text=".", bg=SIDEBAR, fg=ACCENT,
                 font=(FONT, 21, "bold")).pack(side="left")
        tk.Label(text, text="L A N   C O N T R O L", bg=SIDEBAR, fg=MUTED,
                 font=(FONT, 7, "bold")).pack(anchor="w", pady=(1, 0))

        card = tk.Frame(side, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", padx=14, pady=(0, 12))
        tk.Frame(card, bg=ACCENT, height=2).pack(fill="x")
        inner = tk.Frame(card, bg=PANEL)
        inner.pack(fill="x", padx=12, pady=(9, 11))
        top = tk.Frame(inner, bg=PANEL)
        top.pack(fill="x")
        tk.Label(top, text="CONNECTED TO", bg=PANEL, fg=MUTED,
                 font=(FONT, 7, "bold")).pack(side="left")
        self.link_dot = tk.Label(top, text="●", bg=PANEL, fg=GREEN, font=(FONT, 8))
        self.link_dot.pack(side="right")
        tk.Label(inner, text=self._wifi_label(), bg=PANEL, fg=TEXT,
                 font=(FONT, 11, "bold"), anchor="w").pack(fill="x", pady=(1, 4))
        tk.Label(inner, text=f"{self.engine.cfg.ip} / {self.engine.cfg.netmask}",
                 bg=PANEL, fg=ACCENT, font=(MONO, 9)).pack(anchor="w")
        tk.Label(inner, text=f"gateway {self.engine.cfg.gateway_ip}",
                 bg=PANEL, fg=MUTED, font=(MONO, 8)).pack(anchor="w", pady=(1, 0))
        tk.Label(inner, text=self.engine.cfg.mac, bg=PANEL, fg=DIM,
                 font=(MONO, 8)).pack(anchor="w")

        self.scan_btn = ttk.Button(side, text="Scan LAN", style="SideAccent.TButton",
                                   command=self.request_scan)
        self.scan_btn.pack(fill="x", padx=14, pady=(0, 6))
        self.deep_btn = ttk.Button(side, text="Deep Scan (names)", style="Side.TButton",
                                   command=self.request_deep_scan)
        self.deep_btn.pack(fill="x", padx=14, pady=(0, 14))

        tk.Label(side, text="CONTROLS", bg=SIDEBAR, fg=DIM,
                 font=(FONT, 7, "bold")).pack(anchor="w", padx=18, pady=(0, 5))
        self.pause_btn = ttk.Button(side, text="Pause Control", style="Side.TButton",
                                    command=self.toggle_pause)
        self.pause_btn.pack(fill="x", padx=14, pady=2)
        self.resume_all_btn = ttk.Button(side, text="Resume All", style="Side.TButton",
                                         command=self.release_all)
        self.resume_all_btn.pack(fill="x", padx=14, pady=2)
        self.protect_btn = ttk.Button(side, text="Protect: Off", style="Side.TButton",
                                      command=self.toggle_protect)
        self.protect_btn.pack(fill="x", padx=14, pady=2)

        bottom = tk.Frame(side, bg=SIDEBAR)
        bottom.pack(side="bottom", fill="x", padx=14, pady=12)
        ttk.Button(bottom, text="Settings", style="Side.TButton",
                   command=self.open_settings).pack(fill="x", pady=(0, 6))
        tk.Label(bottom, text="v1.0.0  ·  ipv4 + ipv6", bg=SIDEBAR, fg=DIM,
                 font=(FONT, 8)).pack(anchor="center")

    def _draw_logo(self, canvas: tk.Canvas) -> None:
        canvas.create_polygon(
            20, 4, 35, 11, 32, 28, 20, 36, 8, 28, 5, 11,
            fill="#0b3340", outline="", smooth=False,
        )
        canvas.create_polygon(
            20, 7, 32, 13, 29.5, 27, 20, 33, 10.5, 27, 8, 13,
            fill=ACCENT, outline="", smooth=False,
        )
        canvas.create_polygon(
            21, 11, 26, 11, 21.5, 19, 26, 19, 17.5, 29, 20, 21, 15.5, 21,
            fill=BG, outline="", smooth=False,
        )

    def _wifi_label(self) -> str:
        if platform.system() == "Windows":
            try:
                out = subprocess.run(
                    ["netsh", "wlan", "show", "interfaces"],
                    capture_output=True, text=True, timeout=3,
                ).stdout
                match = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.MULTILINE)
                if match:
                    return match.group(1).strip()
            except Exception:
                pass
            return "Wi-Fi network"
        try:
            out = subprocess.run(
                ["iwgetid", "-r"], capture_output=True, text=True, timeout=2
            ).stdout.strip()
            if out:
                return out
        except Exception:
            pass
        return "LAN"

    def _build_main(self) -> None:
        main = tk.Frame(self.root, bg=BG)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(3, weight=1)

        strip = tk.Canvas(main, height=3, bg=BG, highlightthickness=0)
        strip.grid(row=0, column=0, sticky="ew")
        self._paint_gradient(strip, 2600, 3, ACCENT, ACCENT2)

        header = tk.Frame(main, bg=BG)
        header.grid(row=1, column=0, sticky="ew", padx=18, pady=(14, 10))
        header.grid_columnconfigure(0, weight=1)
        left = tk.Frame(header, bg=BG)
        left.grid(row=0, column=0, sticky="w")
        ttk.Label(left, text="NETWORK OVERVIEW", style="Eyebrow.TLabel").pack(anchor="w")
        ttk.Label(left, text="Devices", style="Title.TLabel").pack(anchor="w")
        self.header_state = tk.Label(left, text="● live", bg=BG, fg=GREEN,
                                     font=(FONT, 9, "bold"))
        self.header_state.pack(anchor="w", pady=(2, 0))

        right = tk.Frame(header, bg=BG)
        right.grid(row=0, column=1, sticky="e")
        searchbox = tk.Frame(right, bg=PANEL, highlightbackground=BORDER,
                             highlightthickness=1)
        searchbox.pack(side="left")
        tk.Label(searchbox, text="⌕", bg=PANEL, fg=MUTED,
                 font=(FONT, 12)).pack(side="left", padx=(9, 0))
        search = tk.Entry(searchbox, textvariable=self.search_var, width=24, bg=PANEL,
                          fg=TEXT, insertbackground=ACCENT, relief="flat", bd=0,
                          font=(FONT, 10))
        search.pack(side="left", padx=(6, 10), pady=7)
        self._search = search
        self.search_var.trace_add("write", lambda *_a: self.update_view())
        ttk.Button(right, text="Export", style="Ghost.TButton",
                   command=self.export).pack(side="left", padx=(8, 0))

        stats = tk.Frame(main, bg=BG)
        stats.grid(row=2, column=0, sticky="ew", padx=18, pady=(0, 12))
        for col in range(4):
            stats.grid_columnconfigure(col, weight=1, uniform="stats")
        self.stat_devices = self._stat_card(stats, 0, "DEVICES", "0", ACCENT)
        self.stat_controlled = self._stat_card(stats, 1, "CONTROLLED", "0", RED)
        self.stat_throttled = self._stat_card(stats, 2, "THROTTLED", "0", AMBER)
        self.stat_traffic = self._stat_card(stats, 3, "TRAFFIC · KB/S", "↓ 0  ↑ 0",
                                            GREEN, size=15)

        table_frame = tk.Frame(main, bg=PANEL, highlightbackground=BORDER,
                               highlightthickness=1)
        table_frame.grid(row=3, column=0, sticky="nsew", padx=18)
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        columns = ("name", "type", "ip", "vendor", "mac", "state", "down", "up", "ping", "limit")
        headings = {
            "name": "Name", "type": "Type", "ip": "IP", "vendor": "Vendor",
            "mac": "MAC", "state": "State", "down": "Down", "up": "Up",
            "ping": "Ping", "limit": "Limit",
        }
        widths = {
            "name": 150, "type": 96, "ip": 100, "vendor": 120, "mac": 120,
            "state": 78, "down": 60, "up": 60, "ping": 48, "limit": 54,
        }
        self.tree = ttk.Treeview(table_frame, columns=columns, show="tree headings",
                                 selectmode="browse")
        self.tree.column("#0", width=38, minwidth=38, stretch=False, anchor="center")
        self.tree.heading("#0", text="")
        for col in columns:
            anchor = "w" if col in ("name", "type", "ip", "vendor", "mac") else "center"
            self.tree.heading(col, text=headings[col],
                              command=lambda c=col: self.sort_by(c))
            self.tree.column(col, width=widths[col], anchor=anchor,
                             stretch=col in ("name", "vendor"))
        self.tree.tag_configure("cut", foreground=RED)
        self.tree.tag_configure("limited", foreground=AMBER)
        self.tree.tag_configure("trusted", foreground=GREEN)
        self.tree.tag_configure("priority", foreground=ACCENT)
        self.tree.tag_configure("protected", foreground=BLUE)
        self.tree.tag_configure("online", foreground=TEXT)
        self.tree.tag_configure("hover", background="#152234")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self.toggle_selected())
        self.tree.bind("<Button-3>", self._show_menu)
        self.tree.bind("<Delete>", lambda _e: self.cut_selected())
        self.tree.bind("<Return>", lambda _e: self.toggle_selected())
        self.tree.bind("<Motion>", self._on_hover)
        self.tree.bind("<Leave>", lambda _e: self._clear_hover())

        self.dot_images = {
            "protected": self._make_dot(BLUE),
            "cut": self._make_dot(RED),
            "limited": self._make_dot(AMBER),
            "trusted": self._make_dot(GREEN),
            "priority": self._make_dot(ACCENT),
            "online": self._make_dot(MUTED),
        }

        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        hscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.hscroll = hscroll
        self.tree.configure(yscrollcommand=scroll.set, xscrollcommand=hscroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        hscroll.grid(row=1, column=0, sticky="ew")

        self.menu = tk.Menu(self.root, tearoff=0, bg=PANEL2, fg=TEXT,
                            activebackground=ACCENT_DK, activeforeground="#04121a",
                            borderwidth=0)
        self.menu.add_command(label="Cut", command=self.cut_selected)
        self.menu.add_command(label="Resume", command=self.resume_selected)
        self.menu.add_separator()
        for kbps in (64, 256, 1024, 4096):
            self.menu.add_command(label=f"Limit to {kbps} kbps",
                                  command=lambda k=kbps: self.limit_selected(k))
        self.menu.add_command(label="Remove limit (cut)",
                              command=lambda: self.limit_selected(0))
        self.menu.add_separator()
        self.menu.add_command(label="Cut for 60 seconds",
                              command=lambda: self.cut_for_selected(60))
        self.menu.add_command(label="Cut for 5 minutes",
                              command=lambda: self.cut_for_selected(300))
        self.menu.add_command(label="Cut for 15 minutes",
                              command=lambda: self.cut_for_selected(900))
        self.menu.add_separator()
        self.menu.add_command(label="Ping", command=self.ping_selected)
        self.menu.add_command(label="Wake-on-LAN", command=self.wake_selected)
        self.menu.add_separator()
        self.menu.add_command(label="Whitelist / un-whitelist",
                              command=self.toggle_whitelist)
        self.menu.add_command(label="Priority / un-prioritize",
                              command=self.toggle_priority)
        self.menu.add_command(label="Copy IP", command=self.copy_ip)
        self.menu.add_command(label="Copy MAC", command=self.copy_mac)
        self.menu.add_separator()
        self.menu.add_command(label="Rename…", command=self.focus_alias)

        details = tk.Frame(main, bg=PANEL, highlightbackground=BORDER,
                           highlightthickness=1)
        details.grid(row=4, column=0, sticky="ew", padx=18, pady=(10, 8))
        details.grid_columnconfigure(1, weight=1)

        avatar = tk.Canvas(details, width=60, height=60, bg=PANEL, highlightthickness=0)
        avatar.grid(row=0, column=0, rowspan=3, sticky="nw", padx=(14, 12), pady=13)
        self.avatar = avatar
        self._avatar_fill = avatar.create_oval(6, 6, 54, 54, fill=PANEL2, outline="")
        self._avatar_ring = avatar.create_oval(3, 3, 57, 57, outline=BORDER_HI, width=2)
        self.avatar_glyph = avatar.create_text(30, 30, text="?", fill=MUTED,
                                               font=(FONT, 18, "bold"))

        info = tk.Frame(details, bg=PANEL)
        info.grid(row=0, column=1, rowspan=2, sticky="nw", pady=(13, 0))
        ttk.Label(info, textvariable=self.detail_title, style="H1.TLabel").pack(anchor="w")
        ttk.Label(info, textvariable=self.detail_meta,
                  style="PanelMuted.TLabel").pack(anchor="w", pady=(2, 0))
        chip_row = tk.Frame(info, bg=PANEL)
        chip_row.pack(anchor="w", pady=(7, 0))
        self.state_chip = tk.Label(chip_row, text="online", bg=PANEL2, fg=GREEN,
                                   padx=9, pady=2, font=(FONT, 8, "bold"))
        self.state_chip.pack(side="left")
        self.v6_chip = tk.Label(chip_row, text="ipv6", bg=PANEL2, fg=ACCENT,
                                padx=9, pady=2, font=(FONT, 8, "bold"))
        self.v6_chip.pack(side="left", padx=(6, 0))
        self.v6_chip.pack_forget()

        form = tk.Frame(details, bg=PANEL)
        form.grid(row=0, column=2, rowspan=2, sticky="e", padx=(12, 14), pady=(13, 0))
        alias_row = tk.Frame(form, bg=PANEL)
        alias_row.pack(fill="x")
        tk.Label(alias_row, text="Name", bg=PANEL, fg=MUTED, width=5,
                 anchor="w").pack(side="left")
        self.alias_entry = ttk.Entry(alias_row, textvariable=self.alias_var, width=14)
        self.alias_entry.pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Button(alias_row, text="Save", style="Ghost.TButton",
                   command=self.save_alias).pack(side="left")
        limit_row = tk.Frame(form, bg=PANEL)
        limit_row.pack(fill="x", pady=(6, 0))
        tk.Label(limit_row, text="Limit", bg=PANEL, fg=MUTED, width=5,
                 anchor="w").pack(side="left")
        ttk.Entry(limit_row, textvariable=self.limit_var, width=8).pack(side="left", padx=(4, 4))
        tk.Label(limit_row, text="kbps", bg=PANEL, fg=MUTED).pack(side="left")
        ttk.Button(limit_row, text="Apply", style="Accent.TButton",
                   command=self.apply_limit).pack(side="left", padx=(8, 0))
        tk.Label(limit_row, text="0 = cut", bg=PANEL, fg=DIM,
                 font=(FONT, 8)).pack(side="left", padx=(8, 0))

        action_row = tk.Frame(details, bg=PANEL)
        action_row.grid(row=2, column=0, columnspan=3, sticky="ew", padx=14,
                        pady=(6, 12))
        ttk.Button(action_row, text="Cut", style="Danger.TButton",
                   command=self.cut_selected).pack(side="left")
        ttk.Button(action_row, text="Resume", style="Success.TButton",
                   command=self.resume_selected).pack(side="left", padx=6)
        ttk.Button(action_row, text="Ping", style="Ghost.TButton",
                   command=self.ping_selected).pack(side="left", padx=(0, 6))
        ttk.Button(action_row, text="Wake", style="Ghost.TButton",
                   command=self.wake_selected).pack(side="left", padx=(0, 6))
        tk.Label(action_row, text="Cut for", bg=PANEL, fg=MUTED).pack(side="left", padx=(8, 4))
        ttk.Entry(action_row, textvariable=self.cut_for_var, width=5).pack(side="left")
        tk.Label(action_row, text="s", bg=PANEL, fg=MUTED).pack(side="left", padx=(2, 4))
        ttk.Button(action_row, text="Start", style="Ghost.TButton",
                   command=self.apply_timed_cut).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(action_row, text="Never cut", variable=self.whitelist_var,
                        style="Panel.TCheckbutton",
                        command=self.apply_whitelist).pack(side="left", padx=6)
        ttk.Checkbutton(action_row, text="Priority", variable=self.priority_var,
                        style="Panel.TCheckbutton",
                        command=self.apply_priority).pack(side="left", padx=6)
        ttk.Button(action_row, text="Copy IP", style="Ghost.TButton",
                   command=self.copy_ip).pack(side="right", padx=4)
        ttk.Button(action_row, text="Copy MAC", style="Ghost.TButton",
                   command=self.copy_mac).pack(side="right")

        log_frame = tk.Frame(main, bg=BG)
        log_frame.grid(row=5, column=0, sticky="ew", padx=18, pady=(0, 14))
        log_header = tk.Frame(log_frame, bg=BG)
        log_header.pack(fill="x", pady=(0, 4))
        tk.Label(log_header, text="ACTIVITY", bg=BG, fg=MUTED,
                 font=(FONT, 8, "bold")).pack(side="left")
        ttk.Button(log_header, text="Reset counters", style="Ghost.TButton",
                   command=self.reset_counters).pack(side="right")
        ttk.Button(log_header, text="Clear", style="Ghost.TButton",
                   command=self.clear_log).pack(side="right", padx=(0, 6))
        self.log_widget = ScrolledText(log_frame, height=5, state="disabled",
                                       wrap="word", bg=BG_ALT, fg=MUTED,
                                       insertbackground=TEXT, relief="flat",
                                       borderwidth=0, font=(MONO, 9))
        self.log_widget.pack(fill="x", pady=(0, 0))
        for name, color in (("t", DIM), ("ok", GREEN), ("err", RED),
                            ("act", ACCENT), ("warn", AMBER), ("msg", TEXT)):
            self.log_widget.tag_configure(name, foreground=color)

    def _paint_gradient(self, canvas: tk.Canvas, width: int, height: int,
                        start: str, end: str) -> None:
        try:
            r1, g1, b1 = (v >> 8 for v in self.root.winfo_rgb(start))
            r2, g2, b2 = (v >> 8 for v in self.root.winfo_rgb(end))
        except tk.TclError:
            return
        for x in range(width):
            t = x / max(1, width - 1)
            color = f"#{int(r1 + (r2 - r1) * t):02x}{int(g1 + (g2 - g1) * t):02x}{int(b1 + (b2 - b1) * t):02x}"
            canvas.create_line(x, 0, x, height, fill=color)

    def _make_dot(self, color: str, size: int = 11) -> tk.PhotoImage:
        image = tk.PhotoImage(width=size, height=size)
        radius = (size - 1) / 2
        for y in range(size):
            for x in range(size):
                if (x - radius) ** 2 + (y - radius) ** 2 <= radius ** 2:
                    image.put(color, (x, y))
        return image

    def _stat_card(self, parent, col: int, label: str, value: str,
                   color: str, size: int = 18) -> dict:
        card = tk.Frame(parent, bg=PANEL, highlightbackground=BORDER,
                        highlightthickness=1)
        card.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 8, 0))
        tk.Frame(card, bg=color, width=3).pack(side="left", fill="y")
        body = tk.Frame(card, bg=PANEL)
        body.pack(side="left", fill="both", expand=True, padx=12, pady=9)
        val = tk.Label(body, text=value, bg=PANEL, fg=TEXT,
                       font=(FONT, size, "bold"), anchor="w")
        val.pack(anchor="w")
        lbl = tk.Label(body, text=label, bg=PANEL, fg=MUTED,
                       font=(FONT, 7, "bold"), anchor="w")
        lbl.pack(anchor="w", pady=(1, 0))
        return {"value": val, "label": lbl, "card": card}

    def _on_hover(self, event) -> None:
        iid = self.tree.identify_row(event.y)
        if iid == self._hover_iid:
            return
        self._clear_hover()
        self._hover_iid = iid or None
        if not iid:
            return
        tags = self.tree.item(iid, "tags")
        tags = tuple(tags) if not isinstance(tags, str) else tuple(tags.split())
        if "hover" not in tags:
            self.tree.item(iid, tags=tags + ("hover",))

    def _clear_hover(self) -> None:
        iid = self._hover_iid
        self._hover_iid = None
        if iid and self.tree.exists(iid):
            tags = self.tree.item(iid, "tags")
            tags = tuple(tags) if not isinstance(tags, str) else tuple(tags.split())
            self.tree.item(iid, tags=tuple(t for t in tags if t != "hover"))

    # -- logging / status ----------------------------------------------------
    def log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        low = message.lower()
        if any(k in low for k in ("fail", "error", "did not", "refusing",
                                  "unavailable", "invalid", "unknown")):
            tag = "err"
        elif any(k in low for k in ("cut", "limited", "paused", "resumed",
                                    "renamed", "wake")):
            tag = "act"
        elif any(k in low for k in ("scan complete", "exported", "protection on",
                                    "copied", "answered", "settings")):
            tag = "ok"
        elif "scanning" in low or low.startswith("pinging"):
            tag = "warn"
        else:
            tag = "msg"
        self.log_widget.configure(state="normal")
        self.log_widget.insert("end", f"{stamp}  ", "t")
        self.log_widget.insert("end", f"{message}\n", tag)
        self.log_widget.see("end")
        self.log_widget.configure(state="disabled")

    def clear_log(self) -> None:
        self.log_widget.configure(state="normal")
        self.log_widget.delete("1.0", "end")
        self.log_widget.configure(state="disabled")

    # -- selection helpers ---------------------------------------------------
    def _selected(self) -> str | None:
        if self.selected_ip and self.tree.exists(self.selected_ip):
            return self.selected_ip
        selection = self.tree.selection()
        if selection:
            return selection[0]
        return None

    def display_name(self, row) -> str:
        if row["alias"]:
            return row["alias"]
        if row["hostname"]:
            return row["hostname"].split(".")[0]
        if row["protected"]:
            return "Router" if row["ip"] == self.engine.cfg.gateway_ip else "This PC"
        dtype = row["device_type"] or "Device"
        vendor = (row["vendor"] or "").split(",")[0].strip()
        if vendor:
            generic = {
                "shenzhen", "hangzhou", "guangzhou", "beijing", "shanghai",
                "chengdu", "hui", "zhou", "jiangsu", "fujian", "guangdong",
                "zhejiang", "wuhan", "suzhou", "nanjing", "technology",
                "technologies", "labs", "corporation", "inc", "co", "ltd",
            }
            tokens = [t for t in vendor.split() if t.lower().strip(".,") not in generic]
            short = tokens[0] if tokens else vendor.split()[0]
            return f"{short} {dtype}" if dtype != "Device" else f"{short} device"
        return f"{dtype} .{row['ip'].rsplit('.', 1)[-1]}"

    def _on_select(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        self.selected_ip = selection[0]
        row = self._row(self.selected_ip)
        if not row:
            return
        name = self.display_name(row)
        latency = f"   ·   {row['latency']:.0f} ms" if row.get("latency") else ""
        vendor = row["vendor"] or "unknown vendor"
        if len(vendor) > 34:
            vendor = vendor[:33] + "…"
        self.detail_title.set(name)
        self.detail_meta.set(
            f"{row['device_type']}   ·   {row['ip']}   ·   {row['mac']}   ·   "
            f"{vendor}{latency}"
        )
        self.alias_var.set(row["alias"])
        self.whitelist_var.set(row["whitelisted"])
        self.priority_var.set(row.get("priority", False))
        self.limit_var.set(f"{row['limit']:g}" if row["limit"] else "")
        self._set_avatar(row)
        if row["protected"]:
            chip_text, chip_color = "protected", BLUE
        elif row["poisoned"] and row["limit"] > 0:
            chip_text, chip_color = f"throttled · {row['limit']:g} kbps", AMBER
        elif row["poisoned"]:
            chip_text, chip_color = "cut off", RED
        elif row.get("priority"):
            chip_text, chip_color = "priority · others capped", ACCENT
        elif row["whitelisted"]:
            chip_text, chip_color = "never cut", GREEN
        else:
            chip_text, chip_color = "online", GREEN
        self.state_chip.configure(text=f"● {chip_text}", fg=chip_color)
        v6 = row.get("ipv6") or []
        if v6:
            self.v6_chip.configure(text=f"ipv6 · {v6[0]}")
            self.v6_chip.pack(side="left", padx=(6, 0))
        else:
            self.v6_chip.pack_forget()

    def _set_avatar(self, row) -> None:
        if not self.avatar:
            return
        if row["protected"]:
            color = BLUE
        elif row["poisoned"] and row["limit"] > 0:
            color = AMBER
        elif row["poisoned"]:
            color = RED
        elif row.get("priority"):
            color = ACCENT
        elif row["whitelisted"]:
            color = GREEN
        else:
            color = ACCENT
        self.avatar.itemconfigure(self._avatar_fill, fill=color)
        self.avatar.itemconfigure(self._avatar_ring, outline=color)
        glyph = {
            "Router": "R", "Camera": "C", "IoT": "I", "Printer": "P",
            "Console": "G", "TV / media": "T", "Network": "N",
            "Phone / tablet": "P", "Computer": "K", "Device": "?",
        }.get(row["device_type"], "?")
        self.avatar.itemconfigure(self.avatar_glyph, text=glyph, fill=BG)

    def _row(self, ip: str):
        for row in self.engine.snapshot():
            if row["ip"] == ip:
                return row
        return None

    # -- actions -------------------------------------------------------------
    def request_scan(self) -> None:
        self._start_scan(deep=False)

    def request_deep_scan(self) -> None:
        self._start_scan(deep=True)

    def _start_scan(self, deep: bool) -> None:
        if self.scanning:
            return
        self.scanning = True
        if self.scan_btn:
            self.scan_btn.configure(state="disabled", text="Scanning…")
        if self.deep_btn:
            self.deep_btn.configure(state="disabled")
        self.log("deep scanning (names, ~10s)…" if deep else "scanning the LAN…")
        threading.Thread(target=self._scan_job, args=(deep,), daemon=True).start()

    def _scan_job(self, deep: bool) -> None:
        try:
            before = set(self.engine.hosts)
            self.engine.scan(deep=deep)
            after = set(self.engine.hosts)
            new = sorted(
                (ip for ip in after - before),
                key=ipaddress.ip_address,
            )
            message = f"scan complete: {len(after)} devices"
            if self.first_scan_done and new:
                message += f"  ·  new: {', '.join(new)}"
            self.first_scan_done = True
            self.root.after(0, lambda: self.log(message))
        except BaseException as exc:
            error = str(exc) or exc.__class__.__name__
            self.root.after(0, lambda: self.log(f"scan failed: {error}"))
        finally:
            self.scanning = False
            self.root.after(0, self._scan_done)

    def _scan_done(self) -> None:
        if self.scan_btn:
            self.scan_btn.configure(state="normal", text="Scan LAN")
        if self.deep_btn:
            self.deep_btn.configure(state="normal")
        self.refresh()
        if not self.selected_ip:
            gateway = self.engine.cfg.gateway_ip
            if self.tree.exists(gateway):
                self.tree.selection_set(gateway)
                self.selected_ip = gateway
                self._on_select()

    def cut_selected(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.engine.set_limit(ip, 0)
        self.log(self.engine.poison(ip))
        self.refresh()

    def resume_selected(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(self.engine.release(ip))
        self.refresh()

    def release_all(self) -> None:
        results = self.engine.release_all()
        if results:
            self.log(f"resumed {len(results)} device(s); forwarding while their caches update")
        else:
            self.log("nothing was cut")
        self.refresh()

    def toggle_selected(self) -> None:
        ip = self._selected()
        if not ip:
            return
        row = self._row(ip)
        if row and row["poisoned"]:
            self.log(self.engine.release(ip))
        else:
            self.engine.set_limit(ip, 0)
            self.log(self.engine.poison(ip))
        self.refresh()

    def ping_selected(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(f"pinging {ip}…")

        def job() -> None:
            latency = self.engine.ping(ip)

            def done() -> None:
                host = self.engine.hosts.get(ip)
                if latency is None:
                    if host:
                        host.latency_ms = 0.0
                    self.log(f"{ip} did not answer")
                else:
                    if host:
                        host.latency_ms = latency
                    self.log(f"{ip} answered in {latency:.0f} ms")
                self.update_view()

            self.root.after(0, done)

        threading.Thread(target=job, daemon=True).start()

    def wake_selected(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(self.engine.wake(ip))

    def cut_for_selected(self, seconds: float) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(self.engine.cut_for(ip, seconds))
        self.refresh()

    def apply_timed_cut(self) -> None:
        try:
            seconds = float(self.cut_for_var.get() or 60)
        except ValueError:
            messagebox.showerror("netcut", "timed cut must be a number of seconds")
            return
        self.cut_for_selected(seconds)

    def apply_limit(self) -> None:
        ip = self._selected()
        if not ip:
            return
        try:
            kbps = float(self.limit_var.get() or 0)
        except ValueError:
            messagebox.showerror("netcut", "limit must be a number in kbps")
            return
        self.log(self.engine.set_limit(ip, kbps))
        self.refresh()

    def limit_selected(self, kbps: float) -> None:
        ip = self._selected()
        if not ip:
            return
        self.limit_var.set(f"{kbps:g}")
        self.log(self.engine.set_limit(ip, kbps))
        self.refresh()

    def save_alias(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(self.engine.set_alias(ip, self.alias_var.get()))
        self.refresh()

    def focus_alias(self) -> None:
        self.alias_entry.focus_set()
        self.alias_entry.select_range(0, "end")

    def toggle_whitelist(self) -> None:
        ip = self._selected()
        if not ip:
            return
        row = self._row(ip)
        value = not (row["whitelisted"] if row else False)
        self.whitelist_var.set(value)
        self.log(self.engine.set_whitelist(ip, value))
        self.refresh()

    def apply_whitelist(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(self.engine.set_whitelist(ip, self.whitelist_var.get()))
        self.refresh()

    def toggle_priority(self) -> None:
        ip = self._selected()
        if not ip:
            return
        row = self._row(ip)
        value = not (row.get("priority") if row else False)
        self.priority_var.set(value)
        self.log(self.engine.set_priority(ip, value))
        self.refresh()

    def apply_priority(self) -> None:
        ip = self._selected()
        if not ip:
            return
        self.log(self.engine.set_priority(ip, self.priority_var.get()))
        self.refresh()

    def toggle_pause(self) -> None:
        self.log(self.engine.set_paused(not self.engine.paused))
        self._sync_buttons()
        self.refresh()

    def toggle_protect(self) -> None:
        if self.engine.protect_on:
            self.engine.stop_protect()
            self.log("protection off")
        else:
            try:
                self.engine.resolve_gateway()
                self.engine.start_protect()
                self.log("protection on")
            except BaseException as exc:
                self.log(f"protection failed: {exc}")
        self._sync_buttons()

    def apply_interval(self) -> None:
        try:
            value = float(self.interval_var.get())
        except ValueError:
            return
        self.engine.interval = max(0.2, value)
        self.log(f"poison interval set to {self.engine.interval:g}s")

    def reset_counters(self) -> None:
        self.engine.reset_stats()
        self.prev.clear()
        self.log("counters reset")

    def copy_ip(self) -> None:
        ip = self._selected()
        if ip:
            self.root.clipboard_clear()
            self.root.clipboard_append(ip)
            self.log(f"copied {ip}")

    def copy_mac(self) -> None:
        ip = self._selected()
        row = self._row(ip) if ip else None
        if row:
            self.root.clipboard_clear()
            self.root.clipboard_append(row["mac"])
            self.log(f"copied {row['mac']}")

    def export(self) -> None:
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("CSV", "*.csv"), ("All files", "*.*")],
            initialfile="netcut_hosts.json",
        )
        if not path:
            return
        try:
            if path.lower().endswith(".csv"):
                self._export_csv(path)
            else:
                self.engine.export(path)
            self.log(f"exported to {path}")
        except Exception as exc:
            self.log(f"export failed: {exc}")

    def _export_csv(self, path: str) -> None:
        rows = self.engine.snapshot()
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["name", "type", "ip", "mac", "vendor", "hostname",
                             "state", "limit_kbps", "latency_ms", "rx_bytes", "tx_bytes",
                             "whitelisted"])
            for row in rows:
                writer.writerow([
                    self.display_name(row), row["device_type"], row["ip"],
                    row["mac"], row["vendor"], row["hostname"],
                    "cut" if row["poisoned"] and not row["limit"]
                    else ("limited" if row["poisoned"] else "online"),
                    row["limit"], row.get("latency", 0.0), row["rx"], row["tx"],
                    row["whitelisted"],
                ])

    def _show_menu(self, event) -> None:
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self.selected_ip = iid
        self._on_select()
        try:
            self.menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.menu.grab_release()

    # -- sorting / refresh ---------------------------------------------------
    def sort_by(self, col: str) -> None:
        if self.sort_col == col:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_col = col
            self.sort_desc = False
        self.refresh()

    def _ordered(self, rows: list[dict]) -> list[dict]:
        col = self.sort_col

        def value(row):
            if col == "name":
                return self.display_name(row).lower()
            if col == "type":
                return row["device_type"].lower()
            if col == "ip":
                return ipaddress.ip_address(row["ip"])
            if col == "vendor":
                return (row["vendor"] or "zzz").lower()
            if col == "mac":
                return row["mac"]
            if col == "state":
                if row["protected"]:
                    return "0protected"
                if row["poisoned"] and row["limit"]:
                    return "1limited"
                if row["poisoned"]:
                    return "2cut"
                if row["whitelisted"]:
                    return "3trusted"
                return "4online"
            if col == "down":
                return self.rates.get(row["ip"], (0.0, 0.0))[0]
            if col == "up":
                return self.rates.get(row["ip"], (0.0, 0.0))[1]
            if col == "ping":
                return row.get("latency") or 9999.0
            if col == "limit":
                return row["limit"]
            return row["ip"]

        return sorted(rows, key=value, reverse=self.sort_desc)

    def refresh(self) -> None:
        self.update_view()

    def _tick(self) -> None:
        if self.closing:
            return
        self.update_view()
        self.root.after(1000, self._tick)

    def update_view(self) -> None:
        if self.closing:
            return
        now = time.monotonic()
        rows = self.engine.snapshot()
        units = self.rate_units.get()
        for row in rows:
            old = self.prev.get(row["ip"])
            if old:
                dt = now - old[0]
                down = (row["rx"] - old[1]) / dt if dt > 0 else 0.0
                up = (row["tx"] - old[2]) / dt if dt > 0 else 0.0
            else:
                down = up = 0.0
            self.prev[row["ip"]] = (now, row["rx"], row["tx"])
            self.rates[row["ip"]] = (down, up)

        query = self.search_var.get().strip().lower()
        if query:
            rows = [
                row for row in rows
                if query in row["ip"].lower()
                or query in row["mac"].lower()
                or query in (row["alias"] or "").lower()
                or query in (row["hostname"] or "").lower()
                or query in (row["vendor"] or "").lower()
                or query in row["device_type"].lower()
                or query in self.display_name(row).lower()
            ]
        rows = self._ordered(rows)

        selected = self.selected_ip
        yview = self.tree.yview()[0] if self.tree.get_children() else 0.0
        existing = set(self.tree.get_children())
        seen: set[str] = set()
        for position, row in enumerate(rows):
            ip = row["ip"]
            seen.add(ip)
            down, up = self.rates.get(ip, (0.0, 0.0))
            if row["protected"]:
                state, tag = ("gateway" if ip == self.engine.cfg.gateway_ip else "self"), "protected"
            elif row["poisoned"] and row["limit"] > 0:
                state, tag = f"limit {row['limit']:g}k", "limited"
            elif row["poisoned"]:
                state, tag = "cut", "cut"
            elif row.get("priority"):
                state, tag = "priority", "priority"
            elif row["whitelisted"]:
                state, tag = "trusted", "trusted"
            else:
                state, tag = "online", "online"
            item_tags = (tag, "hover") if self._hover_iid == ip else (tag,)
            values = (
                self.display_name(row),
                row["device_type"],
                ip,
                row["vendor"] or "—",
                row["mac"],
                state,
                human_rate(down, units),
                human_rate(up, units),
                f"{row['latency']:.0f}" if row.get("latency") else "—",
                f"{row['limit']:g}k" if row["limit"] else "—",
            )
            if self.tree.exists(ip):
                self.tree.item(ip, values=values, tags=item_tags,
                               image=self.dot_images.get(tag, self.dot_images["online"]))
            else:
                self.tree.insert("", position, iid=ip, values=values, tags=item_tags,
                                 image=self.dot_images.get(tag, self.dot_images["online"]))
            self.tree.move(ip, "", position)
        for iid in existing - seen:
            self.tree.delete(iid)
        self.root.after_idle(self._sync_hscroll)

        if selected and self.tree.exists(selected):
            self.tree.selection_set(selected)
        self.tree.yview_moveto(yview)

        total = len(rows)
        controlled = sum(1 for r in rows if r["poisoned"])
        throttled = sum(1 for r in rows if r["poisoned"] and r["limit"] > 0)
        total_down = sum(v[0] for v in self.rates.values())
        total_up = sum(v[1] for v in self.rates.values())
        self.stat_devices["value"].configure(text=str(total))
        self.stat_controlled["value"].configure(text=str(controlled))
        self.stat_throttled["value"].configure(text=str(throttled))
        self.stat_traffic["value"].configure(
            text=f"↓ {human_rate(total_down, units)}  ↑ {human_rate(total_up, units)}")
        self.stat_traffic["label"].configure(text=f"TRAFFIC · {units}")
        if self.scanning:
            self.header_state.configure(text="● scanning", fg=AMBER)
        elif self.engine.paused:
            self.header_state.configure(text="● paused", fg=AMBER)
        else:
            self.header_state.configure(text="● live", fg=GREEN)

        self._sync_buttons()
        if selected and self.tree.exists(selected):
            self._on_select()

        if not self.ping_running and now - self.last_ping_at > 30:
            targets = [r["ip"] for r in rows if not r["protected"]]
            if targets:
                self.last_ping_at = now
                self.ping_running = True
                threading.Thread(target=self._ping_all, args=(targets,), daemon=True).start()

        if self.auto_scan.get() and not self.scanning:
            if now - self.last_auto_scan >= max(5, int(self.auto_scan_secs.get())):
                self.last_auto_scan = now
                self.request_scan()

    def _sync_hscroll(self) -> None:
        if self.closing:
            return
        try:
            first, last = self.tree.xview()
        except tk.TclError:
            return
        if last - first >= 0.999:
            self.hscroll.grid_remove()
        else:
            self.hscroll.grid(row=1, column=0, sticky="ew")

    def _ping_all(self, ips: list[str]) -> None:
        try:
            for ip in ips:
                if self.closing:
                    return
                latency = self.engine.ping(ip, timeout=0.6)
                host = self.engine.hosts.get(ip)
                if host is not None:
                    host.latency_ms = latency or 0.0
        finally:
            self.ping_running = False

    def _sync_buttons(self) -> None:
        if self.pause_btn:
            self.pause_btn.configure(
                text="Resume Control" if self.engine.paused else "Pause Control")
        if self.protect_btn:
            self.protect_btn.configure(
                text=f"Protect: {'On' if self.engine.protect_on else 'Off'}")
        if self.scan_btn and not self.scanning:
            self.scan_btn.configure(text="Scan LAN")

    def open_settings(self) -> None:
        if self.settings_win is not None:
            try:
                if self.settings_win.winfo_exists():
                    self.settings_win.lift()
                    self.settings_win.focus_force()
                    return
            except tk.TclError:
                pass
        win = tk.Toplevel(self.root)
        self.settings_win = win
        win.title("Settings")
        win.configure(bg=BG)
        win.resizable(False, False)
        win.transient(self.root)
        try:
            win.grab_set()
        except tk.TclError:
            pass
        width, height = 520, 430
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - width) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - height) // 2)
        win.geometry(f"{width}x{height}+{x}+{y}")
        win.protocol("WM_DELETE_WINDOW", win.destroy)
        win.bind("<Escape>", lambda _e: win.destroy())

        tk.Frame(win, bg=ACCENT, height=3).pack(fill="x")
        tk.Label(win, text="Settings", bg=BG, fg=TEXT,
                 font=(FONT, 17, "bold")).pack(anchor="w", padx=18, pady=(14, 1))
        tk.Label(win, text="Tune scanning, units and auto-refresh.", bg=BG,
                 fg=MUTED, font=(FONT, 9)).pack(anchor="w", padx=18)

        body = tk.Frame(win, bg=PANEL, highlightbackground=BORDER,
                        highlightthickness=1)
        body.pack(fill="both", expand=True, padx=16, pady=12)

        def field(title: str, hint: str):
            block = tk.Frame(body, bg=PANEL)
            block.pack(fill="x", padx=14, pady=(11, 0))
            tk.Label(block, text=title, bg=PANEL, fg=TEXT,
                     font=(FONT, 10, "bold")).pack(anchor="w")
            tk.Label(block, text=hint, bg=PANEL, fg=DIM, font=(FONT, 8),
                     wraplength=440, justify="left").pack(anchor="w", pady=(1, 0))
            controls = tk.Frame(block, bg=PANEL)
            controls.pack(anchor="w", fill="x", pady=(5, 0))
            return controls

        controls = field("Poison interval",
                         "How often ARP and IPv6 NDP frames are re-sent. Default 1.5 s.")
        ttk.Entry(controls, textvariable=self.interval_var, width=8).pack(side="left")
        ttk.Button(controls, text="Set", style="Ghost.TButton",
                   command=self.apply_interval).pack(side="left", padx=(6, 6))
        tk.Label(controls, text="seconds", bg=PANEL, fg=MUTED).pack(side="left")

        controls = field("Traffic units",
                         "Used by the Down/Up columns and the traffic card.")
        units = ttk.Combobox(controls, textvariable=self.rate_units,
                             values=("KB/s", "Mb/s", "B/s"), width=9,
                             state="readonly")
        units.pack(side="left")
        units.bind("<<ComboboxSelected>>", lambda _e: self.update_view())

        controls = field("Auto rescan",
                         "Refresh the device list automatically while open.")
        ttk.Checkbutton(controls, text="Enabled",
                        variable=self.auto_scan).pack(side="left")
        ttk.Spinbox(controls, from_=5, to=3600, increment=5, width=6,
                    textvariable=self.auto_scan_secs).pack(side="left", padx=(8, 4))
        tk.Label(controls, text="seconds", bg=PANEL, fg=MUTED).pack(side="left")

        controls = field(
            "Vendor database",
            f"{len(self.engine.oui):,} OUI prefixes loaded. Add "
            "data/nmap-mac-prefixes for full coverage.",
        )
        tk.Label(controls,
                 text="Ctrl+F search  ·  Ctrl+R scan  ·  Ctrl+E export  ·  Space pause",
                 bg=PANEL, fg=MUTED, font=(FONT, 8)).pack(anchor="w")

        footer = tk.Frame(win, bg=BG)
        footer.pack(fill="x", padx=16, pady=(0, 14))
        ttk.Button(footer, text="Close", style="Accent.TButton",
                   command=win.destroy).pack(side="right")
        tk.Label(footer, text="netcut v1.0.0", bg=BG, fg=DIM,
                 font=(FONT, 8)).pack(side="left")

    def on_close(self) -> None:
        if not self.closing:
            cut = [h for h in self.engine.hosts.values() if h.poisoned]
            if cut:
                from tkinter import messagebox
                answer = messagebox.askyesnocancel(
                    "Devices still controlled",
                    f"{len(cut)} device(s) are still cut or throttled.\n\n"
                    "Yes: release them and quit.\n"
                    "No: quit and leave them controlled.\n\n"
                    "Note: on Wi-Fi networks that block MAC spoofing, a device "
                    "may keep using this PC (or stay offline) until it reconnects, "
                    "even after release.",
                    parent=self.root,
                )
                if answer is None:
                    return
                if answer:
                    self.engine.release_all()
        self.closing = True
        try:
            self.engine.shutdown()
        finally:
            self.root.destroy()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(prog="netcut_gui.py")
    parser.add_argument("--iface", help="interface name")
    parser.add_argument("--cidr", help="scan range, e.g. 192.168.1.0/24")
    parser.add_argument("--oui", help="path to IEEE / nmap OUI file")
    parser.add_argument("--interval", type=float, default=1.5)
    args = parser.parse_args()

    oui = load_oui_csv(args.oui) if args.oui else {}
    try:
        _require_privilege()
        cfg = detect_network(args.cidr, args.iface)
    except SystemExit as exc:
        _fatal(str(exc))
        return
    except Exception as exc:  # missing Npcap, no adapter, etc.
        _fatal(
            "netcut could not open the network adapter.\n\n"
            f"{exc}\n\n"
            "On Windows install Npcap from https://npcap.com/#download "
            "(tick 'WinPcap API-compatible Mode'), then run netcut as "
            "administrator."
        )
        return

    root = tk.Tk()
    App(root, cfg, args.interval, oui)
    root.mainloop()


def _fatal(message: str) -> None:
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("netcut", message)
        root.destroy()
    except Exception:
        sys.stderr.write(message + "\n")


if __name__ == "__main__":
    main()
