"""
NetFire DNS v3.9 — Premium GUI
CustomTkinter dark-mode interface.
Features: DNS preset switcher, Voice Region Ping Matrix, Heartbeat Guard,
          System Tray minimization, auto DNS restore on exit.
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox
import threading
import math
import dataclasses
import re
import datetime
import time
import sys
import os

# ─── Asset Resolution ────────────────────────────────────────────────────────────

if getattr(sys, "frozen", False):
    _BASE_DIR = sys._MEIPASS
else:
    _BASE_DIR = os.path.dirname(os.path.abspath(__file__))

ASSETS_DIR = os.path.join(_BASE_DIR, "assets")
ICO_PATH   = os.path.join(ASSETS_DIR, "app_icon.ico")
PNG_PATH   = os.path.join(ASSETS_DIR, "app_icon.png")

# ─── Tray Support ────────────────────────────────────────────────────────────────

try:
    import pystray
    from pystray import MenuItem as TrayItem
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:
    HAS_TRAY = False

# ─── App Modules ─────────────────────────────────────────────────────────────────

import atexit
import signal

import dns_manager
import version
import connection_checker
import admin_utils
import heartbeat_guard
import dns_benchmark
import dpi_bypass
import dpi_engine
import doh_proxy
import diagnostics
import strategy_finder
import leak_test
import network_memory
import updater
import fire_fx
import app_log
import split_dns
import logging
import platform
import webbrowser

# ─── Theme ────────────────────────────────────────────────────────────────────────

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Premium dark palette — fire accent
BG           = "#100C0B"     # App background
PANEL        = "#18120F"     # Card background
PANEL_HOVER  = "#211813"     # Card hover
SURFACE      = "#241A15"     # Elevated surface (inputs, inner cards)
BORDER       = "#35251C"     # Subtle borders
BORDER_GLOW  = "#4E3527"     # Lighter border for focus

ACCENT      = "#E8590C"     # Fire orange primary
ACCENT_DIM  = "#B9460A"     # Accent dimmed/hover
ACCENT_GLOW = "#FF8A4C"     # Accent glow/light
ACCENT_BG   = "#2A1409"     # Accent-tinted surface

EMBER        = "#FFB55C"     # Ember accent (console, highlights)
EMBER_DIM    = "#D98B32"     # Ember hover

GREEN        = "#23A55A"     # Success / active
GREEN_DIM    = "#1A7D42"     # Green hover
GREEN_BG     = "#0C2E1B"     # Green tinted card

RED          = "#DA373C"     # Error / disconnect
RED_DIM      = "#A12328"     # Red hover
RED_BG       = "#2D0B0D"     # Red tinted card

GOLD         = "#F0B132"     # Warning
GOLD_BG      = "#2A2008"     # Gold tinted
PURPLE       = "#A78BFA"     # Quad9 accent
PURPLE_BG    = "#1A1230"     # Purple tinted

TEXT         = "#F7F0EA"     # Primary text (bright white)
TEXT_DIM     = "#CDBFB4"     # Secondary text
TEXT_MUTED   = "#968679"     # Tertiary/muted text
TEXT_FAINT   = "#54463D"     # Very muted (borders in text form)

CONSOLE_BG   = "#0A0605"     # Console background

# Typography
FONT_TITLE   = ("Segoe UI Variable Display", 28)  # Hero title
FONT_H1      = ("Segoe UI Variable", 18)           # Section headers
FONT_H2      = ("Segoe UI Variable", 14)           # Card titles
FONT_BODY    = ("Segoe UI Variable", 12)            # Body text
FONT_SMALL   = ("Segoe UI Variable", 11)            # Small text
FONT_TINY    = ("Segoe UI Variable", 10)            # Labels
FONT_MONO    = ("Cascadia Code", 12)                # Monospace / console
FONT_MONO_SM = ("Cascadia Code", 11)                # Small mono
FONT_BTN     = ("Segoe UI Variable", 14)            # Button text


# ─── Tray Icon ────────────────────────────────────────────────────────────────────

def _load_tray_icon(size: int = 128):
    """Load the app icon PNG for tray with high resolution, fallback to generated icon."""
    if os.path.exists(PNG_PATH):
        try:
            return Image.open(PNG_PATH).convert("RGBA").resize((size, size), Image.LANCZOS)
        except Exception:
            pass
    # Fallback
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([2, 2, size-2, size-2], radius=size//4, fill="#E8590C")
    d.polygon([(size*0.5, size*0.2), (size*0.3, size*0.55), (size*0.5, size*0.55),
               (size*0.45, size*0.8), (size*0.7, size*0.45), (size*0.5, size*0.45)], fill="#FFF")
    return img


def should_restore_on_exit(auto_restore: bool, was_local_doh: bool,
                           adapter_state: dict | None = None) -> bool:
    """
    Decide whether DNS must be reset to DHCP when the app exits.

    Leaving an adapter pointed at 127.0.0.1 / ::1 after the local resolver stops
    would take the machine offline, so local-DoH DNS is always restored even when
    the user unticked auto-restore. A plain public DNS preset (Kanal 1) honours
    the user's preference.
    """
    if auto_restore or was_local_doh:
        return True
    return bool(adapter_state and adapter_state.get("is_local_doh"))


def adapters_to_reset(selected_adapter: str, all_adapters, managed_adapters,
                      get_dns_fn) -> list[str]:
    """
    Which adapters should be reset to DHCP on disconnect / teardown.

    Always includes `selected_adapter`. Other adapters are touched ONLY if this
    app actually configured them or they still point at the local DoH resolver
    (127.0.0.1 / ::1) — never wiping static DNS on unrelated corporate, VPN,
    WSL or Docker adapters.
    """
    targets: list[str] = []
    if selected_adapter:
        targets.append(selected_adapter)
    managed = set(managed_adapters or ())
    for adapter in (all_adapters or []):
        if not adapter or adapter == selected_adapter or adapter in targets:
            continue
        if adapter in managed:
            targets.append(adapter)
            continue
        try:
            state = get_dns_fn(adapter) or {}
        except Exception:
            state = {}
        if state.get("is_local_doh"):
            targets.append(adapter)
    return targets


def choose_adapter(saved_adapter, adapters) -> str:
    """The adapter to start on: last session's if it is still up, else the busiest."""
    adapters = list(adapters or [])
    if saved_adapter and saved_adapter in adapters:
        return saved_adapter
    return adapters[0] if adapters else "Wi-Fi"


# ═══════════════════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════════

_ui_log = logging.getLogger("UI")


class NetFireDNSApp(ctk.CTk):
    MAX_LOG_LINES = 1000

    def report_callback_exception(self, exc, val, tb):
        """Errors raised inside Tk callbacks (buttons, timers) go to the log file."""
        app_log.log_ui_exception(exc, val, tb)

    def __init__(self):
        super().__init__()

        # Window setup
        self.title(version.APP_TITLE)
        # Real sizing happens in _fit_window() once the widgets exist and their
        # true width is known. A fixed 820x980 assumed a big desktop at 100%
        # scaling: on a high-DPI laptop the same numbers become ~1550x1860 after
        # scaling, so the window ran off the screen and the right-hand column of
        # every panel was cut off with no way to scroll to it.
        self.geometry("900x900")
        self.configure(fg_color=BG)

        if os.path.exists(ICO_PATH):
            try:
                self.iconbitmap(ICO_PATH)
            except Exception:
                pass

        # State
        # Restore what the user chose last time before any widget is built, so
        # the window opens on their settings instead of resetting every launch.
        self._config = dns_manager.load_config() or {}
        self._cleanup_done        = False
        self._last_block_kind     = None
        self.connection_state     = "disconnected"
        self.selected_profile     = self._config.get("dpi_profile")
        self._recovery_running    = False  # auto-recovery in flight
        self._preset_user_chosen  = bool(self._config.get("dns_preset_manual"))
        self._channel_user_chosen = bool(self._config.get("channel_manual"))
        self.is_admin_user        = admin_utils.is_admin()
        # Listing the adapters goes through PowerShell and takes seconds; doing
        # it here kept the window from appearing for 5-9 s after a double-click.
        # Start on last session's adapter and read the real list once the
        # window is up (_load_adapters_async). Connect and the status refresh
        # wait for it, so nothing acts on a guessed adapter.
        self._saved_adapter       = self._config.get("adapter")
        self.adapters             = [self._saved_adapter] if self._saved_adapter else []
        self.selected_adapter     = self._saved_adapter or "Wi-Fi"
        self._adapters_ready      = threading.Event()
        self.current_preset       = self._config.get("dns_preset") or "Cloudflare"
        self.dns_state            = None
        self.user_dns_enabled     = False
        self.auto_restore_on_exit = tk.BooleanVar(
            value=bool(self._config.get("auto_restore_on_exit", True)))
        self.autostart_var        = tk.BooleanVar(value=dns_manager.is_autostart_enabled())
        self.auto_connect_var     = tk.BooleanVar(
            value=bool(self._config.get("auto_connect_on_start", False)))
        self.dns_active_start_time = None
        self.doh_enabled_var       = tk.BooleanVar(value=False)
        self._autopilot_last_adapter = self.selected_adapter
        self.active_channel        = self._config.get("channel") or "Kanal 1: Standart"
        self.isp_info              = {"isp": "Bağlanınca algılanır",
                                      "recommendation_text": "İSS, Bağlan'a bastığınızda algılanır."}
        self._profile_user_chosen  = bool(self._config.get("dpi_profile_manual"))
        self.voice_var             = tk.BooleanVar(value=bool(self._config.get("udp_voice", False)))
        self.split_dns_var         = tk.BooleanVar(value=bool(self._config.get("split_dns", True)))
        self._split_rules          = []    # rules worked out at the last Connect
        self.check_updates_enabled = bool(self._config.get("check_updates", True))
        self._network_key          = ""    # fingerprint of the network we are on
        self._network_label        = ""
        self._active_mode          = None  # DPI preset the running engine was started with
        self._update_info          = None
        self._managed_adapters     = set() # adapters this app actually applied DNS to
        self._autopilot_stop       = threading.Event()
        dpi_engine.set_user_options(udp_voice=self.voice_var.get())

        # Opening the app changes nothing on the system — settings are applied
        # only when the user presses Connect. The one exception is a repair,
        # done in _load_adapters_async (see there).

        # Network work (ISP lookup, speed test, network recognition, update
        # check) happens when Connect is pressed, once per session
        self._isp_detected   = False
        self._bench_done     = False
        self._update_checked = False

        # Heartbeat
        self._guard               = None
        self._hb_data             = {"ok": True, "ping_ms": -1, "consecutive_failures": 0, "preset": "Cloudflare"}

        # Tray
        self._tray_icon           = None

        # Header logo TkImage reference (keep alive to prevent GC)
        self._logo_image          = None

        # Build
        self._build_ui()
        self.log("Bağlan'a basana kadar sisteminize ve ağa dokunulmaz.")
        self._load_adapters_async()
        self.refresh_status()
        self._schedule_auto_refresh()
        self._start_heartbeat_guard()
        self._tick_active_timer()
        self._start_adapter_autopilot()
        self._register_emergency_cleanup()
        # Only when the user turned it on: connect by itself at launch
        self.after(1500, self._maybe_auto_connect)

        # X button → minimize to tray (not quit)
        self.protocol("WM_DELETE_WINDOW", self._minimize_to_tray)

        # Start tray icon immediately so it's always visible in the system tray
        self._start_persistent_tray()

        # Fire effects: animated logo, embers, glowing connect button
        self._start_fire_fx()

    # ═══════════════════════════════════════════════════════════════════════════════
    #  FIRE EFFECTS
    # ═══════════════════════════════════════════════════════════════════════════════

    FX_INTERVAL_MS = 45

    def _start_fire_fx(self):
        """
        Cosmetic only. Honours Windows' 'show animations' setting and idles
        while the window is hidden in the tray, so it costs nothing there.
        """
        self._fx_frames = []
        self._fx_pending_frames = None
        self._fx_tick_no = 0
        self._fx_btn_hover = False
        if not fire_fx.animations_enabled():
            return

        # The frames are rendered off the UI thread and only *stored* there; the
        # animation timer picks them up on the UI thread. Handing them over with
        # after() from the worker silently failed whenever rendering finished
        # before the Tk main loop had started, leaving the logo frozen.
        def render():
            try:
                self._fx_pending_frames = fire_fx.flame_frames(168, 16)
            except Exception:
                pass
        threading.Thread(target=render, daemon=True).start()

        # Let the hover colour win over the glow while the pointer is on the button
        def hover(on):
            self._fx_btn_hover = on
        for widget in (self.action_btn._canvas, self.action_btn._text_label, self.action_btn._image_label):
            if widget is not None:
                widget.bind("<Enter>", lambda e: hover(True), add="+")
                widget.bind("<Leave>", lambda e: hover(False), add="+")
        self.after(self.FX_INTERVAL_MS, self._fx_tick)

    def _install_logo_frames(self, frames):
        """
        Pre-scale the frames to the screen's DPI and hand them to the label's
        underlying Tk widget. Swapping a CTkImage made CustomTkinter redraw the
        whole label every frame, which alone cost ~14% of a CPU core.
        """
        from PIL import ImageTk
        label = getattr(self, "_logo_lbl", None)
        inner = getattr(label, "_label", None)
        if inner is None:
            return
        try:
            scale = ctk.ScalingTracker.get_widget_scaling(label)
        except Exception:
            scale = 1.0
        px = max(16, round(56 * scale))
        self._fx_inner_label = inner
        self._fx_frames = [ImageTk.PhotoImage(f.resize((px, px), Image.Resampling.LANCZOS))
                           for f in frames]

    def _fx_tick(self):
        if not self._alive():
            return
        try:
            visible = self.state() not in ("withdrawn", "iconic")
        except Exception:
            visible = False
        if not visible:
            self.after(600, self._fx_tick)
            return

        self._fx_tick_no += 1
        n = self._fx_tick_no
        if self._fx_pending_frames is not None:
            frames, self._fx_pending_frames = self._fx_pending_frames, None
            self._install_logo_frames(frames)
        try:
            self.ember_strip.step()
        except Exception:
            pass

        # Flickering logo: a new frame every third tick (~7 fps is plenty for fire)
        if self._fx_frames and n % 3 == 0:
            frame = self._fx_frames[(n // 3) % len(self._fx_frames)]
            try:
                self._fx_inner_label.configure(image=frame)
            except Exception:
                self._fx_frames = []

        # The action button glows like an ember while connected and flickers
        # while a connection is being made or taken down (~5 updates a second)
        if n % 4 == 0:
            phase = n * self.FX_INTERVAL_MS / 1000.0
            colour = None
            if self.connection_state == "connected":
                colour = fire_fx.blend(RED, "#FF6A3D", (math.sin(phase * 2.4) + 1) / 2 * 0.65)
                led = fire_fx.blend(GREEN, "#7CF2A8", (math.sin(phase * 2.4) + 1) / 2)
                try:
                    self.conn_led.configure(text_color=led)
                except Exception:
                    pass
            elif self.connection_state in ("connecting", "disconnecting"):
                colour = fire_fx.blend(GOLD, "#FFD36B", (math.sin(phase * 9) + 1) / 2 * 0.8)
            if colour and not self._fx_btn_hover:
                # Recolour the button's own canvas shapes; configure(fg_color=)
                # makes CustomTkinter rebuild the whole button (~11 ms a frame).
                # The real colour is restored by the state machine and on hover.
                try:
                    self.action_btn._canvas.itemconfigure("inner_parts", fill=colour)
                    for label in (self.action_btn._text_label, self.action_btn._image_label):
                        if label is not None:
                            label.configure(bg=colour)
                except Exception:
                    pass

        self.after(self.FX_INTERVAL_MS, self._fx_tick)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  UI BUILD
    # ═══════════════════════════════════════════════════════════════════════════════

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        root = ctk.CTkScrollableFrame(
            self, fg_color=BG, corner_radius=0,
            scrollbar_button_color=SURFACE,
            scrollbar_button_hover_color=BORDER
        )
        root.grid(row=0, column=0, sticky="nsew")
        root.grid_columnconfigure(0, weight=1)
        self._root_frame = root

        row = 0
        # Order matters: this is a connect/disconnect app, so the control that
        # connects has to be the first thing on screen. It used to sit below the
        # stopwatch, the DNS benchmark and the recommendation banner, which meant
        # scrolling past three panels to reach the button the app exists for.
        row = self._build_header(root, row)
        row = self._build_controls(root, row)
        row = self._build_status_cards(root, row)
        row = self._build_timer_card(root, row)
        row = self._build_dns_banner(root, row)
        row = self._build_benchmark_panel(root, row)
        row = self._build_heartbeat_panel(root, row)
        row = self._build_voice_matrix(root, row)
        row = self._build_log_console(root, row)

        self._build_status_bar()
        self._restore_saved_choices()
        self._fit_window()

        # Initial log
        logging.getLogger("App").info(
            "%s %s başlıyor — Windows %s (%s), Python %s, yönetici=%s",
            version.APP_NAME, version.APP_VERSION, platform.release(), platform.version(),
            platform.python_version(), self.is_admin_user)
        self.log(f"{version.APP_TITLE} başlatıldı.")
        if not self.is_admin_user:
            self.log("⚠  Yönetici yetkisi yok. DNS değiştirmek için yetki yükseltin.")

    # ── HEADER ─────────────────────────────────────────────────────────────────────

    def _build_header(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=18,
                              border_width=1, border_color=BORDER)
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=(20, 8))
        frame.grid_columnconfigure(1, weight=1)

        # App logo (left side - Ultra-HD Lanczos Crisp CTkImage)
        mini_logo_path = os.path.join(ASSETS_DIR, "app_logo_mini.png")
        if not os.path.exists(mini_logo_path):
            mini_logo_path = PNG_PATH

        if os.path.exists(mini_logo_path):
            try:
                from PIL import Image
                orig_img = Image.open(mini_logo_path).convert("RGBA")
                # Downsample using Lanczos anti-aliasing to 168x168 (3x scale) for Retina crispness
                hd_img = orig_img.resize((168, 168), Image.Resampling.LANCZOS)
                self._logo_image = ctk.CTkImage(light_image=hd_img, dark_image=hd_img, size=(56, 56))
                logo_lbl = ctk.CTkLabel(frame, image=self._logo_image, text="", cursor="hand2")
                logo_lbl.grid(row=0, column=0, rowspan=2, padx=(22, 12), pady=(16, 4), sticky="w")
                logo_lbl.bind("<Button-1>", lambda e: self.show_info_dialog())
                self._logo_lbl = logo_lbl
            except Exception:
                pass

        # Title
        title_frame = ctk.CTkFrame(frame, fg_color="transparent")
        title_frame.grid(row=0, column=1, sticky="sw", padx=0, pady=(20, 0))

        title_font = ctk.CTkFont(family="Segoe UI Variable Display", size=28, weight="bold")
        for part, colour in (("Net", TEXT), ("Fire", ACCENT_GLOW), (" DNS", TEXT)):
            ctk.CTkLabel(title_frame, text=part, font=title_font,
                         text_color=colour).pack(side="left")

        version_badge = ctk.CTkLabel(
            title_frame, text=f"v{version.APP_VERSION.rsplit('.', 1)[0]}",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=ACCENT, text_color="#FFFFFF",
            corner_radius=6, padx=8, pady=2
        )
        version_badge.pack(side="left", padx=(10, 0), pady=(6, 0))

        info_btn = ctk.CTkButton(
            title_frame, text="ℹ  Bilgi & Rehber",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=SURFACE, hover_color=BORDER, text_color=EMBER,
            height=26, corner_radius=6, border_width=1, border_color="#2A3048",
            command=self.show_info_dialog
        )
        info_btn.pack(side="left", padx=(10, 0), pady=(4, 0))

        # Packed only when the update check finds a newer release
        self.update_btn = ctk.CTkButton(
            title_frame, text="⬆  Güncelleme var",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=GREEN_BG, hover_color=SURFACE, text_color=GREEN,
            height=26, corner_radius=6, border_width=1, border_color=GREEN,
            command=self.open_update_page
        )

        # Subtitle
        ctk.CTkLabel(
            frame, text="Smart Failover  ·  System Tray  ·  TürkNet & ISS Bypass",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_MUTED
        ).grid(row=1, column=1, sticky="nw", padx=0, pady=(0, 4))

        # Rising embers along the bottom edge; their pace follows the connection
        try:
            fx_scale = ctk.ScalingTracker.get_window_scaling(self)
        except Exception:
            fx_scale = 1.0
        self.ember_strip = fire_fx.EmberStrip(frame, bg=PANEL, height=round(26 * fx_scale),
                                              scale=fx_scale)
        self.ember_strip.grid(row=2, column=0, columnspan=3, sticky="ew", padx=18, pady=(0, 12))

        # Admin badge (right)
        if self.is_admin_user:
            badge = ctk.CTkLabel(
                frame, text="🛡  Yönetici",
                font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
                fg_color=GREEN_BG, text_color=GREEN,
                corner_radius=10, padx=14, pady=8
            )
            badge.grid(row=0, column=2, rowspan=2, padx=22, pady=18, sticky="e")
        else:
            btn = ctk.CTkButton(
                frame, text="⚠  Yönetici Yap",
                font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
                fg_color=GOLD_BG, hover_color="#3D2E0A", text_color=GOLD,
                height=36, corner_radius=10, border_width=1, border_color=GOLD,
                command=self.elevate_admin
            )
            btn.grid(row=0, column=2, rowspan=2, padx=22, pady=18, sticky="e")

        return row + 1

    # ── DNS BANNER & ISP DETECTOR ──────────────────────────────────────────────────

    def _build_dns_banner(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=ACCENT_BG, corner_radius=14,
                              border_width=1, border_color="#2A2F60")
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        frame.grid_columnconfigure(0, weight=1)

        inner = ctk.CTkFrame(frame, fg_color="transparent")
        inner.pack(fill="x", padx=20, pady=14)

        top_r = ctk.CTkFrame(inner, fg_color="transparent")
        top_r.pack(fill="x")

        ctk.CTkLabel(
            top_r,
            text="⭐  Önerilen  ·  Cloudflare (Hız Optimize)",
            font=ctk.CTkFont(family="Segoe UI Variable", size=13, weight="bold"),
            text_color=ACCENT_GLOW
        ).pack(side="left", anchor="w")

        # ISP Status Label
        self.isp_lbl = ctk.CTkLabel(
            top_r,
            text="🌐 İSS: Bağlanınca algılanır",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            text_color=EMBER, fg_color=SURFACE, corner_radius=8, padx=10, pady=2
        )
        self.isp_lbl.pack(side="right", anchor="e")

        # ISP Recommendation
        self.isp_recom_lbl = ctk.CTkLabel(
            inner,
            text="İSS ve en hızlı DNS, Bağlan'a bastığınızda belirlenir.",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_MUTED
        )
        self.isp_recom_lbl.pack(anchor="w", pady=(4, 2))

        dns_text = ctk.CTkFrame(inner, fg_color="transparent")
        dns_text.pack(anchor="w", pady=(4, 0))

        for label, value in [("IPv4", "1.1.1.1  ·  1.0.0.1"), ("IPv6", "2606:4700:4700::1111  ·  2606:4700:4700::1001")]:
            r = ctk.CTkFrame(dns_text, fg_color="transparent")
            r.pack(anchor="w", pady=1)
            ctk.CTkLabel(r, text=f"{label}:", font=ctk.CTkFont(family="Segoe UI Variable", size=11),
                        text_color=TEXT_MUTED).pack(side="left")
            ctk.CTkLabel(r, text=f"  {value}", font=ctk.CTkFont(family="Cascadia Code", size=11, weight="bold"),
                        text_color=EMBER).pack(side="left")

        return row + 1

    def _detect_isp_async(self):
        def _job():
            info = dpi_bypass.detect_isp()
            self._ui(self._apply_isp_info, info)
        threading.Thread(target=_job, daemon=True).start()

    def _apply_isp_info(self, info, identify: bool = True):
        self.isp_info = info
        self._isp_detected = True
        isp_name = info.get("isp", "Bilinmiyor")
        recom = info.get("recommendation_text", "")
        self.isp_lbl.configure(text=f"🌐 İSS: {isp_name}")
        self.isp_recom_lbl.configure(text=recom)
        self.log(f"🌐 İSS Algılandı: {isp_name} ({info.get('recommended_channel', 'Standart')})")

        # Auto select recommended channel. Setting a segmented button from code
        # does not fire its command, so the description underneath has to be
        # refreshed by hand — otherwise the app shows Kanal 2 selected while
        # explaining what Kanal 1 does.
        recommended = None
        if info.get("is_superonline") or info.get("is_ttnet"):
            recommended = "⚡ Kanal 3: DPI Bypass"
        elif "DoH" in info.get("recommended_channel", ""):
            recommended = "🔒 Kanal 2: DoH Şifreli"

        if recommended and self._channel_user_chosen:
            self.log(f"↪ Öneri: {recommended} — sizin seçiminiz korunuyor.")
            recommended = None

        if recommended:
            self.channel_seg.set(recommended)
            self.on_channel_change(recommended, user_initiated=False)

        # A measured result for this exact network beats a guess from the ISP
        if identify:
            self._identify_network_async()

    # ── NETWORK MEMORY ─────────────────────────────────────────────────────────────

    CHANNEL_VALUES = ("🟢 Kanal 1: Standart", "🔒 Kanal 2: DoH Şifreli", "⚡ Kanal 3: DPI Bypass")

    @staticmethod
    def _channel_number(text: str) -> str:
        match = re.search(r"Kanal\s*(\d)", text or "")
        return match.group(1) if match else ""

    def _channel_value(self, text: str):
        number = self._channel_number(text)
        return next((v for v in self.CHANNEL_VALUES if self._channel_number(v) == number), None)

    def _show_profile(self, profile):
        """Make the DPI profile menu show what is actually selected."""
        try:
            if profile in dpi_engine.PRESETS:
                self.profile_dropdown.set(dpi_engine.PRESETS[profile].name)
            else:
                self.profile_dropdown.set("Otomatik (İSS'ye göre)")
        except Exception:
            pass

    def _restore_saved_choices(self):
        """
        Show last session's choices in the widgets.

        The settings were loaded into memory, but the channel switch, the DNS
        menu and the profile menu were always built on their defaults — so the
        window said Kanal 1 while the app was about to connect on Kanal 3.
        """
        value = self._channel_value(self.active_channel)
        if value:
            self.channel_seg.set(value)
            self.on_channel_change(value, user_initiated=False, quiet=True)
        if self.current_preset in dns_manager.DNS_PRESETS:
            self.preset_dropdown.set(self.current_preset)
        self._show_profile(self.selected_profile)

    def _identify_network_async(self):
        adapter = self.selected_adapter
        info = dict(self.isp_info or {})

        def _job():
            try:
                key, label = network_memory.identify(info, adapter)
                remembered = network_memory.recall(key)
            except Exception:
                key, label, remembered = "", "", None
            self._ui(self._apply_network_memory, key, label, remembered)
        threading.Thread(target=_job, daemon=True).start()

    def _apply_network_memory(self, key, label, remembered, during_connect: bool = False):
        """Start from the setup that was measured to work on this network."""
        self._network_key, self._network_label = key, label
        if not key or not remembered:
            return

        self.log(f"🧠 Bu ağ tanındı ({label}) — daha önce "
                 f"{remembered.get('successes', 0)} kez doğrulanmış ayar var.")
        if self.connection_state != "disconnected" and not during_connect:
            return

        applied = []
        target = self._channel_value(remembered.get("channel", ""))
        if target and not self._channel_user_chosen \
                and self._channel_number(target) != self._channel_number(self.active_channel):
            self.channel_seg.set(target)
            self.on_channel_change(target, user_initiated=False)
            applied.append(target)

        profile = remembered.get("dpi_profile")
        if profile in dpi_engine.PRESETS and not self._profile_user_chosen \
                and profile != self.selected_profile:
            self.selected_profile = profile
            self._show_profile(profile)
            applied.append(f"profil: {dpi_engine.PRESETS[profile].name}")

        if applied:
            self.log("↪ Hatırlanan ayarlar uygulandı: " + ", ".join(applied))
            self._save_settings()
        elif self._channel_user_chosen or self._profile_user_chosen:
            self.log("↪ Elle yaptığınız seçim korunuyor.")

    def _remember_network(self):
        """Record what just worked here, so the next connection starts on it."""
        if not self._network_key:
            return
        profile = self._active_mode if "Kanal 3" in self.active_channel else None
        try:
            network_memory.remember(self._network_key, self._network_label,
                                    self.active_channel, profile, self.current_preset)
        except Exception as e:
            self.log(f"Ağ hafızası kaydedilemedi: {e}")

    def forget_this_network(self):
        if self._network_key and network_memory.forget(self._network_key):
            self.log("🧠 Bu ağ için hatırlanan ayarlar silindi.")
        else:
            self.log("🧠 Bu ağ için hatırlanan bir ayar yok.")

    # ── UPDATE CHECK ───────────────────────────────────────────────────────────────

    def _check_updates_async(self):
        if not self.check_updates_enabled or not self._alive():
            return

        def _job():
            info = updater.check_for_update()
            self._ui(self._apply_update_info, info)
        threading.Thread(target=_job, daemon=True).start()

    def _apply_update_info(self, info):
        self._update_info = info
        if info.error:
            return   # offline or rate-limited: say nothing, try again next launch
        if not info.available:
            return
        self.log(info.message)
        try:
            self.update_btn.configure(text=f"⬆ {info.latest}")
            self.update_btn.pack(side="left", padx=(10, 0), pady=(4, 0))
        except Exception:
            pass
        if self._tray_icon:
            try:
                self._tray_icon.notify(f"{info.latest} yayınlandı — indirmek için uygulamadaki "
                                       "güncelleme düğmesine basın.", "NetFire DNS güncellemesi")
            except Exception:
                pass

    def open_update_page(self):
        url = self._update_info.url if self._update_info else version.RELEASES_URL
        if not url.startswith(version.REPO_URL):
            url = version.RELEASES_URL
        webbrowser.open(url)

    # ── LEAK TEST ──────────────────────────────────────────────────────────────────

    def run_leak_test(self):
        """Who really answers this machine's DNS, and do the browsers even ask?"""
        self.log("🕵 DNS sızıntı testi çalışıyor…")
        adapter = self.selected_adapter

        def _job():
            try:
                state = dns_manager.get_current_dns(adapter)
                doh_stats = doh_proxy.stats() if doh_proxy.is_running() else {}
                expected = leak_test.expected_operator(
                    doh_proxy.is_running(), doh_stats.get("active_upstream", ""),
                    state.get("preset_name", ""), state.get("is_dhcp", False),
                    state.get("ipv4") or [])
                result = leak_test.run_leak_test(expected)
                lines = leak_test.report_lines(result, leak_test.check_browsers())
            except Exception as e:
                lines = [f"Sızıntı testi başarısız: {e}"]
            for line in lines:
                self._ui(self.log, "    " + line)
        threading.Thread(target=_job, daemon=True).start()

    # ── STATUS CARDS ───────────────────────────────────────────────────────────────

    def _build_status_cards(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        frame.grid_columnconfigure((0, 1), weight=1)

        # DNS Status Card
        self.dns_card = ctk.CTkFrame(frame, fg_color=PANEL, corner_radius=16,
                                      border_width=1, border_color=BORDER)
        self.dns_card.grid(row=0, column=0, sticky="nsew", padx=(0, 5))

        inner_dns = ctk.CTkFrame(self.dns_card, fg_color="transparent")
        inner_dns.pack(fill="both", padx=18, pady=16)

        self.dns_icon_lbl = ctk.CTkLabel(inner_dns, text="🌐",
                                          font=ctk.CTkFont(size=26))
        self.dns_icon_lbl.pack(anchor="w")

        self.dns_title_lbl = ctk.CTkLabel(
            inner_dns, text="DNS Durumu",
            font=ctk.CTkFont(family="Segoe UI Variable", size=16, weight="bold"),
            text_color=TEXT
        )
        self.dns_title_lbl.pack(anchor="w", pady=(4, 0))

        self.dns_desc_lbl = ctk.CTkLabel(
            inner_dns, text="Yükleniyor...",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_MUTED
        )
        self.dns_desc_lbl.pack(anchor="w", pady=(2, 0))

        self.dns_timer_lbl = ctk.CTkLabel(
            inner_dns, text="⏱  Geçen Süre: --:--:--",
            font=ctk.CTkFont(family="Cascadia Code", size=11, weight="bold"),
            text_color=EMBER
        )
        self.dns_timer_lbl.pack(anchor="w", pady=(4, 0))

        # Target connection card
        self.disc_card = ctk.CTkFrame(frame, fg_color=PANEL, corner_radius=16,
                                       border_width=1, border_color=BORDER)
        self.disc_card.grid(row=0, column=1, sticky="nsew", padx=(5, 0))

        inner_disc = ctk.CTkFrame(self.disc_card, fg_color="transparent")
        inner_disc.pack(fill="both", padx=18, pady=16)

        self.disc_icon_lbl = ctk.CTkLabel(inner_disc, text="💬",
                                           font=ctk.CTkFont(size=26))
        self.disc_icon_lbl.pack(anchor="w")

        self.disc_title_lbl = ctk.CTkLabel(
            inner_disc, text="Hedef Bağlantısı",
            font=ctk.CTkFont(family="Segoe UI Variable", size=16, weight="bold"),
            text_color=TEXT
        )
        self.disc_title_lbl.pack(anchor="w", pady=(4, 0))

        self.disc_desc_lbl = ctk.CTkLabel(
            inner_disc, text="Kontrol ediliyor...",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_MUTED
        )
        self.disc_desc_lbl.pack(anchor="w", pady=(2, 0))

        return row + 1

    # ── DIGITAL STOPWATCH HERO CARD ───────────────────────────────────────────────

    def _build_timer_card(self, parent, row):
        self.timer_frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=16,
                                         border_width=1, border_color=BORDER)
        self.timer_frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        self.timer_frame.grid_columnconfigure(0, weight=1)

        inner = ctk.CTkFrame(self.timer_frame, fg_color="transparent")
        inner.pack(fill="x", padx=20, pady=16)

        # Header row inside timer card
        top_row = ctk.CTkFrame(inner, fg_color="transparent")
        top_row.pack(fill="x")
        top_row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top_row, text="⏱  AKTİF KORUMA & KRONOMETRE",
            font=ctk.CTkFont(family="Segoe UI Variable", size=12, weight="bold"),
            text_color=TEXT_MUTED
        ).grid(row=0, column=0, sticky="w")

        self.timer_status_badge = ctk.CTkLabel(
            top_row, text="⚪ PASİF — DNS KAPALI",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=SURFACE, text_color=TEXT_MUTED,
            corner_radius=8, padx=12, pady=4
        )
        self.timer_status_badge.grid(row=0, column=1, sticky="e")

        # Digital Clock Display Box
        clock_box = ctk.CTkFrame(inner, fg_color=SURFACE, corner_radius=12,
                                 border_width=1, border_color=BORDER)
        clock_box.pack(fill="x", pady=(12, 0))
        clock_box.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)

        # Hours
        h_frame = ctk.CTkFrame(clock_box, fg_color="transparent")
        h_frame.grid(row=0, column=0, pady=10)
        self.lbl_hours = ctk.CTkLabel(h_frame, text="00", font=ctk.CTkFont(family="Cascadia Code", size=26, weight="bold"), text_color=TEXT_FAINT)
        self.lbl_hours.pack()
        ctk.CTkLabel(h_frame, text="SAAT", font=ctk.CTkFont(family="Segoe UI Variable", size=9, weight="bold"), text_color=TEXT_MUTED).pack()

        # Sep 1
        self.lbl_sep1 = ctk.CTkLabel(clock_box, text=":", font=ctk.CTkFont(family="Cascadia Code", size=22, weight="bold"), text_color=TEXT_FAINT)
        self.lbl_sep1.grid(row=0, column=1, pady=10)

        # Minutes
        m_frame = ctk.CTkFrame(clock_box, fg_color="transparent")
        m_frame.grid(row=0, column=2, pady=10)
        self.lbl_mins = ctk.CTkLabel(m_frame, text="00", font=ctk.CTkFont(family="Cascadia Code", size=26, weight="bold"), text_color=TEXT_FAINT)
        self.lbl_mins.pack()
        ctk.CTkLabel(m_frame, text="DAKİKA", font=ctk.CTkFont(family="Segoe UI Variable", size=9, weight="bold"), text_color=TEXT_MUTED).pack()

        # Sep 2
        self.lbl_sep2 = ctk.CTkLabel(clock_box, text=":", font=ctk.CTkFont(family="Cascadia Code", size=22, weight="bold"), text_color=TEXT_FAINT)
        self.lbl_sep2.grid(row=0, column=3, pady=10)

        # Seconds
        s_frame = ctk.CTkFrame(clock_box, fg_color="transparent")
        s_frame.grid(row=0, column=4, pady=10)
        self.lbl_secs = ctk.CTkLabel(s_frame, text="00", font=ctk.CTkFont(family="Cascadia Code", size=26, weight="bold"), text_color=TEXT_FAINT)
        self.lbl_secs.pack()
        ctk.CTkLabel(s_frame, text="SANİYE", font=ctk.CTkFont(family="Segoe UI Variable", size=9, weight="bold"), text_color=TEXT_MUTED).pack()

        return row + 1

    # ── MULTI-DNS BENCHMARK PANEL ──────────────────────────────────────────────────

    def _build_benchmark_panel(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=16,
                              border_width=1, border_color=BORDER)
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        frame.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(frame, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 10))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top, text="⚡  Multi-DNS Hız Testi (DNS Jumper)",
            font=ctk.CTkFont(family="Segoe UI Variable", size=14, weight="bold"),
            text_color=TEXT
        ).grid(row=0, column=0, sticky="w")

        self.bench_btn = ctk.CTkButton(
            top, text="⚡  En Hızlı DNS'i Bul & Seç",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            height=32, corner_radius=8,
            command=self._start_dns_benchmark
        )
        self.bench_btn.grid(row=0, column=1, sticky="e")

        # Benchmark grid for 6 providers
        grid = ctk.CTkFrame(frame, fg_color="transparent")
        grid.pack(fill="x", padx=20, pady=(0, 14))
        for c in range(3):
            grid.grid_columnconfigure(c, weight=1)

        self._bench_widgets = {}
        providers = ["Cloudflare", "Google", "Quad9", "AdGuard", "OpenDNS", "ControlD"]

        for i, name in enumerate(providers):
            r, c = i // 3, i % 3
            card = ctk.CTkFrame(grid, fg_color=SURFACE, corner_radius=10,
                                 border_width=1, border_color=BORDER)
            card.grid(row=r, column=c, padx=3, pady=3, sticky="nsew")

            ctk.CTkLabel(card, text=name,
                        font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
                        text_color=TEXT).pack(pady=(8, 2))

            ms_lbl = ctk.CTkLabel(card, text="—",
                                   font=ctk.CTkFont(family="Cascadia Code", size=13, weight="bold"),
                                   text_color=TEXT_FAINT)
            ms_lbl.pack(pady=(2, 8))

            self._bench_widgets[name] = {"card": card, "lbl": ms_lbl}

        return row + 1

    # ── CONTROLS ───────────────────────────────────────────────────────────────────

    def _build_controls(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=16,
                              border_width=1, border_color=BORDER)
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        frame.grid_columnconfigure(0, weight=1)

        # Channel Selection Row (Multi-Channel Engine)
        chan_frame = ctk.CTkFrame(frame, fg_color="transparent")
        chan_frame.pack(fill="x", padx=20, pady=(14, 4))

        ctk.CTkLabel(
            chan_frame, text="BAGLANTI KANALI (ENGEL ASMA MODU)",
            font=ctk.CTkFont(family="Segoe UI Variable", size=10, weight="bold"),
            text_color=TEXT_MUTED
        ).pack(anchor="w", padx=4, pady=(0, 4))

        self.channel_seg = ctk.CTkSegmentedButton(
            chan_frame,
            values=["🟢 Kanal 1: Standart", "🔒 Kanal 2: DoH Şifreli", "⚡ Kanal 3: DPI Bypass"],
            command=self.on_channel_change,
            fg_color=SURFACE, selected_color=ACCENT, selected_hover_color=ACCENT_DIM,
            unselected_color=PANEL, unselected_hover_color=SURFACE,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            height=36, corner_radius=10
        )
        self.channel_seg.set("🟢 Kanal 1: Standart")
        self.channel_seg.pack(fill="x")

        # Channel description label
        self.chan_desc_lbl = ctk.CTkLabel(
            chan_frame,
            text="🟢 Kanal 1: TürkNet ve engelsiz İSS'ler için hızlı Cloudflare DNS.",
            font=ctk.CTkFont(family="Segoe UI Variable", size=10),
            text_color=TEXT_MUTED
        )
        self.chan_desc_lbl.pack(anchor="w", padx=4, pady=(4, 0))

        # Selectors row
        sel = ctk.CTkFrame(frame, fg_color="transparent")
        sel.pack(fill="x", padx=20, pady=(10, 10))
        sel.grid_columnconfigure((0, 1), weight=1)

        # Adapter
        ctk.CTkLabel(sel, text="AĞ KARTI",
                    font=ctk.CTkFont(family="Segoe UI Variable", size=10, weight="bold"),
                    text_color=TEXT_MUTED).grid(row=0, column=0, sticky="w", padx=4)

        self.adapter_dropdown = ctk.CTkOptionMenu(
            sel,
            values=self.adapters if self.adapters else ["Wi-Fi"],
            command=self.on_adapter_change,
            fg_color=SURFACE, button_color=BORDER,
            button_hover_color=BORDER_GLOW,
            dropdown_fg_color=PANEL,
            dropdown_hover_color=SURFACE,
            font=ctk.CTkFont(family="Segoe UI Variable", size=12),
            height=38, corner_radius=10
        )
        self.adapter_dropdown.grid(row=1, column=0, sticky="ew", padx=(4, 8), pady=(4, 0))
        if not self._adapters_ready.is_set():
            # Picking from a list that is still being read would be overruled
            # a moment later; _apply_adapters enables it.
            self.adapter_dropdown.configure(state="disabled")

        # Preset OptionMenu (6 providers)
        ctk.CTkLabel(sel, text="DNS PROFİLİ",
                    font=ctk.CTkFont(family="Segoe UI Variable", size=10, weight="bold"),
                    text_color=TEXT_MUTED).grid(row=0, column=1, sticky="w", padx=4)

        self.preset_dropdown = ctk.CTkOptionMenu(
            sel,
            values=["Cloudflare", "Google", "Quad9", "AdGuard", "OpenDNS", "ControlD"],
            command=self.on_preset_change,
            fg_color=SURFACE, button_color=BORDER,
            button_hover_color=BORDER_GLOW,
            dropdown_fg_color=PANEL,
            dropdown_hover_color=SURFACE,
            font=ctk.CTkFont(family="Segoe UI Variable", size=12, weight="bold"),
            height=38, corner_radius=10
        )
        self.preset_dropdown.set("Cloudflare")
        self.preset_dropdown.grid(row=1, column=1, sticky="ew", padx=(8, 4), pady=(4, 0))

        # DPI profile picker — the equivalent of a VPN's server list. "Otomatik"
        # lets the ISP detector choose, and the strategy scan can overwrite it
        # with whatever measurably works on this line.
        ctk.CTkLabel(sel, text="DPI PROFİLİ (Kanal 3)",
                    font=ctk.CTkFont(family="Segoe UI Variable", size=10, weight="bold"),
                    text_color=TEXT_MUTED).grid(row=2, column=0, sticky="w", padx=4, pady=(10, 0))

        self.profile_dropdown = ctk.CTkOptionMenu(
            sel,
            # targets_only is deliberately outside the aggression ladder — the
            # scan should not pick a targets-only profile on its own — but it
            # still belongs in the menu for people who want the engine to leave
            # the rest of their traffic completely untouched.
            values=["Otomatik (İSS'ye göre)"] + [
                dpi_engine.PRESETS[name].name
                for name in list(dpi_engine.AGGRESSION_LADDER) + ["targets_only"]
            ],
            command=self.on_profile_change,
            fg_color=SURFACE, button_color=BORDER,
            button_hover_color=BORDER_GLOW,
            dropdown_fg_color=PANEL,
            dropdown_hover_color=SURFACE,
            font=ctk.CTkFont(family="Segoe UI Variable", size=12),
            height=34, corner_radius=10
        )
        self.profile_dropdown.set("Otomatik (İSS'ye göre)")
        self.profile_dropdown.grid(row=3, column=0, columnspan=2, sticky="ew",
                                   padx=4, pady=(4, 0))

        # Connection status, stated plainly above the button that changes it
        status_row = ctk.CTkFrame(frame, fg_color="transparent")
        status_row.pack(fill="x", padx=20, pady=(12, 2))

        self.conn_led = ctk.CTkLabel(
            status_row, text="●",
            font=ctk.CTkFont(size=18), text_color=TEXT_FAINT
        )
        self.conn_led.pack(side="left", padx=(2, 8))

        self.conn_state_lbl = ctk.CTkLabel(
            status_row, text="BAĞLI DEĞİL",
            font=ctk.CTkFont(family="Segoe UI Variable", size=15, weight="bold"),
            text_color=TEXT_MUTED
        )
        self.conn_state_lbl.pack(side="left")

        self.conn_detail_lbl = ctk.CTkLabel(
            status_row, text="Sistem ayarlarınıza dokunulmadı",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_FAINT
        )
        self.conn_detail_lbl.pack(side="right", padx=4)

        # Big Action Button
        self.action_btn = ctk.CTkButton(
            frame,
            text="⚡  BAĞLAN",
            font=ctk.CTkFont(family="Segoe UI Variable", size=15, weight="bold"),
            height=52, corner_radius=12,
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            border_width=0,
            command=self.toggle_dns
        )
        self.action_btn.pack(fill="x", padx=20, pady=(8, 6))

        # DNS Info
        info = ctk.CTkFrame(frame, fg_color=SURFACE, corner_radius=10)
        info.pack(fill="x", padx=20, pady=(4, 6))
        info.grid_columnconfigure((0, 1), weight=1)

        self.v4_lbl = ctk.CTkLabel(
            info, text="IPv4:  —",
            font=ctk.CTkFont(family="Cascadia Code", size=11),
            text_color=TEXT_DIM, anchor="w"
        )
        self.v4_lbl.grid(row=0, column=0, sticky="w", padx=14, pady=10)

        self.v6_lbl = ctk.CTkLabel(
            info, text="IPv6:  —",
            font=ctk.CTkFont(family="Cascadia Code", size=11),
            text_color=TEXT_DIM, anchor="w"
        )
        self.v6_lbl.grid(row=0, column=1, sticky="w", padx=14, pady=10)

        # Options Row (DoH Checkbox + Auto restore Checkbox)
        self.doh_chk = ctk.CTkCheckBox(
            frame,
            text="🔒 Şifreli DNS (yerel DoH çözümleyici — Windows 10/11)",
            variable=self.doh_enabled_var,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=EMBER,
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            checkmark_color="#FFF", border_color=BORDER,
            corner_radius=6
        )
        self.doh_chk.pack(anchor="w", padx=22, pady=(4, 2))

        self.voice_chk = ctk.CTkCheckBox(
            frame,
            text="🎙 Sesli sohbet koruması (deneysel — Kanal 3, ses UDP)",
            variable=self.voice_var,
            command=self.toggle_voice,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_DIM,
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            checkmark_color="#FFF", border_color=BORDER,
            corner_radius=6
        )
        self.voice_chk.pack(anchor="w", padx=22, pady=(4, 2))

        self.split_chk = ctk.CTkCheckBox(
            frame,
            text="🏢 Şirket/okul iç adlarını kurumun DNS'ine yönlendir (bölünmüş DNS — Kanal 2/3)",
            variable=self.split_dns_var,
            command=self.toggle_split_dns,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_DIM,
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            checkmark_color="#FFF", border_color=BORDER,
            corner_radius=6
        )
        self.split_chk.pack(anchor="w", padx=22, pady=(4, 2))

        self.autostart_chk = ctk.CTkCheckBox(
            frame,
            text="🚀 Windows açıldığında uygulamayı başlat",
            variable=self.autostart_var,
            command=self.toggle_autostart,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_DIM,
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            checkmark_color="#FFF", border_color=BORDER,
            corner_radius=6
        )
        self.autostart_chk.pack(anchor="w", padx=22, pady=(4, 2))

        self.auto_connect_chk = ctk.CTkCheckBox(
            frame,
            text="⚡ Uygulama açıldığında otomatik bağlan",
            variable=self.auto_connect_var,
            command=self.toggle_auto_connect,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_DIM,
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            checkmark_color="#FFF", border_color=BORDER,
            corner_radius=6
        )
        self.auto_connect_chk.pack(anchor="w", padx=22, pady=(4, 2))

        self.auto_chk = ctk.CTkCheckBox(
            frame,
            text="Çıkışta DNS'i otomatik (DHCP) moduna geri döndür",
            variable=self.auto_restore_on_exit,
            command=self._save_settings,
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_DIM,
            fg_color=GREEN, hover_color=GREEN_DIM,
            checkmark_color="#FFF", border_color=BORDER,
            corner_radius=6
        )
        self.auto_chk.pack(anchor="w", padx=22, pady=(4, 18))

        return row + 1

    # ── HEARTBEAT PANEL ────────────────────────────────────────────────────────────

    def _build_heartbeat_panel(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=16,
                              border_width=1, border_color=BORDER)
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        frame.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(frame, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 8))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top, text="💓  Heartbeat Guard",
            font=ctk.CTkFont(family="Segoe UI Variable", size=14, weight="bold"),
            text_color=TEXT
        ).grid(row=0, column=0, sticky="w")

        self.hb_toggle = ctk.CTkButton(
            top, text="Durdur",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=TEXT_DIM,
            height=30, width=72, corner_radius=8,
            command=self.toggle_heartbeat_guard
        )
        self.hb_toggle.grid(row=0, column=1, sticky="e")

        # Status strip
        strip = ctk.CTkFrame(frame, fg_color=SURFACE, corner_radius=10)
        strip.pack(fill="x", padx=20, pady=(0, 16))
        strip.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.hb_led = ctk.CTkLabel(
            strip, text="●  Bekliyor (bağlanınca başlar)",
            font=ctk.CTkFont(family="Segoe UI Variable", size=12, weight="bold"),
            text_color=TEXT_MUTED
        )
        self.hb_led.grid(row=0, column=0, padx=14, pady=12, sticky="w")

        self.hb_ping = ctk.CTkLabel(
            strip, text="Ping: —",
            font=ctk.CTkFont(family="Cascadia Code", size=12),
            text_color=TEXT
        )
        self.hb_ping.grid(row=0, column=1, padx=8, pady=12)

        self.hb_fails = ctk.CTkLabel(
            strip, text="Hata: 0",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_MUTED
        )
        self.hb_fails.grid(row=0, column=2, padx=8, pady=12)

        self.hb_preset = ctk.CTkLabel(
            strip, text="Cloudflare",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            text_color=ACCENT
        )
        self.hb_preset.grid(row=0, column=3, padx=14, pady=12, sticky="e")

        return row + 1

    # ── VOICE REGION MATRIX ────────────────────────────────────────────────────────

    def _build_voice_matrix(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=16,
                              border_width=1, border_color=BORDER)
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=6)
        frame.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(frame, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 10))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top, text="📡  Ses Bölgesi Ping Matrisi",
            font=ctk.CTkFont(family="Segoe UI Variable", size=14, weight="bold"),
            text_color=TEXT
        ).grid(row=0, column=0, sticky="w")

        self.region_scan_btn = ctk.CTkButton(
            top, text="Tara",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=ACCENT, hover_color=ACCENT_DIM,
            height=30, width=72, corner_radius=8,
            command=self._start_region_scan
        )
        self.region_scan_btn.grid(row=0, column=1, sticky="e")

        # Region grid
        grid = ctk.CTkFrame(frame, fg_color="transparent")
        grid.pack(fill="x", padx=20, pady=(0, 8))
        for c in range(5):
            grid.grid_columnconfigure(c, weight=1)

        self._region_widgets = {}
        regions = list(connection_checker.VOICE_REGIONS.keys())

        for i, label in enumerate(regions):
            r, c = i // 5, i % 5
            parts = label.split(" ", 1)
            flag = parts[0]
            name = parts[1] if len(parts) > 1 else label

            card = ctk.CTkFrame(grid, fg_color=SURFACE, corner_radius=10,
                                 border_width=1, border_color=BORDER)
            card.grid(row=r, column=c, padx=3, pady=3, sticky="nsew")

            ctk.CTkLabel(card, text=flag, font=ctk.CTkFont(size=18)).pack(pady=(10, 2))
            ctk.CTkLabel(card, text=name,
                        font=ctk.CTkFont(family="Segoe UI Variable", size=10),
                        text_color=TEXT_MUTED).pack()

            ping_lbl = ctk.CTkLabel(card, text="—",
                                     font=ctk.CTkFont(family="Cascadia Code", size=13, weight="bold"),
                                     text_color=TEXT_FAINT)
            ping_lbl.pack(pady=(4, 10))

            self._region_widgets[label] = {"card": card, "ping": ping_lbl}

        # Legend
        legend = ctk.CTkFrame(frame, fg_color="transparent")
        legend.pack(fill="x", padx=20, pady=(4, 14))
        for color, txt in [(GREEN, "<60ms"), ("#FCD34D", "60-120"), ("#F97316", "120-200"), (RED, ">200"), (TEXT_FAINT, "✗")]:
            ctk.CTkLabel(legend, text="●", font=ctk.CTkFont(size=10), text_color=color).pack(side="left", padx=(6, 2))
            ctk.CTkLabel(legend, text=txt, font=ctk.CTkFont(family="Segoe UI Variable", size=9), text_color=TEXT_MUTED).pack(side="left", padx=(0, 8))

        return row + 1

    # ── LOG CONSOLE ────────────────────────────────────────────────────────────────

    def _build_log_console(self, parent, row):
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=16,
                              border_width=1, border_color=BORDER)
        frame.grid(row=row, column=0, sticky="ew", padx=22, pady=(6, 16))
        frame.grid_columnconfigure(0, weight=1)

        top = ctk.CTkFrame(frame, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(14, 6))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top, text="📋  Sistem Günlüğü",
            font=ctk.CTkFont(family="Segoe UI Variable", size=12, weight="bold"),
            text_color=TEXT_MUTED
        ).grid(row=0, column=0, sticky="w")

        btn_frame = ctk.CTkFrame(top, fg_color="transparent")
        btn_frame.grid(row=0, column=1, sticky="e")

        ctk.CTkButton(
            btn_frame, text="📝 Liste",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=TEXT_MUTED,
            height=26, width=70, corner_radius=6,
            command=self.open_blacklist_editor
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_frame, text="🏢 İç Ağ",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=TEXT_MUTED,
            height=26, width=70, corner_radius=6,
            command=self.open_split_dns_editor
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_frame, text="🎯 Strateji Bul",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=GOLD,
            height=26, width=105, corner_radius=6,
            command=self.run_strategy_finder
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_frame, text="🔬 Test & Kanıtla",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11, weight="bold"),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=EMBER,
            height=26, width=120, corner_radius=6,
            command=self.open_diagnostics
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_frame, text="💾 Kaydet",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=TEXT_MUTED,
            height=26, width=70, corner_radius=6,
            command=self.save_logs_to_file
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            btn_frame, text="Temizle",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=TEXT_MUTED,
            height=26, width=65, corner_radius=6,
            command=self.clear_logs
        ).pack(side="left")

        self.log_box = ctk.CTkTextbox(
            frame, height=180,
            fg_color=CONSOLE_BG, text_color=EMBER,
            font=ctk.CTkFont(family="Cascadia Code", size=11),
            corner_radius=10, border_width=1, border_color=BORDER
        )
        self.log_box.pack(fill="x", padx=20, pady=(0, 16))

        return row + 1

    # ── STATUS BAR ─────────────────────────────────────────────────────────────────

    def _build_status_bar(self):
        bar = ctk.CTkFrame(self, fg_color="#0C0908", corner_radius=0, height=40)
        bar.grid(row=1, column=0, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)
        bar.grid_propagate(False)

        self.bar_led = ctk.CTkLabel(bar, text="●", font=ctk.CTkFont(size=10), text_color=GOLD)
        self.bar_led.grid(row=0, column=0, padx=(18, 6), sticky="w")

        self.bar_text = ctk.CTkLabel(
            bar, text="Başlatılıyor...",
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            text_color=TEXT_MUTED
        )
        self.bar_text.grid(row=0, column=1, padx=4, sticky="w")

        btn_kw = dict(
            font=ctk.CTkFont(family="Segoe UI Variable", size=11),
            fg_color=SURFACE, hover_color=BORDER,
            text_color=TEXT_DIM, height=28, corner_radius=6
        )

        ctk.CTkButton(bar, text="🕵 Sızıntı Testi", width=105, command=self.run_leak_test, **btn_kw).grid(row=0, column=2, padx=3, pady=6)
        ctk.CTkButton(bar, text="Flush DNS", width=80, command=self.manual_flush_dns, **btn_kw).grid(row=0, column=3, padx=3, pady=6)
        ctk.CTkButton(bar, text="📡 Tara", width=70, command=self._start_region_scan, **btn_kw).grid(row=0, column=4, padx=3, pady=6)
        ctk.CTkButton(bar, text="Yenile", width=65, command=self.refresh_status, **btn_kw).grid(row=0, column=5, padx=(3, 18), pady=6)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  SYSTEM TRAY  (always visible while app is running)
    # ═══════════════════════════════════════════════════════════════════════════════

    def _start_persistent_tray(self):
        """Launch tray icon at startup — stays visible as long as the app runs."""
        if not HAS_TRAY:
            return
        img = _load_tray_icon()
        menu = pystray.Menu(
            TrayItem(version.APP_TITLE, lambda: None, enabled=False),
            TrayItem(lambda item: self._tray_status_text(), lambda: None, enabled=False),
            pystray.Menu.SEPARATOR,
            TrayItem(lambda item: self._tray_toggle_text(), self._tray_toggle_connection,
                     enabled=lambda item: self.connection_state not in ("connecting", "disconnecting")),
            TrayItem("Pencereyi Aç / Göster",  self._tray_show_window, default=True),
            TrayItem("DNS Durumunu Yenile",    lambda i, item: self._ui(self.refresh_status)),
            TrayItem("DNS Önbelleğini Temizle", lambda i, item: self._ui(self.manual_flush_dns)),
            TrayItem("DNS Sızıntı Testi",       lambda i, item: self._ui(self.run_leak_test)),
            TrayItem("Bu Ağın Hafızasını Sil",  lambda i, item: self._ui(self.forget_this_network)),
            TrayItem("Günlük Klasörünü Aç",     lambda i, item: self._ui(self.open_log_folder)),
            pystray.Menu.SEPARATOR,
            TrayItem("Çıkış",                  self._tray_exit),
        )
        self._tray_icon = pystray.Icon("NetFireDNS", img, f"{version.APP_TITLE} — Koruma kapalı", menu)
        threading.Thread(target=self._tray_icon.run, daemon=True).start()
        self._refresh_tray_tooltip()

    def _tray_status_text(self) -> str:
        return {
            "connected": "● Bağlı",
            "connecting": "● Bağlanılıyor…",
            "disconnecting": "● Kapatılıyor…",
            "error": "● Bağlı — engel aşılamadı",
        }.get(self.connection_state, "○ Bağlı değil")

    def _tray_toggle_text(self) -> str:
        if self.connection_state in ("connected", "error"):
            return "⏹ Bağlantıyı Kes"
        return "⚡ Bağlan"

    def _tray_toggle_connection(self, icon=None, item=None):
        """Connect or disconnect without opening the window, like a VPN tray."""
        self._ui(self.toggle_dns)

    def _refresh_tray_menu(self):
        if self._tray_icon:
            try:
                self._tray_icon.update_menu()
            except Exception:
                pass

    def _refresh_tray_tooltip(self):
        """
        Keep the hover text honest — Windows 11 usually tucks new tray icons into
        the overflow area, so the tooltip is often the only status the user sees
        without opening the window.
        """
        if not self._tray_icon:
            return
        parts = []
        if doh_proxy.is_running():
            parts.append("🔒 Şifreli DNS")
        engine = dpi_bypass.active_engine()
        if engine:
            parts.append("⚡ DPI motoru")
        if not parts and self.user_dns_enabled and self.dns_state and not self.dns_state.get("is_dhcp"):
            parts.append(f"🟢 {self.dns_state.get('preset_name', 'DNS')}")
        status = " · ".join(parts) if parts else "Koruma kapalı"
        try:
            self._tray_icon.title = f"{version.APP_TITLE} — {status}"
        except Exception:
            pass

    def _minimize_to_tray(self):
        """X only hides the window — the app (and DNS management) keeps running."""
        self.withdraw()
        if self._tray_icon and (self.user_dns_enabled or doh_proxy.is_running()):
            try:
                self._tray_icon.notify(
                    "Uygulama tepside çalışmaya devam ediyor. DNS ayarlarınız hâlâ "
                    "yönetiliyor — tamamen kapatmak için tepsi menüsünden Çıkış'ı seçin.",
                    "NetFire DNS arka planda"
                )
            except Exception:
                pass

    def _tray_show_window(self, icon=None, item=None):
        """Restore the main window from tray."""
        self._ui(self._do_show_window)

    def _do_show_window(self):
        """Bring window back to foreground."""
        self.deiconify()
        self.lift()
        self.focus_force()

    def _tray_exit(self, icon=None, item=None):
        """Full quit from tray menu — stops tray, restores DNS, destroys window."""
        self._ui(self.on_app_close)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  HEARTBEAT GUARD
    # ═══════════════════════════════════════════════════════════════════════════════

    def _start_heartbeat_guard(self):
        self._guard = heartbeat_guard.HeartbeatGuard(
            adapter_name=self.selected_adapter,
            on_status_change=self._on_hb_event,
        )
        self._guard.start()

    def toggle_heartbeat_guard(self):
        if self._guard and self._guard.is_running:
            self._guard.stop()
            self.hb_toggle.configure(text="Başlat")
            self.hb_led.configure(text="▪  Durduruldu", text_color=TEXT_MUTED)
            self.log("Heartbeat Guard durduruldu.")
        else:
            if self._guard:
                self._guard.start()
            else:
                self._start_heartbeat_guard()
            self.hb_toggle.configure(text="Durdur")
            if self.user_dns_enabled:
                self.hb_led.configure(text="●  Aktif", text_color=GREEN)
            else:
                self.hb_led.configure(text="●  Bekliyor (bağlanınca başlar)", text_color=TEXT_MUTED)
            self.log("Heartbeat Guard başlatıldı.")

    def _on_hb_event(self, event, data):
        self._ui(self._apply_hb, event, data)

    def _apply_hb(self, event, data):
        if event == "heartbeat":
            ok       = data.get("ok", True)
            ping_ms  = data.get("ping_ms", -1)
            failures = data.get("consecutive_failures", 0)
            preset   = data.get("preset", "—")

            self.hb_ping.configure(text=f"Ping: {ping_ms}ms" if ping_ms >= 0 else "Ping: —")
            self.hb_fails.configure(text=f"Hata: {failures}")
            self.hb_preset.configure(text=preset)

            diagnosis = data.get("diagnosis", "")
            if ok:
                self.hb_led.configure(text="●  Aktif", text_color=GREEN)
                self._recovery_running = False
            else:
                self.hb_led.configure(text=f"●  Hata ({failures}x)", text_color=RED)
                # Say what went wrong, not just that something did
                if diagnosis and failures == 1:
                    self.log(f"💓 Bağlantı kontrolü başarısız: {diagnosis}")
                self._maybe_auto_recover(failures)

        elif event == "failover":
            frm = data.get("from_preset", "?")
            to  = data.get("to_preset", "?")
            self.log(f"🔄 FAILOVER: {frm} → {to}")
            self.log(f"   {data.get('reason', '')}")
            self.hb_preset.configure(text=f"{to} (auto)")
            if to in dns_manager.DNS_PRESETS:
                self.current_preset = to
                self.preset_dropdown.set(to)
            self.refresh_status()

        elif event == "all_failed":
            self.log(f"⚠  {data.get('message', 'Tüm DNS profilleri başarısız.')}")

    # ═══════════════════════════════════════════════════════════════════════════════
    #  VOICE REGIONS
    # ═══════════════════════════════════════════════════════════════════════════════

    def _start_region_scan(self):
        self.region_scan_btn.configure(text="...", state="disabled")
        for w in self._region_widgets.values():
            w["ping"].configure(text="…", text_color=TEXT_FAINT)
        self.log("📡 Ses bölgeleri taranıyor...")
        threading.Thread(target=self._do_region_scan, daemon=True).start()

    def _do_region_scan(self):
        results = connection_checker.check_voice_regions()
        self._ui(self._apply_regions, results)

    def _apply_regions(self, results):
        for label, info in results.items():
            if label not in self._region_widgets:
                continue
            ms = info.get("ms", -1)
            ok = info.get("ok", False)
            color = connection_checker.ping_color(ms)
            self._region_widgets[label]["ping"].configure(
                text=f"{ms}ms" if ok else "✗",
                text_color=color
            )

        self.region_scan_btn.configure(text="Tara", state="normal")
        ok_count = sum(1 for v in results.values() if v["ok"])
        self.log(f"📡 Tarama tamamlandı: {ok_count}/{len(results)} bölge erişilebilir.")

    # ═══════════════════════════════════════════════════════════════════════════════
    #  MULTI-DNS BENCHMARK ENGINE & AUTOPILOT
    # ═══════════════════════════════════════════════════════════════════════════════

    def _start_dns_benchmark(self):
        if not self._alive():
            return
        self.bench_btn.configure(text="Taranıyor...", state="disabled")
        for w in self._bench_widgets.values():
            w["lbl"].configure(text="…", text_color=TEXT_FAINT)
            w["card"].configure(fg_color=SURFACE, border_color=BORDER)
        self.log("⚡ Multi-DNS Hız Testi başlatıldı (6 sağlayıcı taranıyor)...")
        threading.Thread(target=self._do_dns_benchmark, daemon=True).start()

    def _do_dns_benchmark(self):
        res = dns_benchmark.benchmark_all_providers()
        fastest_name, _, _ = dns_benchmark.pick_fastest(res)
        self._ui(self._apply_benchmark_results, res, fastest_name)

    def _apply_benchmark_results(self, results, fastest_name):
        self._bench_done = True
        self.bench_btn.configure(text="⚡  En Hızlı DNS'i Bul & Seç", state="normal")
        any_hijacked = False
        for name, data in results.items():
            if name not in self._bench_widgets:
                continue
            ms = data.get("ms", -1)
            ok = data.get("ok", False)
            hijacked = bool(data.get("hijacked"))
            if hijacked:
                any_hijacked = True
            card = self._bench_widgets[name]["card"]
            lbl = self._bench_widgets[name]["lbl"]

            if ok and ms >= 0:
                if hijacked:
                    lbl.configure(text=f"{ms} ms ⚠", text_color=GOLD)
                    card.configure(fg_color=SURFACE, border_color=GOLD)
                else:
                    lbl.configure(text=f"{ms} ms", text_color=EMBER if name != fastest_name else GREEN)
                    if name == fastest_name:
                        card.configure(fg_color="#0D1F15", border_color=GREEN)
                    else:
                        card.configure(fg_color=SURFACE, border_color=BORDER)
            else:
                lbl.configure(text="Erişilemiyor", text_color=RED)
                card.configure(fg_color=SURFACE, border_color=BORDER)

        if any_hijacked:
            self.log("⚠ Şifresiz DNS (UDP:53) hız testi yanıtları İSS tarafından "
                     "yönlendiriliyor olabilir — şifreli Kanal 2/3 kullanın.")

        # Always order the failover chain by what was actually measured, even
        # when the user keeps a manually chosen preset.
        ranked = [name for name, data in
                  sorted(results.items(),
                         key=lambda kv: (bool(kv[1].get("hijacked")), kv[1].get("ms", 9999)))
                  if data.get("ok") and data.get("ms", -1) >= 0]
        if ranked and self._guard:
            self._guard.set_chain(ranked)

        if fastest_name and fastest_name in results:
            if self._preset_user_chosen and self.current_preset != fastest_name:
                # Never overrule a deliberate choice; just say what was measured
                self.log(f"⚡ En hızlı DNS: {fastest_name} ({results[fastest_name]['ms']} ms) — "
                         f"sizin seçiminiz ({self.current_preset}) korunuyor.")
                return
            self.current_preset = fastest_name
            self.preset_dropdown.set(fastest_name)
            self.log(f"⚡ En hızlı DNS otomatik seçildi: {fastest_name} "
                     f"({results[fastest_name]['ms']} ms) — bağlanmaya hazır.")
            self._sync_action_button()

    def _load_adapters_async(self):
        """
        Read the adapter list off the UI thread, then hand it to _apply_adapters.

        This is also where the one change made at launch happens: if an earlier
        session was killed and left the adapter on 127.0.0.1 with no resolver
        behind it, the machine has no DNS at all until it is put back.
        """
        def _work():
            adapters, repaired = [], None
            try:
                adapters = dns_manager.get_network_adapters()
                if self.is_admin_user:
                    chosen = choose_adapter(self._saved_adapter, adapters)
                    state = dns_manager.get_current_dns(chosen)
                    if state.get("is_local_doh") and not doh_proxy.is_running():
                        dns_manager.reset_dns_to_dhcp(chosen)
                        repaired = chosen
            except Exception:
                _ui_log.exception("Ağ kartları okunamadı")
            finally:
                self._ui(self._apply_adapters, adapters, repaired)
        threading.Thread(target=_work, name="AdapterLoad", daemon=True).start()

    def _apply_adapters(self, adapters, repaired=None):
        try:
            if adapters:
                chosen = choose_adapter(self._saved_adapter, adapters)
                self.adapters = list(adapters)
                self.selected_adapter = chosen
                self._autopilot_last_adapter = chosen
                if self._guard:
                    self._guard.adapter_name = chosen
                self.adapter_dropdown.configure(values=self.adapters)
                self.adapter_dropdown.set(chosen)
            self.adapter_dropdown.configure(state="normal")
            if repaired:
                self.log(f"🩹 Önceki oturumdan kalan 127.0.0.1 DNS ayarı onarıldı ({repaired} otomatik "
                         "moda alındı) — aksi hâlde internet çalışmazdı.")
        finally:
            self._adapters_ready.set()

    def _wait_for_adapters(self):
        """Block a worker until the launch-time adapter list is in (bounded)."""
        self._adapters_ready.wait(30)

    def _start_adapter_autopilot(self):
        def _loop():
            self._wait_for_adapters()
            while not self._autopilot_stop.wait(12):
                try:
                    adapters = dns_manager.get_network_adapters()
                    if adapters and adapters[0] != self._autopilot_last_adapter:
                        new_adapter = adapters[0]
                        self._autopilot_last_adapter = new_adapter
                        self._ui(self._on_adapter_auto_switched, new_adapter, adapters)
                except Exception:
                    pass
        threading.Thread(target=_loop, name="AdapterAutopilot", daemon=True).start()

    def _on_adapter_auto_switched(self, new_adapter, adapters=None):
        old_adapter = self.selected_adapter
        if adapters:
            self.adapters = list(adapters)
            try:
                self.adapter_dropdown.configure(values=self.adapters)
            except Exception:
                pass
        self.selected_adapter = new_adapter
        self.adapter_dropdown.set(new_adapter)
        if self._guard:
            self._guard.adapter_name = new_adapter
        self.log(f"🔄 AĞ OTOPİLOTU: Aktif ağ kartı değişti → {new_adapter}")
        self._identify_network_async()

        if self._is_protection_up() and self.is_admin_user:
            use_doh = (doh_proxy.is_running()
                       or "Kanal 2" in self.active_channel
                       or "Kanal 3" in self.active_channel
                       or self.doh_enabled_var.get())
            preset = self.current_preset

            def _migrate():
                if use_doh:
                    dns_manager.set_local_resolver_dns(new_adapter)
                    self._managed_adapters.add(new_adapter)
                    self._ui(self.log, f"🔒 Yerel DoH DNS yeni karta ({new_adapter}) otomatik uygulandı!")
                else:
                    dns_manager.set_preset_dns(new_adapter, preset)
                    self._managed_adapters.add(new_adapter)
                    self._ui(self.log, f"⚡ {preset} DNS yeni karta ({new_adapter}) otomatik uygulandı!")

                if old_adapter and old_adapter != new_adapter and old_adapter in self._managed_adapters:
                    dns_manager.reset_dns_to_dhcp(old_adapter)
                    self._managed_adapters.discard(old_adapter)
                    self._ui(self.log, f"↪ Eski kart ({old_adapter}) otomatik (DHCP) DNS moduna alındı.")
                self._ui(self.refresh_status)

            threading.Thread(target=_migrate, daemon=True).start()
            return
        self.refresh_status()

    # ═══════════════════════════════════════════════════════════════════════════════
    #  DNS ACTIONS
    # ═══════════════════════════════════════════════════════════════════════════════

    def on_adapter_change(self, choice):
        self.selected_adapter = choice
        self._save_settings()
        if self._guard:
            self._guard.adapter_name = choice
        self.log(f"Ağ kartı: {choice}")
        self.refresh_status()

    def on_preset_change(self, choice):
        self.current_preset = choice
        self._preset_user_chosen = True
        self._save_settings()
        if self._guard:
            self._guard.sync_preset(self.current_preset)
        self.log(f"Profil: {self.current_preset}")
        self._sync_action_button()

    def on_channel_change(self, choice, user_initiated: bool = True, quiet: bool = False):
        self.active_channel = choice
        if user_initiated:
            self._channel_user_chosen = True
        if "Kanal 1" in choice:
            self.chan_desc_lbl.configure(text="🟢 Kanal 1: TürkNet ve engelsiz İSS'ler için hızlı Cloudflare DNS.")
        elif "Kanal 2" in choice:
            self.chan_desc_lbl.configure(text="🔒 Kanal 2: Yerel DoH çözümleyici -- tüm DNS sorguları 443/TLS üzerinden şifrelenir (Windows 10/11).")
        elif "Kanal 3" in choice:
            self.chan_desc_lbl.configure(text="⚡ Kanal 3: Yerel DPI motoru -- ClientHello'yu SNI içinden bölerek Superonline/TT engellerini aşar.")
        # Channels 2 and 3 both route DNS through the local encrypted resolver,
        # so the checkbox is not a separate choice there — showing it unticked
        # while encrypted DNS is actually in use was simply misleading.
        implied = ("Kanal 2" in choice) or ("Kanal 3" in choice)
        self.doh_enabled_var.set(True if implied else False)
        try:
            self.doh_chk.configure(state="disabled" if implied else "normal")
        except Exception:
            pass

        if not quiet:
            self.log(f"Kanal Değişti: {choice}")
        self._save_settings()
        self._sync_action_button()

    def _maybe_auto_recover(self, failures: int):
        """
        Re-establish protection without the user touching anything.

        An ISP can change its DPI behaviour mid-session, and a strategy that
        worked ten minutes ago can stop working. When the heartbeat keeps failing
        while we are connected through the engine, look for a strategy that works
        now instead of sitting there claiming to be connected.
        """
        if self.connection_state != "connected" or self._recovery_running:
            return
        if failures < 2 or "Kanal 3" not in self.active_channel:
            return
        if not self.is_admin_user:
            return

        self._recovery_running = True
        self.log("🔄 Bağlantı bozuldu — çalışan strateji yeniden aranıyor…")

        def worker():
            try:
                report = strategy_finder.find_best_strategy(
                    on_progress=lambda line: self._ui(self.log, line)
                )
                if report.best is not None:
                    ok, message = strategy_finder.apply_report(report)
                    self.selected_profile = report.best.profile
                    self._active_mode = report.best.profile
                    self._ui(self._show_profile, report.best.profile)
                    self._ui(self.log, message)
                    if ok:
                        self._ui(self._remember_network)
                        self._ui(self.log,
                                   f"✅ Toparlandı — {report.best.label} profiline geçildi.")
                        return
                self._ui(self.log, f"⚠ Toparlanamadı: {report.summary()}")
                self._ui(self._set_connection_state, "error")
            except Exception as e:
                self._ui(self.log, f"✗ Otomatik toparlama başarısız: {e}")
            finally:
                self._ui(setattr, self, "_recovery_running", False)

        threading.Thread(target=worker, daemon=True).start()

    def on_profile_change(self, choice):
        """Pick a specific DPI strategy, or hand the decision back to detection."""
        if choice.startswith("Otomatik"):
            self.selected_profile = None
            self._profile_user_chosen = False
            self.log("DPI profili: otomatik (İSS tespitine göre)")
            self._save_settings()
            return
        for name in dpi_engine.PRESETS:
            if dpi_engine.PRESETS[name].name == choice:
                self.selected_profile = name
                self._profile_user_chosen = True
                config = dpi_engine.PRESETS[name]
                self.log(f"DPI profili: {config.name} — {config.description}")
                self._save_settings()
                if self.connection_state == "connected":
                    self.log("↪ Değişikliğin geçerli olması için bağlantıyı kesip yeniden bağlanın.")
                return

    def _alive(self) -> bool:
        """
        Whether there is still a window to update.

        Scheduled work outlives the window: a timer set with after() fires even
        after destroy(), and the callback then raises inside Tcl. Every periodic
        job checks this first.
        """
        try:
            return bool(self.winfo_exists())
        except Exception:
            return False

    def _save_settings(self):
        """
        Persist the choices worth remembering across launches.

        The functions to do this existed but nothing ever called them, so every
        launch reset the user's channel, provider and profile back to defaults.
        Only deliberate choices are marked as manual, which is what stops the
        ISP detector and the speed test from overruling them next time.
        """
        try:
            dns_manager.save_config({
                "version": 1,
                "adapter": self.selected_adapter,
                "channel": self.active_channel,
                "channel_manual": self._channel_user_chosen,
                "dns_preset": self.current_preset,
                "dns_preset_manual": self._preset_user_chosen,
                "dpi_profile": self.selected_profile,
                "dpi_profile_manual": self._profile_user_chosen,
                "udp_voice": bool(self.voice_var.get()),
                "split_dns": bool(self.split_dns_var.get()),
                "check_updates": self.check_updates_enabled,
                "auto_restore_on_exit": bool(self.auto_restore_on_exit.get()),
                "auto_connect_on_start": bool(self.auto_connect_var.get()),
            })
        except Exception as e:
            self.log(f"Ayarlar kaydedilemedi: {e}")

    def toggle_autostart(self):
        """Add or remove the app from Windows startup."""
        enable = bool(self.autostart_var.get())
        ok, message = dns_manager.set_autostart(enable)
        self.log(("🚀 " if ok and enable else "") + message)
        if not ok:
            self.autostart_var.set(dns_manager.is_autostart_enabled())
        self._save_settings()

    def toggle_voice(self):
        """Experimental voice chat (UDP) protection for Kanal 3."""
        enabled = bool(self.voice_var.get())
        dpi_engine.set_user_options(udp_voice=enabled)
        self._save_settings()
        if enabled:
            self.log("🎙 Sesli sohbet koruması açık (deneysel) — Kanal 3'te ses "
                     "sunucularına giden ilk UDP paketlerinin önüne sahte paket eklenir.")
        else:
            self.log("🎙 Sesli sohbet koruması kapalı.")
        if dpi_engine.is_running():
            engine = dpi_engine.get_engine()
            ok, message = engine.apply_config(dataclasses.replace(engine.config, udp_voice=enabled))
            self.log(("↪ " if ok else "⚠ ") + message)
        elif enabled and "Kanal 3" not in self.active_channel:
            self.log("↪ Bu seçenek yalnızca Kanal 3 (DPI Bypass) ile çalışır.")

    def toggle_auto_connect(self):
        """Whether protection should come up by itself when the app starts."""
        self._save_settings()
        if self.auto_connect_var.get():
            self.log("Açılışta otomatik bağlanma açık — uygulama açılınca kendiliğinden BAĞLAN'a basılmış gibi bağlanır.")
        else:
            self.log("Açılışta otomatik bağlanma kapalı.")

    def _maybe_auto_connect(self):
        """
        Connect on launch when the user asked for it.

        Waits for ISP detection and the speed test to finish first, so the
        automatic connection uses the same settings the user would have seen.
        """
        if not self._alive() or not self.auto_connect_var.get():
            return
        if not self.is_admin_user or self.connection_state != "disconnected":
            return
        self.log("⚡ Açılışta otomatik bağlanma başlatılıyor…")
        self.toggle_dns()

    def _display_scaling(self) -> float:
        """
        The factor CustomTkinter applies to every widget on this display.

        Everything that computes a size has to agree on it, so it is read in one
        place. Reading it separately in the dialog code silently fell back to 1.0
        and produced a window taller than the screen.
        """
        try:
            scaling = ctk.ScalingTracker.get_window_scaling(self)
        except Exception:
            scaling = None
        return float(scaling) if scaling else 1.0

    def _fit_window(self):
        """
        Size and centre the window against the actual screen and the actual
        content, in the same units the widgets use.

        CustomTkinter scales every widget by the display's DPI factor, so a
        hard-coded pixel size means something different on each machine. Asking
        the built layout how wide it wants to be, then clamping that to the
        screen, gives a window that fits everywhere: nothing is cut off on a
        laptop, and nothing is needlessly cramped on a desktop.
        """
        self.update_idletasks()
        scaling = self._display_scaling()

        screen_w = self.winfo_screenwidth() / scaling
        screen_h = self.winfo_screenheight() / scaling

        try:
            # +40 leaves room for the scrollbar and the frame's own padding
            wanted_w = self._root_frame.winfo_reqwidth() / scaling + 40
        except Exception:
            wanted_w = 900

        width = int(max(780, min(wanted_w, screen_w * 0.95)))
        height = int(min(980, screen_h * 0.88))
        x = int(max(0, (screen_w - width) / 2))
        y = int(max(0, (screen_h - height) / 2 - 20))

        self.geometry(f"{width}x{height}+{x}+{y}")
        self.minsize(int(min(760, screen_w * 0.9)), int(min(620, screen_h * 0.5)))

    def _ui(self, callback, *args):
        """
        Marshal a call onto the UI thread from a worker.

        Tk refuses to be touched from another thread unless its main loop is
        running, so a background job that finishes during startup or while the
        window is being torn down would otherwise raise and kill that thread.
        The work is best-effort by nature: if there is no UI left to update,
        there is nothing to do.
        """
        try:
            self.after(0, callback, *args)
        except (RuntimeError, tk.TclError):
            pass

    def _is_protection_up(self) -> bool:
        """True when anything of ours is currently applied to the system."""
        return bool(
            self.user_dns_enabled and (
                (self.dns_state and not self.dns_state.get("is_dhcp")) or
                dpi_bypass.is_dpi_bypass_running() or
                doh_proxy.is_running()
            )
        )

    def _sync_action_button(self):
        # Never fight the state machine mid-transition, and do not quietly paper
        # over an error state — if the connection came up but the block was not
        # beaten, the button must keep saying so until the user acts.
        if self.connection_state in ("connecting", "disconnecting"):
            return
        if self.connection_state == "error" and self._is_protection_up():
            return
        self._set_connection_state("connected" if self._is_protection_up() else "disconnected")

    def toggle_dns(self):
        if self.connection_state in ("connecting", "disconnecting"):
            return

        if not self.is_admin_user:
            messagebox.showwarning("Yönetici Gerekli",
                                   "DNS ve DPI tüneli değiştirmek için uygulamayı Yönetici olarak çalıştırın.")
            self.elevate_admin()
            return

        is_managed = self._is_protection_up()
        self.action_btn.configure(state="disabled")
        threading.Thread(target=self._do_toggle, args=(is_managed,), daemon=True).start()

    def _do_toggle(self, is_managed):
        if is_managed:
            self._do_disconnect()
        else:
            self._do_connect()

    # ── connect ─────────────────────────────────────────────────────────────────

    def _do_connect(self):
        """
        Bring protection up and *prove* it works before reporting success.

        A VPN client that says "connected" while the traffic is still blocked is
        worse than useless, so this applies the settings, then opens real TLS
        connections to the targets. If they are still refused, it walks the
        profile ladder until something measurably works, and only then reports a
        connection.
        """
        self._set_connection_state("connecting")
        self._ui(self.log, "⏳ Bağlanılıyor…")
        self._wait_for_adapters()      # pressed within the first seconds after launch
        self._prepare_connection()

        use_doh = ("Kanal 2" in self.active_channel
                   or "Kanal 3" in self.active_channel
                   or self.doh_enabled_var.get())
        messages = []

        # 1) DNS layer
        rules = self._split_rules if self.split_dns_var.get() else []
        if use_doh:
            doh_proxy.set_split_rules(rules)
            summary = self._describe_split_rules(rules)
            if summary:
                self._ui(self.log, summary)
        elif any(r.source != "default" for r in rules):
            self._ui(self.log, "🏢 Bu ağın kurum içi adları var. Kanal 1 bunları çözemeyebilir; Kanal 2 "
                               "iç adları kurumun DNS'ine, gerisini şifreli DNS'e yönlendirir.")
        if use_doh:
            doh_ok, doh_msg = doh_proxy.start(self.current_preset)
            messages.append(doh_msg)
            if doh_ok:
                _, dns_msg = dns_manager.set_local_resolver_dns(self.selected_adapter)
                self._managed_adapters.add(self.selected_adapter)
                messages.append(dns_msg)
            else:
                # Being offline is worse than being unencrypted
                _, dns_msg = dns_manager.set_preset_dns(self.selected_adapter, self.current_preset)
                self._managed_adapters.add(self.selected_adapter)
                messages.append(f"↪ Şifresiz {self.current_preset} DNS'e geçildi.\n{dns_msg}")
        else:
            _, dns_msg = dns_manager.set_preset_dns(self.selected_adapter, self.current_preset)
            self._managed_adapters.add(self.selected_adapter)
            messages.append(dns_msg)

        # 2) DPI layer
        engine_wanted = "Kanal 3" in self.active_channel
        if engine_wanted:
            mode = self.selected_profile or dpi_bypass.resolve_mode(self.isp_info)
            self._active_mode = mode
            engine_ok, engine_msg = dpi_bypass.start_dpi_bypass(mode=mode)
            messages.append(engine_msg)
            if not engine_ok:
                self._ui(self._on_connect_done, False, "\n".join(messages),
                           "Motor başlatılamadı")
                return

        # 3) Verify — the part that makes "connected" mean something
        self._ui(self.log, "\n".join(messages))
        self._ui(self.log, "🔍 Bağlantı doğrulanıyor…")
        self._set_progress("Hedeflere gerçek bağlantı deneniyor…")
        results = [strategy_finder.probe_host(host) for host in strategy_finder.DEFAULT_TARGETS]
        blocked = [r for r in results if not r.ok]

        for result in results:
            self._ui(self.log,
                       f"    {result.host}: {'✓ açık' if result.ok else '✗ ' + result.diagnosis}")

        if not blocked:
            self._ui(self._on_connect_done, True, "", "Bağlandı ve doğrulandı")
            return

        # 4) Still blocked → find a profile that measurably works
        if engine_wanted:
            self._ui(self.log,
                       f"⚠ {len(blocked)} hedef hâlâ kapalı — çalışan strateji aranıyor…")
            report = strategy_finder.find_best_strategy(
                targets=tuple(r.host for r in blocked),
                on_progress=lambda line: (self._ui(self.log, line),
                                          self._set_progress(line.strip())),
            )
            if report.best is not None:
                applied_ok, applied_msg = strategy_finder.apply_report(report)
                self.selected_profile = report.best.profile
                self._active_mode = report.best.profile
                self._ui(self._show_profile, report.best.profile)
                self._ui(self.log, applied_msg)
                if applied_ok:
                    self._ui(self._on_connect_done, True, "",
                               f"Bağlandı — {report.best.label} profili ile")
                    return
            verdict = diagnostics.classify_block(blocked[0].host)
            self._ui(self.log, f"🔎 {verdict.get('message')}")
            for item in verdict.get("evidence", []):
                self._ui(self.log, f"    · {item}")
            self._ui(self._on_connect_done, False, "",
                       "Bağlanıldı ama engel aşılamadı")
            return

        self._ui(self._on_connect_done, True, "",
                   f"Bağlandı ({len(blocked)} hedef hâlâ kapalı — Kanal 3'ü deneyin)")

    def _ui_wait(self, callback, *args, timeout: float = 10.0):
        """Run `callback` on the UI thread and wait for it (worker threads only)."""
        done = threading.Event()

        def run():
            try:
                callback(*args)
            finally:
                done.set()
        self._ui(run)
        done.wait(timeout)

    def _prepare_connection(self):
        """
        The network work that used to run at launch: ISP lookup, DNS speed test
        and recognising this network. It runs here, after the user pressed
        Connect, so opening the app talks to nothing. Results are kept for the
        session; recommendations never override a choice the user made by hand.
        """
        need_isp = not self._isp_detected
        need_bench = not self._bench_done
        need_identify = not self._network_key
        # Split DNS is worked out on every connect: the network may have changed,
        # and it must be read before the adapter is pointed at 127.0.0.1
        self._split_rules = self._build_split_rules() if self.split_dns_var.get() else []
        if not (need_isp or need_bench or need_identify):
            return

        self._set_progress("Ağ hazırlanıyor (İSS, en hızlı DNS)…")
        found = {}

        def isp_and_network():
            info = dpi_bypass.detect_isp() if need_isp else dict(self.isp_info or {})
            found["isp"] = info
            if need_identify:
                try:
                    key, label = network_memory.identify(info, self.selected_adapter)
                    found["network"] = (key, label, network_memory.recall(key))
                except Exception:
                    pass

        def bench():
            results = dns_benchmark.benchmark_all_providers()
            found["bench"] = (results, dns_benchmark.pick_fastest(results)[0])

        workers = [threading.Thread(target=isp_and_network, daemon=True)]
        if need_bench:
            workers.append(threading.Thread(target=bench, daemon=True))
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=12)

        # Apply in order of trust: ISP guess, then what was measured on this network
        if need_isp and "isp" in found:
            self._ui_wait(self._apply_isp_info, found["isp"], False)
        if "bench" in found:
            self._ui_wait(self._apply_benchmark_results, *found["bench"])
        if "network" in found:
            key, label, remembered = found["network"]
            self._ui_wait(self._apply_network_memory, key, label, remembered, True)

    def _protected_domains(self):
        """Names a network-announced suffix must never pull out of the encrypted path."""
        names = list(dpi_engine.TARGET_DOMAINS)
        names += [u.hostname for u in doh_proxy.DEFAULT_UPSTREAMS]
        return names

    def _build_split_rules(self):
        try:
            original = dns_manager.get_current_dns(self.selected_adapter).get("ipv4") or []
            return split_dns.build_rules(self.selected_adapter, original,
                                         protected=self._protected_domains())
        except Exception as e:
            self._ui(self.log, f"🏢 Bölünmüş DNS kuralları okunamadı: {e}")
            return []

    def _describe_split_rules(self, rules):
        """Log line listing the rules worth mentioning (not the built-in zones)."""
        named = [r for r in rules if r.source != "default"]
        defaults = len(rules) - len(named)
        if not rules:
            return ""
        shown = "; ".join(r.describe() for r in named[:4])
        extra = f" (+{len(named) - 4})" if len(named) > 4 else ""
        base = f"🏢 Bölünmüş DNS: {shown}{extra}" if named else "🏢 Bölünmüş DNS: kurum soneki yok"
        if defaults:
            base += f" · yerel ağ adları ({defaults} bölge) modeme/kurum DNS'ine"
        return base

    def toggle_split_dns(self):
        self._save_settings()
        if self.split_dns_var.get():
            self.log("🏢 Bölünmüş DNS açık — kurum iç adları kurumun DNS'ine, gerisi şifreli DNS'e gider.")
        else:
            self.log("🏢 Bölünmüş DNS kapalı — tüm sorgular şifreli DNS'e gider (iç adlar çözülemeyebilir).")
        if doh_proxy.is_running():
            self.log("↪ Değişikliğin geçerli olması için bağlantıyı kesip yeniden bağlanın.")

    def open_split_dns_editor(self):
        """Manual split-DNS rules, with what the network announces shown alongside."""
        path = split_dns.rules_file_path()
        window = ctk.CTkToplevel(self)
        window.title("🏢 İç Ağ — Bölünmüş DNS")
        window.geometry("620x560")
        window.configure(fg_color=BG)
        window.transient(self)

        ctk.CTkLabel(
            window,
            text=("Kanal 2/3 açıkken buradaki alan adları kurumun kendi DNS sunucusuna,\n"
                  "diğer her şey şifreli DNS'e gider. Satır başına: alan_adı sunucu [sunucu …]\n"
                  "Ağın duyurduğu sonekler otomatik eklenir (aşağıda); elle yazdıklarınız önceliklidir."),
            font=ctk.CTkFont(family="Segoe UI Variable", size=12),
            text_color=TEXT_DIM, justify="left"
        ).pack(anchor="w", padx=18, pady=(16, 6))

        box = ctk.CTkTextbox(
            window, height=200, fg_color=CONSOLE_BG, text_color=EMBER,
            font=ctk.CTkFont(family="Cascadia Code", size=12),
            corner_radius=10, border_width=1, border_color=BORDER
        )
        box.pack(fill="both", expand=True, padx=18, pady=(0, 6))
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                box.insert("end", handle.read())
        except FileNotFoundError:
            box.insert("end", "# Örnek:\n# sirket.local 10.0.0.9 10.0.0.10\n")

        found = ctk.CTkLabel(
            window, text="Ağın duyurduğu iç adlar okunuyor…",
            font=ctk.CTkFont(family="Cascadia Code", size=11),
            text_color=TEXT_MUTED, justify="left", wraplength=580
        )
        found.pack(anchor="w", padx=18, pady=(0, 4))

        status = ctk.CTkLabel(
            window, text=f"Dosya: {path}",
            font=ctk.CTkFont(family="Segoe UI Variable", size=10),
            text_color=TEXT_FAINT
        )
        status.pack(anchor="w", padx=18)

        def discover():
            adapters, search = split_dns.discover_adapters()
            original = dns_manager.get_current_dns(self.selected_adapter).get("ipv4") or []
            auto = split_dns.rules_from_adapters(adapters, search, self.selected_adapter,
                                                 original, self._protected_domains())
            named = [r.describe() for r in auto if r.source == "auto"]
            text = ("Otomatik: " + "; ".join(named)) if named else \
                "Otomatik: bu ağ bir kurum soneki duyurmuyor."
            if doh_proxy.is_running() and not named:
                text += "  (bağlıyken kart 127.0.0.1'e baktığı için bağlantıyı kesip tekrar bakın)"

            def show():
                try:
                    if window.winfo_exists():
                        found.configure(text=text)
                except tk.TclError:
                    pass
            self._ui(show)
        threading.Thread(target=discover, daemon=True).start()

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(fill="x", padx=18, pady=(6, 16))

        def save():
            text = box.get("1.0", "end").strip() + "\n"
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(text)
            except Exception as e:
                status.configure(text=f"Kaydedilemedi: {e}", text_color=RED)
                return
            rules = split_dns.parse_rules_text(text)
            status.configure(text=f"Kaydedildi — {len(rules)} kural", text_color=GREEN)
            self.log(f"🏢 İç ağ kuralları kaydedildi: {len(rules)} kural.")
            if doh_proxy.is_running():
                self.log("↪ Değişikliğin geçerli olması için bağlantıyı kesip yeniden bağlanın.")

        ctk.CTkButton(bar, text="💾 Kaydet", command=save,
                      fg_color=ACCENT, hover_color=ACCENT_DIM,
                      height=32, corner_radius=8).pack(side="left")
        ctk.CTkButton(bar, text="Kapat", command=window.destroy,
                      fg_color=SURFACE, hover_color=BORDER, text_color=TEXT_MUTED,
                      height=32, width=80, corner_radius=8).pack(side="right")

    def _on_connect_done(self, ok, message, label):
        if message:
            self.log(message)
        self.log(f"{'✅' if ok else '⚠'}  {label}")
        if ok and "hâlâ kapalı" not in label:
            self._remember_network()
        self.user_dns_enabled = True
        self._set_connection_state("connected" if ok else "error")
        if self._guard:
            self._guard.is_dns_active = True
            self.hb_led.configure(text="●  Aktif", text_color=GREEN)
        self.action_btn.configure(state="normal")
        self.refresh_status()
        if ok and not self._update_checked:
            # Asked once per session, only after the user chose to connect
            self._update_checked = True
            self._check_updates_async()

    # ── disconnect ──────────────────────────────────────────────────────────────

    def _do_disconnect(self):
        """
        Take protection down and *verify* the machine is back to normal — the
        adapter on the user's own DNS servers, both engines stopped, nothing of
        ours left listening.
        """
        self._set_connection_state("disconnecting")
        self._ui(self.log, "⏳ Bağlantı kesiliyor…")

        _, engine_msg = dpi_bypass.stop_dpi_bypass()
        _, doh_msg = doh_proxy.stop()
        dns_msg = self._restore_original_dns()

        problems = []
        if dpi_bypass.is_dpi_bypass_running():
            problems.append("DPI motoru hâlâ çalışıyor")
        if doh_proxy.is_running():
            problems.append("DoH çözümleyici hâlâ çalışıyor")

        state = dns_manager.get_current_dns(self.selected_adapter)
        if state.get("is_local_doh"):
            problems.append("DNS hâlâ 127.0.0.1'e bakıyor")

        restored = ", ".join(state.get("ipv4") or []) or "Otomatik (DHCP)"
        self._ui(self._on_disconnect_done, problems,
                   f"{dns_msg}\n{engine_msg}\n{doh_msg}", restored)

    def _on_disconnect_done(self, problems, message, restored):
        self.log(message)
        if problems:
            self.log("⚠ Kapatma eksik kaldı: " + ", ".join(problems))
            self._set_connection_state("error")
        else:
            self.log("🔌 Bağlantı kesildi. DNS otomatik (DHCP) moduna döndürüldü.")
            self._set_connection_state("disconnected")
        self.user_dns_enabled = False
        self.dns_active_start_time = None
        self._last_block_kind = None
        if self._guard:
            self._guard.is_dns_active = False
            if self._guard.is_running:
                self.hb_led.configure(text="●  Bekliyor (bağlanınca başlar)", text_color=TEXT_MUTED)
                self.hb_ping.configure(text="Ping: —")
        self.action_btn.configure(state="normal")
        self.refresh_status()

    # ── state machine ───────────────────────────────────────────────────────────

    def _set_connection_state(self, state: str):
        """Drive the button and the status text from one place, like a VPN client."""
        self.connection_state = state
        appearance = {
            "disconnected":  ("⚡  BAĞLAN", ACCENT, ACCENT_DIM, "normal"),
            "connecting":    ("⏳  BAĞLANILIYOR…", GOLD, GOLD, "disabled"),
            "connected":     ("⏹  BAĞLANTIYI KES", RED, RED_DIM, "normal"),
            "disconnecting": ("⏳  KAPATILIYOR…", GOLD, GOLD, "disabled"),
            "error":         ("⏹  BAĞLANTIYI KES (sorun var)", RED, RED_DIM, "normal"),
        }[state]
        text, colour, hover, button_state = appearance

        banner = {
            "disconnected":  ("BAĞLI DEĞİL", TEXT_MUTED, TEXT_FAINT,
                              "Sistem ayarlarınıza dokunulmadı"),
            "connecting":    ("BAĞLANILIYOR…", GOLD, GOLD,
                              "Ayarlar uygulanıyor ve doğrulanıyor"),
            "connected":     ("BAĞLI", GREEN, GREEN,
                              "Erişim gerçek bağlantıyla doğrulandı"),
            "disconnecting": ("KAPATILIYOR…", GOLD, GOLD,
                              "Motorlar durduruluyor, DNS geri yükleniyor"),
            "error":         ("BAĞLI — ENGEL AŞILAMADI", RED, RED,
                              "Ayrıntı için günlüğe bakın"),
        }[state]
        label, label_colour, led_colour, detail = banner

        def apply():
            self.action_btn.configure(text=text, fg_color=colour,
                                      hover_color=hover, state=button_state)
            self.conn_state_lbl.configure(text=label, text_color=label_colour)
            self.conn_led.configure(text_color=led_colour)
            self.conn_detail_lbl.configure(text=detail)
            try:
                self.ember_strip.set_mode(state)
            except Exception:
                pass
            self._refresh_tray_menu()
            self._refresh_tray_tooltip()
        self._ui(apply)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  STATUS REFRESH
    # ═══════════════════════════════════════════════════════════════════════════════

    def refresh_status(self):
        if not self._alive():
            return
        self.bar_led.configure(text_color=GOLD)
        self.bar_text.configure(text="Güncelleniyor...")
        threading.Thread(target=self._do_refresh, daemon=True).start()

    def _do_refresh(self):
        self._wait_for_adapters()
        dns = dns_manager.get_current_dns(self.selected_adapter)   # local read only
        if self.connection_state == "disconnected" and not self.user_dns_enabled:
            # Not connected: do not reach out to the target at all
            disc = {"accessible": None, "ping_ms": -1, "details": "Bağlandığınızda test edilir."}
        else:
            disc = connection_checker.check_target_tls()
        self._ui(self._apply_refresh, dns, disc)

    def _apply_refresh(self, dns, disc):
        now = datetime.datetime.now().strftime("%H:%M:%S")
        self.dns_state = dns
        self._watchdog_check(dns)
        self._refresh_tray_tooltip()
        self._explain_failure_if_needed(disc)

        v4 = ", ".join(dns.get("ipv4", [])) or "Otomatik (DHCP)"
        v6 = ", ".join(dns.get("ipv6", [])) or "Otomatik (DHCP)"
        self.v4_lbl.configure(text=f"IPv4:  {v4}")
        self.v6_lbl.configure(text=f"IPv6:  {v6}")

        preset = dns.get("preset_name", "DHCP")

        # DNS card — check local DoH BEFORE Cloudflare because safety_net puts
        # 1.1.1.1 as secondary, which also sets is_cloudflare=True.
        if dns.get("is_local_doh"):
            doh_up = doh_proxy.stats().get("active_upstream", "") if doh_proxy.is_running() else ""
            self.dns_card.configure(fg_color="#0D1F15", border_color="#1A4D2E")
            self.dns_icon_lbl.configure(text="🔒")
            self.dns_title_lbl.configure(text="Yerel Şifreli DNS (DoH)", text_color=GREEN)
            self.dns_desc_lbl.configure(text=doh_up or "127.0.0.1 · ::1 (443/TLS)")
        elif dns.get("is_cloudflare"):
            self.dns_card.configure(fg_color="#0D1F15", border_color="#1A4D2E")
            self.dns_icon_lbl.configure(text="⚡")
            self.dns_title_lbl.configure(text="Cloudflare DNS", text_color=GREEN)
            self.dns_desc_lbl.configure(text="1.1.1.1 · 1.0.0.1  (IPv4+IPv6)")
        elif dns.get("is_google"):
            self.dns_card.configure(fg_color="#24140B", border_color="#5A2E12")
            self.dns_icon_lbl.configure(text="🔵")
            self.dns_title_lbl.configure(text="Google DNS", text_color="#60A5FA")
            self.dns_desc_lbl.configure(text="8.8.8.8 · 8.8.4.4  (IPv4+IPv6)")
        elif dns.get("is_quad9"):
            self.dns_card.configure(fg_color=PURPLE_BG, border_color="#2E1F60")
            self.dns_icon_lbl.configure(text="🛡")
            self.dns_title_lbl.configure(text="Quad9 DNS", text_color=PURPLE)
            self.dns_desc_lbl.configure(text="9.9.9.9 · 149.112.112.112")
        elif dns.get("is_adguard"):
            self.dns_card.configure(fg_color="#0D1F15", border_color="#1A4D2E")
            self.dns_icon_lbl.configure(text="🛡")
            self.dns_title_lbl.configure(text="AdGuard DNS", text_color=GREEN)
            self.dns_desc_lbl.configure(text="94.140.14.14 · 94.140.15.15")
        elif dns.get("is_opendns"):
            self.dns_card.configure(fg_color=ACCENT_BG, border_color=BORDER_GLOW)
            self.dns_icon_lbl.configure(text="🟠")
            self.dns_title_lbl.configure(text="OpenDNS", text_color=EMBER)
            self.dns_desc_lbl.configure(text="208.67.222.222 · 208.67.220.220")
        elif dns.get("is_controld"):
            self.dns_card.configure(fg_color=PURPLE_BG, border_color="#2E1F60")
            self.dns_icon_lbl.configure(text="🎛")
            self.dns_title_lbl.configure(text="ControlD DNS", text_color=PURPLE)
            self.dns_desc_lbl.configure(text="76.76.2.0 · 76.76.10.0")
        elif dns.get("is_dhcp"):
            self.dns_card.configure(fg_color=PANEL, border_color=BORDER)
            self.dns_icon_lbl.configure(text="🌐")
            self.dns_title_lbl.configure(text="Varsayılan (DHCP)", text_color=TEXT_MUTED)
            self.dns_desc_lbl.configure(text="İSS varsayılan DNS")
        else:
            self.dns_card.configure(fg_color=PANEL, border_color=BORDER)
            self.dns_icon_lbl.configure(text="🔧")
            self.dns_title_lbl.configure(text="Özel DNS", text_color=GOLD)
            self.dns_desc_lbl.configure(text=v4[:35])

        # Target connection card
        if disc.get("accessible") is None:
            self.disc_card.configure(fg_color=PANEL, border_color=BORDER)
            self.disc_icon_lbl.configure(text="💤")
            self.disc_title_lbl.configure(text="Bağlı değil", text_color=TEXT_MUTED)
            self.disc_desc_lbl.configure(text=disc.get("details", ""))
            self.bar_led.configure(text_color=TEXT_MUTED)
            disc_short = "test edilmedi"
        elif disc.get("accessible"):
            ping = disc.get("ping_ms", -1)
            self.disc_card.configure(fg_color="#0D1F15", border_color="#1A4D2E")
            self.disc_icon_lbl.configure(text="💬")
            self.disc_title_lbl.configure(text=f"Erişilebilir  ·  {ping}ms", text_color=GREEN)
            self.disc_desc_lbl.configure(text="Hedef sunuculara TLS bağlantısı doğrulandı.")
            self.bar_led.configure(text_color=GREEN)
            disc_short = f"OK ({ping}ms)"
        else:
            self.disc_card.configure(fg_color=RED_BG, border_color="#4D1A1A")
            self.disc_icon_lbl.configure(text="🚫")
            self.disc_title_lbl.configure(text="Erişilemiyor", text_color=RED)
            reason = disc.get("details") or "DNS değiştirip tekrar deneyin."
            self.disc_desc_lbl.configure(text=reason[:58])
            self.bar_led.configure(text_color=RED)
            disc_short = "Kapalı"

        self.bar_text.configure(
            text=f"{preset}  ·  Hedef {disc_short}  ·  {self.selected_adapter}  ·  {self._engine_summary()}  ·  {now}"
        )
        self._sync_action_button()

    def _engine_summary(self) -> str:
        """One-line live state of the bypass engines for the status bar."""
        parts = []

        engine = dpi_bypass.active_engine()
        if engine == dpi_bypass.ENGINE_NATIVE:
            st = dpi_bypass.engine_stats()
            text = f"⚡ Yerel motor {st.get('packets_rewritten', 0)} paket"
            if st.get("udp_flows"):
                text += f" · 🎙 {st.get('udp_flows', 0)} ses akışı"
            parts.append(text)

        if doh_proxy.is_running():
            st = doh_proxy.stats()
            text = f"🔒 DoH {st.get('queries', 0)} sorgu"
            if st.get("split_queries"):
                text += f" · 🏢 {st.get('split_queries')} iç"
            parts.append(text)

        return "  ·  ".join(parts) if parts else "Motor kapalı"

    def _schedule_auto_refresh(self):
        if not self._alive():
            return
        self.refresh_status()
        self.after(30_000, self._schedule_auto_refresh)

    def _tick_active_timer(self):
        if not self._alive():
            return
        is_managed = self.user_dns_enabled and self.dns_state and not self.dns_state.get("is_dhcp")

        if is_managed:
            if self.dns_active_start_time is None:
                self.dns_active_start_time = time.time()
            elapsed = int(time.time() - self.dns_active_start_time)
            hrs = elapsed // 3600
            mins = (elapsed % 3600) // 60
            secs = elapsed % 60

            h_str = f"{hrs:02d}"
            m_str = f"{mins:02d}"
            s_str = f"{secs:02d}"

            self.lbl_hours.configure(text=h_str, text_color=EMBER)
            self.lbl_mins.configure(text=m_str, text_color=EMBER)
            self.lbl_secs.configure(text=s_str, text_color=EMBER)

            # Pulsing colon effect (blinks every second)
            sep_color = EMBER if (elapsed % 2 == 0) else BORDER
            self.lbl_sep1.configure(text_color=sep_color)
            self.lbl_sep2.configure(text_color=sep_color)

            self.dns_timer_lbl.configure(
                text=f"⏱  Aktif Süre: {h_str}:{m_str}:{s_str}",
                text_color=EMBER
            )

            preset_name = self.dns_state.get("preset_name", "DNS") if self.dns_state else "DNS"
            self.timer_frame.configure(fg_color="#0D1F15", border_color="#1A4D2E")
            self.timer_status_badge.configure(
                text=f"🟢 {preset_name.upper()} AKTİF KORUMA",
                fg_color=GREEN_BG, text_color=GREEN
            )
        else:
            self.dns_active_start_time = None
            self.lbl_hours.configure(text="00", text_color=TEXT_FAINT)
            self.lbl_mins.configure(text="00", text_color=TEXT_FAINT)
            self.lbl_secs.configure(text="00", text_color=TEXT_FAINT)
            self.lbl_sep1.configure(text_color=TEXT_FAINT)
            self.lbl_sep2.configure(text_color=TEXT_FAINT)

            self.dns_timer_lbl.configure(
                text="⏱  Aktif Süre: Pasif",
                text_color=TEXT_MUTED
            )

            self.timer_frame.configure(fg_color=PANEL, border_color=BORDER)
            self.timer_status_badge.configure(
                text="⚪ PASİF — DNS KAPALI",
                fg_color=SURFACE, text_color=TEXT_MUTED
            )

        self.after(1000, self._tick_active_timer)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  MISC
    # ═══════════════════════════════════════════════════════════════════════════════

    def show_info_dialog(self):
        """Open a detailed, dark-themed information & user guide window."""
        dialog = ctk.CTkToplevel(self)
        dialog.title(f"ℹ {version.APP_TITLE} — Bilgi & Kullanım Rehberi")
        # Clamp to the screen in the same units the widgets use, so the guide
        # does not open taller than the desktop on a scaled display.
        scaling = self._display_scaling()
        dlg_w = 720
        dlg_h = int(min(700, (self.winfo_screenheight() / scaling) * 0.82))
        dialog.geometry(f"{dlg_w}x{dlg_h}")
        dialog.configure(fg_color="#100C0B")
        dialog.transient(self)
        dialog.grab_set()

        # Center dialog relative to main window
        try:
            dialog.update_idletasks()
            x = self.winfo_x() + (self.winfo_width() // 2) - (dlg_w // 2)
            y = self.winfo_y() + (self.winfo_height() // 2) - (dlg_h // 2)
            dialog.geometry(f"{dlg_w}x{dlg_h}+{max(0, x)}+{max(0, y)}")
        except Exception:
            pass

        # Title bar header frame
        hdr = ctk.CTkFrame(dialog, fg_color="#1E1612", corner_radius=12)
        hdr.pack(fill="x", padx=16, pady=(16, 8))

        ctk.CTkLabel(
            hdr, text=f"⚡ {version.APP_TITLE} — Uygulama Rehberi & Bilgi",
            font=ctk.CTkFont(family="Segoe UI Variable Display", size=16, weight="bold"),
            text_color="#FFFFFF"
        ).pack(side="left", padx=16, pady=12)

        # Scrollable Content Body
        body = ctk.CTkScrollableFrame(dialog, fg_color="#150F0D", corner_radius=12)
        body.pack(fill="both", expand=True, padx=16, pady=8)

        text_sections = [
            ("⚡ 3 Adımda Başla",
             "1. Uygulamayı Yönetici olarak açın (başlıkta sarı 'Yönetici Yap' düğmesi görünüyorsa henüz değilsiniz).\n"
             "2. Kanalı seçmenize gerek yok: BAĞLAN'a bastığınızda İSS'niz algılanır ve uygun kanal ile en hızlı DNS "
             "otomatik seçilir. Uygulamayı açmak tek başına hiçbir şey yapmaz.\n"
             "3. ⚡ BAĞLAN'a basın. Uygulama ayarları uygular, sonra gerçek bir bağlantı kurup çalıştığını doğrular "
             "ve ancak o zaman 'BAĞLI' yazar.\n\n"
             "Hepsi bu. İşiniz bitince ⏹ BAĞLANTIYI KES deyin; DNS ayarınız otomatik (DHCP) moda, yani modeminizin "
             "verdiği ayara geri döner.\n\n"
             "İpucu: Tepsi simgesine sağ tıklayıp doğrudan ⚡ Bağlan / ⏹ Bağlantıyı Kes diyebilirsiniz; pencereyi "
             "açmanız gerekmez."),

            ("🆕 v3.7'de neler yeni?",
             "• Sıra Örtüşmesi profili: İlk TLS parçasının önüne sahte bir el sıkışma eklenir; DPI kutusu sahte alan "
             "adını okurken sunucu gerçeğini birleştirir. Durum takipli DPI'lara karşı yeni bir seçenek.\n\n"
             "• 🎙 Sesli sohbet koruması (deneysel): Kanal 3'te sesli sohbet sunucularına giden ilk UDP paketlerinin "
             "önüne sahte paketler eklenir. Sesli kanala bağlanamıyorsanız açın; varsayılan olarak kapalıdır.\n\n"
             "• 🧠 Ağ hafızası: Bir ağda doğrulanmış bağlantı kurulduğunda kanal ve profil o ağ için hatırlanır. Aynı "
             "ağa döndüğünüzde uygulama oradan başlar; elle yaptığınız seçimler her zaman önceliklidir.\n\n"
             "• 🕵 DNS sızıntı testi: Sorgularınızı gerçekte kimin yanıtladığını ve tarayıcılarınızın kendi şifreli "
             "DNS'ini kullanıp kullanmadığını gösterir.\n\n"
             "• Hedef alan adı listesi 21 alan adına genişletildi (yalnızca hedef siteler profili için).\n\n"
             "• Güncelleme bildirimi: Yeni sürüm yayınlandığında başlıkta bir düğme belirir. Uygulama kendiliğinden "
             "hiçbir şey indirmez."),

            ("🔌 'BAĞLAN' ve 'BAĞLANTIYI KES' tam olarak ne yapar?",
             "BAĞLAN yalnızca ayar uygulamaz — uyguladıktan sonra hedef sunuculara gerçek bir şifreli bağlantı açıp sınar. "
             "Hâlâ engelliyse çalışan bir yöntem bulana kadar stratejileri tek tek dener ve ancak ölçtüğü bir başarıdan sonra "
             "'BAĞLI' der. Bulamazsa nedenini günlüğe yazar, butonu 'ENGEL AŞILAMADI' durumunda bırakır; size asla sahte bir "
             "'bağlandı' göstermez.\n\n"
             "BAĞLANTIYI KES motorları durdurur, DNS'inizi otomatik (DHCP) moda alır ve sonra kontrol eder: motor gerçekten durdu mu, "
             "şifreli çözümleyici kapandı mı, ağ kartı hâlâ uygulamaya mı bakıyor. Eksik kalan olursa size söyler."),

            ("🔀 Hangi kanal? (emin değilseniz otomatik seçime güvenin)",
             "🟢 Kanal 1 — Standart DNS\n"
             "    İSS'niz engelleme yapmıyorsa en hızlısı. Yalnızca DNS sunucunuzu değiştirir.\n\n"
             "🔒 Kanal 2 — Şifreli DNS (DoH)\n"
             "    İSS'niz DNS yanıtlarını değiştiriyorsa (discord.com'u engel sunucusuna yönlendiriyorsa) bunu çözer. "
             "Uygulama kendi çözümleyicisini bilgisayarınızda çalıştırır; tüm sorgular 443/TLS üzerinden şifreli gider.\n\n"
             "⚡ Kanal 3 — DPI Bypass\n"
             "    İSS'niz bağlantının içindeki alan adını görüp bağlantıyı kesiyorsa gereken budur. Uygulamanın kendi paket "
             "motoru devreye girer, şifreli DNS de birlikte açılır. Türk Telekom / Avea ve Superonline için önerilen kanal budur."),

            ("🎯 Çalışmadıysa: uygulama size nedenini söyler",
             "Bağlantı kurulamadığında günlükte '🔎 Erişim sorunu teşhisi:' satırını arayın:\n\n"
             "• 'SNI ENGELİ ... RST paketiyle kesiyor'  →  Kanal 3'e geçin, sonra 🎯 Strateji Bul'a basın.\n"
             "• 'DNS KAÇIRMA ... engel sunucusuna'  →  Kanal 2 yeterlidir.\n"
             "• 'TCP bağlantısı hiç kurulamıyor'  →  IP seviyesinde engel; bu araç aşamaz, VPN gerekir.\n"
             "• 'Şifreli DNS sunucularına ulaşılamıyor'  →  İnternet bağlantınızı kontrol edin.\n\n"
             "Uygulamanın tüm kayıtları %APPDATA%\\NetFireDNS\\logs\\netfire.log dosyasında tutulur (tepsi menüsü → "
             "Günlük Klasörünü Aç). Hata bildirirken bu dosyayı eklemek sorunu bulmayı çok kolaylaştırır.\n\n"
             "🔬 Test & Kanıtla düğmesi tüm kontrolleri tek seferde yapıp paylaşılabilir bir rapor üretir; genel IP'niz "
             "maskelenir. Sorun bildirirken bu raporu ekleyin."),

            ("🧠 Gelişmiş kullanım",
             "• 🎯 Strateji Bul: Profilleri en hafiften en agresife doğru dener ve hattınızda gerçekten çalışanı ölçerek "
             "seçer. Bir şey çalışmıyorsa ilk başvuracağınız düğme budur.\n\n"
             "• DPI Profili menüsü: 'Otomatik' bırakabilir ya da elle seçebilirsiniz. Türk Telekom / Avea hattında ölçümle "
             "doğrulanan yöntem 'Durum Takipli DPI' profilidir.\n\n"
             "• Yalnızca belirli sitelere dokunsun: %APPDATA%\\NetFireDNS\\blacklist.txt dosyasına satır satır alan adı yazarsanız "
             "motor sadece onlara dokunur, diğer trafiğinize hiç karışmaz.\n\n"
             "• Otomatik toparlama: Bağlıyken İSS davranışını değiştirirse uygulama kendi kendine çalışan yeni bir strateji "
             "arar ve ona geçer; sizin bir şey yapmanız gerekmez.\n\n"
             "• Şirket / okul ağı: Kanal 2/3 açıkken iç adlar (intranet, dosya sunucusu) kurumun kendi DNS'ine, gerisi "
             "şifreli DNS'e gider. Ağın duyurduğu sonek otomatik algılanır; eksik olanları 🏢 İç Ağ düğmesinden "
             "'sirket.local 10.0.0.9' biçiminde ekleyebilirsiniz.\n\n"
             "• Bağlantıyı kestikten sonra bir site tarayıcıda hâlâ açılıyorsa: tarayıcınız kendi şifreli DNS'ini "
             "kullanıyor ya da sayfayı önbellekten gösteriyor olabilir. 🕵 Sızıntı Testi bunu size söyler."),

            ("🔔 Pencereyi kapatmak uygulamayı kapatmaz",
             "X düğmesi uygulamayı sistem tepsisine küçültür, koruma çalışmaya devam eder. Tamamen çıkmak için tepsi "
             "simgesine sağ tıklayıp Çıkış'ı seçin.\n\n"
             "Windows 11 yeni tepsi simgelerini gizli alana (görev çubuğundaki ^ oku) koyar. Simgeyi oradan sürükleyip görev "
             "çubuğuna bırakırsanız kalıcı görünür olur. Simgenin üzerine geldiğinizde koruma durumu yazar."),

            ("🛡 Ayarlarınıza ne oluyor?",
             "Uygulamayı açmak hiçbir ayara dokunmaz ve ağa hiçbir şey göndermez; İSS tespiti, hız testi ve bağlantı "
             "kontrolleri BAĞLAN'a bastığınızda başlar. BAĞLAN dediğinizde seçtiğiniz kanala göre DNS "
             "ayarlanır; BAĞLANTIYI KES dediğinizde ağ kartı yeniden otomatik (DHCP) moda döner, yani modeminizin ya da "
             "İSS'nizin verdiği DNS kullanılır. Çıkışta da aynısı yapılır; 'Çıkışta DNS'i otomatik (DHCP) moduna geri "
             "döndür' kutusunun işaretini kaldırırsanız Kanal 1'deki DNS çıkıştan sonra da korunur. Şifreli DNS "
             "(127.0.0.1) ise her durumda geri alınır, çünkü uygulama kapanınca çalışmaz.\n\n"
             "Yalnızca uygulamanın ayarladığı ağ kartlarına dokunulur; VPN, WSL veya Docker gibi diğer kartlardaki "
             "DNS ayarlarınız korunur.\n\n"
             "Uygulama zorla kapatılırsa diye iki güvenlik ağı vardır: ikincil DNS olarak Cloudflare yazılır, böylece "
             "internetiniz kesilmez; ve uygulama bir sonraki açılışında DNS'i otomatik moda geri alır. Ağ sürücüsü, son "
             "bağlantı kapandığında Windows tarafından kaldırılır.\n\n"
             "Ağ hafızası yalnızca bu bilgisayarda, %APPDATA%\\NetFireDNS\\networks.json dosyasında tutulur ve ağı "
             "kısaltılmış bir parmak iziyle tanır. Silmek için tepsi menüsünden 'Bu Ağın Hafızasını Sil'i seçin."),

            ("📜 Lisans & Telif Bilgisi",
             "Geliştirici: Berk Elmalı (https://github.com/berkelmali/NetFire-DNS)\n"
             "Bu proje açık kaynak kodludur. Kodları kullanan veya yeniden dağıtan herkes geliştirici atıf şartını "
             "korumakla yükümlüdür.\n\n"
             "İlham alınan açık kaynak projeler: GoodbyeDPI (ValdikSS, Apache-2.0) ve zapret (bol-van, MIT). "
             "Bu projelerin kodu kullanılmamıştır; teknikler bağımsız olarak "
             "yeniden yazılmıştır.")
        ]

        for title, desc in text_sections:
            sec_frame = ctk.CTkFrame(body, fg_color="#211813", corner_radius=10)
            sec_frame.pack(fill="x", padx=8, pady=6)

            ctk.CTkLabel(
                sec_frame, text=title,
                font=ctk.CTkFont(family="Segoe UI Variable", size=13, weight="bold"),
                text_color="#E8590C"
            ).pack(anchor="w", padx=14, pady=(10, 4))

            ctk.CTkLabel(
                sec_frame, text=desc,
                font=ctk.CTkFont(family="Segoe UI Variable", size=11),
                text_color="#E9DED5", justify="left", wraplength=545
            ).pack(anchor="w", padx=14, pady=(0, 10))

        # Close Button
        ctk.CTkButton(
            dialog, text="Anladım, Kapat",
            font=ctk.CTkFont(family="Segoe UI Variable", size=12, weight="bold"),
            fg_color="#E8590C", hover_color="#B9460A",
            height=38, corner_radius=8,
            command=dialog.destroy
        ).pack(fill="x", padx=16, pady=12)

    def open_log_folder(self):
        """Show the folder holding the log file, for attaching it to a bug report."""
        folder = app_log.log_dir()
        try:
            os.makedirs(folder, exist_ok=True)
            os.startfile(folder)
        except Exception as e:
            self.log(f"Günlük klasörü açılamadı: {e}")

    def manual_flush_dns(self):
        self.log("DNS önbelleği temizleniyor...")
        threading.Thread(target=lambda: self._ui(self.log, dns_manager.flush_dns_cache()), daemon=True).start()

    def clear_logs(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")
        self.log("Günlük temizlendi.")

    def save_logs_to_file(self):
        """Export system log console text to a .log file."""
        try:
            from tkinter import filedialog
            content = self.log_box.get("1.0", "end").strip()
            if not content:
                messagebox.showinfo("Bilgi", "Kaydedilecek günlük verisi bulunamadı.")
                return
            desktop = os.path.join(os.path.expanduser("~"), "Desktop")
            file_path = filedialog.asksaveasfilename(
                initialdir=desktop,
                initialfile="netfire_dns_system.log",
                defaultextension=".log",
                filetypes=[("Log Files", "*.log"), ("Text Files", "*.txt"), ("All Files", "*.*")]
            )
            if file_path:
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(content)
                self.log(f"💾 Sistem günlüğü kaydedildi: {file_path}")
                messagebox.showinfo("Başarılı", f"Sistem günlüğü başarıyla kaydedildi:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Hata", f"Günlük kaydedilemedi: {e}")

    def log(self, text):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        _ui_log.info(text)
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{ts}]  {text}\n")
        try:
            line_count = int(self.log_box.index("end-1c").split(".")[0])
            if line_count > self.MAX_LOG_LINES:
                excess = line_count - self.MAX_LOG_LINES
                self.log_box.delete("1.0", f"{excess + 1}.0")
        except Exception:
            pass
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def elevate_admin(self):
        """
        Hand the session over to an elevated copy and get out of the way.

        The old process used to stay behind: sys.exit inside a Tk callback only
        raises SystemExit, which Tk swallows, so the unelevated window kept
        sitting there next to the new one. Nothing here needs cleaning up — an
        unelevated instance never changed a system setting — so once the
        elevated copy is on its way, this one closes itself for real.
        """
        self.log("Yönetici izni talep ediliyor…")

        # Let go of the single-instance lock first: the elevated copy claims it
        # on startup, and holding on here would make it wait — or give up.
        admin_utils.release_single_instance()

        if not admin_utils.relaunch_as_admin():
            admin_utils.claim_single_instance(wait_seconds=0)   # nobody took over
            messagebox.showerror("Yönetici Gerekli",
                                  "DNS değiştirmek için Yönetici olarak çalıştırın.")
            return

        self.log("✓ Yönetici kopyası başlatıldı, bu pencere kapanıyor…")
        self._handover_exit()

    def _handover_exit(self):
        """Close this instance completely, leaving nothing running behind."""
        self._cleanup_done = True          # an unelevated copy has nothing to undo
        self._autopilot_stop.set()

        if self._guard:
            try:
                self._guard.stop()
            except Exception:
                pass
        if self._tray_icon:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
        try:
            self.destroy()
        except Exception:
            pass

        # Background threads and Tk timers would otherwise keep the interpreter
        # alive after the window is gone, which is exactly the leftover process
        # this is meant to prevent. os._exit skips atexit, so close the log here.
        app_log.shutdown()
        os._exit(0)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  DIAGNOSTICS & AUTOMATIC STRATEGY
    # ═══════════════════════════════════════════════════════════════════════════════

    def _explain_failure_if_needed(self, disc):
        """
        When the target goes unreachable, say *why* instead of just showing a red
        card. The check runs off the UI thread and only when the state actually
        changes, so a persistent outage does not spam the log every 30 seconds.
        """
        if disc.get("accessible") is None:
            return                      # not connected, nothing was tested
        if disc.get("accessible"):
            if self._last_block_kind not in (None, "ok"):
                self.log("✓ Bağlantı düzeldi.")
            self._last_block_kind = "ok"
            return

        if self._last_block_kind not in (None, "ok"):
            return                      # already explained this outage

        self._last_block_kind = "checking"

        def worker():
            try:
                verdict = diagnostics.classify_block("discord.com")
            except Exception as e:
                self._ui(self.log, f"Teşhis çalıştırılamadı: {e}")
                self._ui(setattr, self, "_last_block_kind", None)
                return
            self._ui(self._show_block_verdict, verdict)

        threading.Thread(target=worker, daemon=True).start()

    def _show_block_verdict(self, verdict):
        self._last_block_kind = verdict.get("kind")
        self.log(f"🔎 Erişim sorunu teşhisi: {verdict.get('message')}")
        for item in verdict.get("evidence", []):
            self.log(f"    · {item}")

        kind = verdict.get("kind")
        if kind in ("sni_rst", "sni_timeout") and "Kanal 3" not in self.active_channel:
            self.log("↪ Öneri: Kanal 3 (DPI Bypass) veya 🎯 Strateji Bul.")
        elif kind in ("dns_hijack", "mitm") and "Kanal 2" not in self.active_channel:
            self.log("↪ Öneri: Kanal 2 (şifreli DNS).")

    def open_blacklist_editor(self):
        """
        Edit the domain list from inside the app.

        The engine has always been able to restrict itself to a list of domains,
        but the only way to write that list was to create a file by hand in
        %APPDATA% — so in practice nobody used it.
        """
        path = os.path.join(dns_manager._get_backup_dir(), "blacklist.txt")

        window = ctk.CTkToplevel(self)
        window.title("📝 Alan Adı Listesi")
        window.geometry("560x520")
        window.configure(fg_color=BG)
        window.transient(self)

        ctk.CTkLabel(
            window,
            text=("Motor yalnızca buradaki alan adlarına dokunur.\n"
                  "Liste boş bırakılırsa tüm trafiğe uygulanır."),
            font=ctk.CTkFont(family="Segoe UI Variable", size=12),
            text_color=TEXT_DIM, justify="left"
        ).pack(anchor="w", padx=18, pady=(16, 6))

        box = ctk.CTkTextbox(
            window, fg_color=CONSOLE_BG, text_color=EMBER,
            font=ctk.CTkFont(family="Cascadia Code", size=12),
            corner_radius=10, border_width=1, border_color=BORDER
        )
        box.pack(fill="both", expand=True, padx=18, pady=(0, 8))

        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                box.insert("end", handle.read())
        except FileNotFoundError:
            box.insert("end", "# Satır başına bir alan adı, # ile yorum\n")

        status = ctk.CTkLabel(
            window, text=f"Dosya: {path}",
            font=ctk.CTkFont(family="Segoe UI Variable", size=10),
            text_color=TEXT_FAINT
        )
        status.pack(anchor="w", padx=18)

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(fill="x", padx=18, pady=(6, 16))

        def fill_targets():
            box.delete("1.0", "end")
            listed = "\n".join(dpi_engine.PRESETS["targets_only"].hostnames)
            box.insert("end", "# Hedef alan adları\n" + listed + "\n")

        def save():
            try:
                with open(path, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(box.get("1.0", "end").strip() + "\n")
            except Exception as e:
                status.configure(text=f"Kaydedilemedi: {e}", text_color=RED)
                return
            listed = dpi_engine.load_hostname_list(path)
            status.configure(
                text=(f"Kaydedildi — {len(listed)} alan adı" if listed
                      else "Kaydedildi — liste boş, motor tüm trafiğe uygulanır"),
                text_color=GREEN
            )
            self.log(f"📝 Alan adı listesi kaydedildi: {len(listed)} kayıt.")
            if self.connection_state == "connected":
                self.log("↪ Değişikliğin geçerli olması için bağlantıyı kesip yeniden bağlanın.")

        ctk.CTkButton(bar, text="💾 Kaydet", command=save,
                      fg_color=ACCENT, hover_color=ACCENT_DIM,
                      height=32, corner_radius=8).pack(side="left")
        ctk.CTkButton(bar, text="Hedef alan adlarını doldur", command=fill_targets,
                      fg_color=SURFACE, hover_color=BORDER, text_color=TEXT_MUTED,
                      height=32, corner_radius=8).pack(side="left", padx=8)
        ctk.CTkButton(bar, text="Kapat", command=window.destroy,
                      fg_color=SURFACE, hover_color=BORDER, text_color=TEXT_MUTED,
                      height=32, width=80, corner_radius=8).pack(side="right")

    def open_diagnostics(self):
        """Collect a shareable diagnostic report and show it in its own window."""
        window = ctk.CTkToplevel(self)
        window.title("🔬 Test & Kanıtla — Tanılama Raporu")
        window.geometry("760x620")
        window.configure(fg_color=BG)
        window.transient(self)

        box = ctk.CTkTextbox(
            window, fg_color=CONSOLE_BG, text_color=EMBER,
            font=ctk.CTkFont(family="Cascadia Code", size=11),
            corner_radius=10, border_width=1, border_color=BORDER
        )
        box.pack(fill="both", expand=True, padx=16, pady=(16, 8))
        box.insert("end", "Tanılama çalışıyor, lütfen bekleyin…\n\n")

        bar = ctk.CTkFrame(window, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=(0, 16))

        def copy_report():
            self.clipboard_clear()
            self.clipboard_append(box.get("1.0", "end").strip())
            self.log("📋 Tanılama raporu panoya kopyalandı.")

        ctk.CTkButton(bar, text="📋 Panoya Kopyala", command=copy_report,
                      fg_color=ACCENT, hover_color=ACCENT_DIM,
                      height=32, corner_radius=8).pack(side="left")
        ctk.CTkButton(bar, text="Kapat", command=window.destroy,
                      fg_color=SURFACE, hover_color=BORDER, text_color=TEXT_MUTED,
                      height=32, width=90, corner_radius=8).pack(side="right")

        def _safe_update(fn):
            try:
                if window.winfo_exists():
                    fn()
            except tk.TclError:
                pass

        def worker():
            def progress(message):
                self._ui(_safe_update, lambda m=message: box.insert("end", f"  … {m}\n"))
            try:
                report = diagnostics.collect_report(on_progress=progress)
            except Exception as e:
                report = f"Tanılama başarısız: {e}"
            self._ui(_safe_update, lambda r=report: (box.delete("1.0", "end"), box.insert("end", r)))

        threading.Thread(target=worker, daemon=True).start()

    def run_strategy_finder(self):
        """Measure which bypass profile actually works on this line, then apply it."""
        if not self.is_admin_user:
            messagebox.showwarning(
                "Yönetici Gerekli",
                "Strateji taraması motoru açıp kapattığı için Yönetici yetkisi ister."
            )
            return

        if not messagebox.askyesno(
            "Otomatik Strateji Bulucu",
            "Uygulama, engel aşma profillerini tek tek deneyip bu hatta gerçekten "
            "çalışanı bulacak.\n\nTarama sırasında bağlantınız birkaç kez kesilip "
            "yeniden kurulabilir (yaklaşık 1-2 dakika).\n\nDevam edilsin mi?"
        ):
            return

        self.log("🎯 Otomatik strateji taraması başlatıldı…")
        threading.Thread(target=self._do_strategy_scan, daemon=True).start()

    def _set_progress(self, text: str):
        """Show what a long operation is doing, next to the connection state."""
        def apply():
            try:
                self.conn_detail_lbl.configure(text=text[:70])
            except Exception:
                pass
        self._ui(apply)

    def _do_strategy_scan(self):
        def progress(message):
            self._ui(self.log, message)
            self._set_progress(message.strip())

        try:
            report = strategy_finder.find_best_strategy(on_progress=progress)
        except Exception as e:
            self._ui(self.log, f"✗ Strateji taraması başarısız: {e}")
            return

        self._ui(self.log, f"🎯 {report.summary()}")

        if report.best is not None:
            ok, message = strategy_finder.apply_report(report)
            self._ui(self.log, message)
            if ok:
                self.selected_profile = report.best.profile
                self._active_mode = report.best.profile
                self._ui(self._show_profile, report.best.profile)
                self._ui(self.channel_seg.set, "⚡ Kanal 3: DPI Bypass")
                self._ui(self.on_channel_change, "⚡ Kanal 3: DPI Bypass", False, True)
        elif report.dns_hijack_suspected:
            self._ui(self.channel_seg.set, "🔒 Kanal 2: DoH Şifreli")
            self._ui(self.on_channel_change, "🔒 Kanal 2: DoH Şifreli", False, True)
            self._ui(self.log, "↪ Kanal 2 (şifreli DNS) seçildi — engel DNS katmanında.")

        self._ui(self.refresh_status)

    # ═══════════════════════════════════════════════════════════════════════════════
    #  SHUTDOWN & CRASH SAFETY
    # ═══════════════════════════════════════════════════════════════════════════════

    def _register_emergency_cleanup(self):
        """
        Make sure DNS is never left pointing at a resolver that is no longer
        running. Closing the window is the happy path; Ctrl+C, a SIGTERM or an
        unhandled exception used to skip cleanup entirely and leave the machine
        with 127.0.0.1 and nothing listening on it — i.e. no DNS at all.
        """
        atexit.register(self._emergency_cleanup)
        for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGBREAK", signal.SIGTERM)):
            try:
                signal.signal(sig, self._on_termination_signal)
            except (ValueError, OSError):
                pass    # not the main thread, or unsupported on this platform

        # Closing the console window (running `python main.py`) does not raise
        # KeyboardInterrupt and skips atexit, so hook the Windows console events
        # directly — this is the path that used to leave DNS pointing at a dead
        # resolver.
        if sys.platform == "win32":
            try:
                import ctypes
                handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

                def _console_handler(event):
                    if event in (0, 1, 2, 5, 6):   # C, BREAK, CLOSE, LOGOFF, SHUTDOWN
                        self._emergency_cleanup()
                    return False                   # let Windows continue closing

                self._console_handler = handler_type(_console_handler)
                ctypes.windll.kernel32.SetConsoleCtrlHandler(self._console_handler, True)
            except Exception:
                pass

    def _on_termination_signal(self, signum, frame):
        self._emergency_cleanup()
        app_log.shutdown()
        os._exit(0)

    def _emergency_cleanup(self):
        """Idempotent teardown, safe to call from a signal handler or atexit."""
        if self._cleanup_done:
            return
        self._cleanup_done = True
        self._autopilot_stop.set()

        was_local_doh = doh_proxy.is_running()
        for stop in (doh_proxy.stop, dpi_bypass.stop_dpi_bypass):
            try:
                stop()
            except Exception:
                pass

        if not self.is_admin_user:
            return
        # Fail safe: this also runs from atexit, a signal handler and the
        # console-close thread, where reading a Tk variable raises
        # ("main thread is not in main loop"). If the preference cannot be
        # read, restore — a skipped restore can leave DNS on 127.0.0.1 with the
        # resolver gone, i.e. no internet.
        try:
            auto_restore = bool(self.auto_restore_on_exit.get())
        except Exception:
            auto_restore = True
        try:
            adapter_state = (None if (auto_restore or was_local_doh)
                             else dns_manager.get_current_dns(self.selected_adapter))
        except Exception:
            adapter_state = None
            auto_restore = True
        try:
            if should_restore_on_exit(auto_restore, was_local_doh, adapter_state):
                self._restore_original_dns()
        except Exception:
            pass

    def _restore_original_dns(self) -> str:
        """
        Reset managed DNS adapters to automatic (DHCP) mode on disconnect.

        Only touches `self.selected_adapter`, adapters this app configured, or
        any adapter still pointing at the local DoH resolver (127.0.0.1 / ::1).
        Unrelated adapters with intentional static DNS (corporate VPN, WSL,
        Docker, Pi-hole) are left intact.
        """
        messages = []

        # Clean up the backup file if it exists — we are going to DHCP anyway
        try:
            if os.path.exists(dns_manager.BACKUP_FILE):
                os.remove(dns_manager.BACKUP_FILE)
        except Exception:
            pass

        targets = adapters_to_reset(
            self.selected_adapter,
            self.adapters or ["Wi-Fi", "Ethernet"],
            self._managed_adapters,
            dns_manager.get_current_dns,
        )
        for adapter in targets:
            _, msg = dns_manager.reset_dns_to_dhcp(adapter)
            messages.append(msg)
            self._managed_adapters.discard(adapter)

        return "\n".join(messages) or "DNS otomatik (DHCP) moduna döndürüldü."

    def _watchdog_check(self, dns_state):
        """
        Called on every status refresh: if the adapter still points at the local
        resolver while the resolver is gone, put DNS back before the user
        notices they have no internet.
        """
        if not dns_state.get("is_local_doh") or doh_proxy.is_running():
            return
        self.log("⚠ Yerel DoH çözümleyici çalışmıyor ama DNS hâlâ 127.0.0.1'e bakıyor — geri alınıyor.")
        if self.is_admin_user:
            ok, msg = dns_manager.reset_dns_to_dhcp(self.selected_adapter)
            self.log(msg)
            self.user_dns_enabled = False

    def on_app_close(self):
        """Full application shutdown — restores DNS, stops the engines, exits."""
        self._save_settings()

        # Stop heartbeat guard
        if self._guard:
            self._guard.stop()

        # Stops both engines and restores DNS (idempotent with the signal path)
        self._emergency_cleanup()

        # Stop tray icon
        if self._tray_icon:
            try:
                self._tray_icon.stop()
            except Exception:
                pass

        self.destroy()
        app_log.shutdown()
        sys.exit(0)


# ─── Entry ────────────────────────────────────────────────────────────────────────

def main():
    app_log.setup()
    app = NetFireDNSApp()
    app.mainloop()

if __name__ == "__main__":
    main()
