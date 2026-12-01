"""
NetFire DNS v3.9.1 — Bugfix Regression Test Suite
Covers the 10 concrete fixes in v3.9.1 without requiring Administrator rights,
network access, or a Tk display.

Run: py -m tests.test_v391_fixes
"""

import os
import sys
import threading
from dataclasses import replace
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import connection_checker
import dns_benchmark
import dns_manager
import doh_proxy
import dpi_bypass
import dpi_engine
import gui
import strategy_finder
import version

PASSED = 0
FAILED = 0


def check(label: str, condition: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print(f"  [PASS] {label}")
    else:
        FAILED += 1
        print(f"  [FAIL] {label}  {detail}")


class _StubWidget:
    """Minimal stand-in for CustomTkinter widgets during headless logic tests."""

    def __init__(self):
        self.value = None
        self.config = {}

    def set(self, val):
        self.value = val

    def configure(self, **kw):
        self.config.update(kw)


class _StubTextbox:
    """Tracks inserted lines and line-range deletions like Tk Text."""

    def __init__(self):
        self.lines = []
        self.state = "disabled"

    def configure(self, **kw):
        if "state" in kw:
            self.state = kw["state"]

    def insert(self, _where, text):
        for chunk in text.splitlines():
            self.lines.append(chunk)

    def index(self, _spec):
        # Tk reports 1-based line number of the trailing empty line after '\n'
        return f"{len(self.lines) + 1}.0"

    def delete(self, start, end):
        start_line = int(start.split(".")[0]) - 1
        end_line = int(end.split(".")[0]) - 1
        del self.lines[start_line:end_line]

    def see(self, _where):
        pass


# ─── [1] Failover UI handler (preset_seg removal) ────────────────────────────────

def test_failover_ui():
    print("\n[1] Failover olayı (preset_seg düzeltmesi)")
    with open(os.path.join(os.path.dirname(__file__), "..", "gui.py"), "r", encoding="utf-8") as f:
        gui_src = f.read()
    check("gui.py içinde eski 'preset_seg' referansı yok", "preset_seg" not in gui_src)

    app = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
    app.hb_preset = _StubWidget()
    app.preset_dropdown = _StubWidget()
    app.current_preset = "Cloudflare"
    logs = []
    refreshed = []
    app.log = logs.append
    app.refresh_status = lambda: refreshed.append(True)

    for provider in dns_manager.DNS_PRESETS:
        app._apply_hb("failover", {"from_preset": "Cloudflare", "to_preset": provider, "reason": "test"})
        check(f"failover → {provider} dropdown ve durum güncelleniyor",
              app.preset_dropdown.value == provider and app.current_preset == provider)
    check("failover sonrası refresh_status çağrıldı", len(refreshed) == len(dns_manager.DNS_PRESETS))


# ─── [2] Adapter autopilot keeps Kanal 2/3 encrypted ──────────────────────────────

def test_adapter_autopilot():
    print("\n[2] Ağ Otopilotu Kanal 2/3 şifreli DNS koruması")

    def make_app(channel, doh_on):
        app = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
        app.adapters = ["Wi-Fi", "Ethernet"]
        app.selected_adapter = "Wi-Fi"
        app.adapter_dropdown = _StubWidget()
        app.active_channel = channel
        app.current_preset = "Cloudflare"
        app.is_admin_user = True
        app.user_dns_enabled = True
        app.dns_state = {"is_dhcp": False}
        app.doh_enabled_var = type("V", (), {"get": lambda self: doh_on})()
        app._managed_adapters = {"Wi-Fi"}
        app._guard = type("G", (), {"adapter_name": "Wi-Fi"})()
        app.log = lambda msg: None
        app._identify_network_async = lambda: None
        app.refresh_status = lambda: None
        app._ui = lambda fn, *a: fn(*a)
        return app

    # Kanal 2/3: DoH active → must call set_local_resolver_dns, never set_preset_dns
    calls = []
    done = threading.Event()
    app_doh = make_app("⚡ Kanal 3: DPI Bypass", True)
    app_doh.refresh_status = lambda: done.set()

    with patch.object(doh_proxy, "is_running", return_value=True), \
         patch.object(dpi_bypass, "is_dpi_bypass_running", return_value=True), \
         patch.object(dns_manager, "set_local_resolver_dns",
                      side_effect=lambda a: (calls.append(("local_doh", a)), (True, ""))[1]), \
         patch.object(dns_manager, "set_preset_dns",
                      side_effect=lambda a, p, **kw: (calls.append(("preset", a, p)), (True, ""))[1]), \
         patch.object(dns_manager, "reset_dns_to_dhcp",
                      side_effect=lambda a: (calls.append(("dhcp", a)), (True, ""))[1]):
        app_doh._on_adapter_auto_switched("Ethernet", ["Ethernet", "Wi-Fi"])
        done.wait(timeout=3)

    check("Kanal 3 geçişinde set_local_resolver_dns çağrıldı", ("local_doh", "Ethernet") in calls, str(calls))
    check("Kanal 3 geçişinde şifresiz set_preset_dns çağrılmadı",
          not any(c[0] == "preset" for c in calls), str(calls))
    check("eski yönetilen kart (Wi-Fi) DHCP'ye alındı", ("dhcp", "Wi-Fi") in calls, str(calls))
    check("HeartbeatGuard adaptör adı güncellendi", app_doh._guard.adapter_name == "Ethernet")
    check("yönetilen adaptör kümesi güncellendi", app_doh._managed_adapters == {"Ethernet"})

    # Kanal 1: plaintext preset → must call set_preset_dns and clean old adapter
    calls2 = []
    done2 = threading.Event()
    app_plain = make_app("🟢 Kanal 1: Standart", False)
    app_plain.refresh_status = lambda: done2.set()

    with patch.object(doh_proxy, "is_running", return_value=False), \
         patch.object(dpi_bypass, "is_dpi_bypass_running", return_value=False), \
         patch.object(dns_manager, "set_local_resolver_dns",
                      side_effect=lambda a: (calls2.append(("local_doh", a)), (True, ""))[1]), \
         patch.object(dns_manager, "set_preset_dns",
                      side_effect=lambda a, p, **kw: (calls2.append(("preset", a, p)), (True, ""))[1]), \
         patch.object(dns_manager, "reset_dns_to_dhcp",
                      side_effect=lambda a: (calls2.append(("dhcp", a)), (True, ""))[1]):
        app_plain._on_adapter_auto_switched("Ethernet", ["Ethernet", "Wi-Fi"])
        done2.wait(timeout=3)

    check("Kanal 1 geçişinde set_preset_dns çağrıldı", ("preset", "Ethernet", "Cloudflare") in calls2, str(calls2))
    check("Kanal 1 geçişinde eski kart temizlendi", ("dhcp", "Wi-Fi") in calls2, str(calls2))


# ─── [3] DNS benchmark single-pass, 0 ms & hijack marking ───────────────────────

def test_benchmark_fixes():
    print("\n[3] DNS Hız Testi (tek geçiş, 0 ms ve hijacking tespiti)")
    sample = {
        "Cloudflare": {"ms": 0, "ok": True, "ips": ["162.159.128.233"], "hijacked": False, "info": {}},
        "Google":     {"ms": 15, "ok": True, "ips": ["162.159.129.232"], "hijacked": False, "info": {}},
        "Quad9":      {"ms": -1, "ok": False, "ips": [], "hijacked": False, "info": {}},
    }
    name, ms, _ = dns_benchmark.pick_fastest(sample)
    check("0 ms yanıtı geçerli sayılıyor ve seçiliyor", name == "Cloudflare" and ms == 0, f"{name}/{ms}")

    hijacked_sample = {
        "Cloudflare": {"ms": 3, "ok": True, "ips": ["195.175.254.2"], "info": {}},
        "Google":     {"ms": 22, "ok": True, "ips": ["162.159.129.232"], "info": {}},
        "Quad9":      {"ms": 4, "ok": True, "ips": ["127.0.0.1"], "info": {}},
    }
    flagged = dns_benchmark.mark_hijacked_results(hijacked_sample, ["162.159.128.233"])
    check("hijacking tespit edildi", flagged)
    check("farklı /16 engel IP'si hijacked işaretlendi", hijacked_sample["Cloudflare"]["hijacked"])
    check("bogon IP (127.0.0.1) hijacked işaretlendi", hijacked_sample["Quad9"]["hijacked"])
    check("aynı /16 CDN IP'si temiz kaldı", not hijacked_sample["Google"]["hijacked"])

    best_name, _, _ = dns_benchmark.pick_fastest(hijacked_sample)
    check("hijacked olmayan sağlayıcı öncelikli seçiliyor", best_name == "Google", str(best_name))

    # GUI _do_dns_benchmark must invoke benchmark_all_providers only ONCE
    app = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
    captured = []
    app._ui = lambda fn, *a: captured.append((fn, a))
    bench_calls = []

    def fake_bench():
        bench_calls.append(1)
        return sample

    with patch.object(dns_benchmark, "benchmark_all_providers", side_effect=fake_bench):
        app._do_dns_benchmark()
    check("_do_dns_benchmark benchmark'ı yalnızca 1 kez çalıştırıyor", len(bench_calls) == 1, str(len(bench_calls)))
    check("_do_dns_benchmark en hızlıyı doğru geçiriyor", captured and captured[0][1][1] == "Cloudflare")

    # _apply_benchmark_results updates guard chain even when user chose manual preset
    app2 = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
    app2.bench_btn = _StubWidget()
    app2._bench_widgets = {
        k: {"card": _StubWidget(), "lbl": _StubWidget()}
        for k in ("Cloudflare", "Google", "Quad9")
    }
    app2._preset_user_chosen = True
    app2.current_preset = "Google"
    app2.preset_dropdown = _StubWidget()
    app2.log = lambda msg: None
    app2._sync_action_button = lambda: None
    chains = []
    app2._guard = type("G", (), {"set_chain": lambda self, c: chains.append(c)})()

    app2._apply_benchmark_results(sample, "Cloudflare")
    check("elle seçim korunurken bile failover zinciri güncelleniyor",
          chains == [["Cloudflare", "Google"]], str(chains))
    check("0 ms etiketi ekrana yazılıyor", app2._bench_widgets["Cloudflare"]["lbl"].config.get("text") == "0 ms")


# ─── [4] DNS status card branches ───────────────────────────────────────────────

def test_dns_status_card():
    print("\n[4] DNS Durum Kartı (Yerel DoH + tüm sağlayıcılar)")

    def run_refresh(dns_state):
        app = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
        app.dns_state = None
        app.selected_adapter = "Wi-Fi"
        app.v4_lbl = _StubWidget()
        app.v6_lbl = _StubWidget()
        app.dns_card = _StubWidget()
        app.dns_icon_lbl = _StubWidget()
        app.dns_title_lbl = _StubWidget()
        app.dns_desc_lbl = _StubWidget()
        app.disc_card = _StubWidget()
        app.disc_icon_lbl = _StubWidget()
        app.disc_title_lbl = _StubWidget()
        app.disc_desc_lbl = _StubWidget()
        app.bar_led = _StubWidget()
        app.bar_text = _StubWidget()
        app._watchdog_check = lambda d: None
        app._refresh_tray_tooltip = lambda: None
        app._explain_failure_if_needed = lambda d: None
        app._engine_summary = lambda: "Motor"
        app._sync_action_button = lambda: None

        disc = {"accessible": False, "ping_ms": -1, "details": "SNI engeli — İSS bağlantıyı RST ile kesti"}
        with patch.object(doh_proxy, "is_running", return_value=True), \
             patch.object(doh_proxy, "stats", return_value={"active_upstream": "Cloudflare (cloudflare-dns.com)"}):
            app._apply_refresh(dns_state, disc)
        return app

    # Safety-net Kanal 2/3 sets BOTH is_local_doh=True and is_cloudflare=True
    doh_app = run_refresh({
        "ipv4": ["127.0.0.1", "1.1.1.1"], "ipv6": ["::1"],
        "is_local_doh": True, "is_cloudflare": True, "is_dhcp": False, "preset_name": "Yerel DoH",
    })
    check("Kanal 2/3'te (safety_net) kart 'Yerel Şifreli DNS (DoH)' gösteriyor",
          "Yerel Şifreli DNS" in doh_app.dns_title_lbl.config.get("text", ""),
          str(doh_app.dns_title_lbl.config))
    check("erişilemiyor kartı gerçek teşhisi gösteriyor",
          "SNI engeli" in doh_app.disc_desc_lbl.config.get("text", ""),
          str(doh_app.disc_desc_lbl.config))

    for flag, expected in (
        ("is_adguard", "AdGuard DNS"),
        ("is_opendns", "OpenDNS"),
        ("is_controld", "ControlD DNS"),
    ):
        a = run_refresh({"ipv4": ["1.2.3.4"], "ipv6": [], flag: True, "is_dhcp": False, "preset_name": expected})
        check(f"{flag} → '{expected}' gösteriyor",
              a.dns_title_lbl.config.get("text") == expected, str(a.dns_title_lbl.config))


# ─── [5] Exit DNS restore & selective adapter reset ─────────────────────────────

def test_exit_restore_and_adapters():
    print("\n[5] auto_restore_on_exit ve diğer adaptörlerin korunması")
    check("auto_restore=True → her zaman sıfırla", gui.should_restore_on_exit(True, False, {"is_local_doh": False}))
    check("auto_restore=False + Kanal 1 → sıfırlama",
          not gui.should_restore_on_exit(False, False, {"is_local_doh": False}))
    check("auto_restore=False + DoH çalışıyordu → yine de sıfırla (127.0.0.1 kalmasın)",
          gui.should_restore_on_exit(False, True, {"is_local_doh": False}))
    check("auto_restore=False + kartta 127.0.0.1 var → yine de sıfırla",
          gui.should_restore_on_exit(False, False, {"is_local_doh": True}))

    fake_states = {
        "Wi-Fi":           {"is_local_doh": False, "is_dhcp": False},
        "CorpVPN":         {"is_local_doh": False, "is_dhcp": False},
        "vEthernet (WSL)": {"is_local_doh": False, "is_dhcp": False},
        "Ethernet":        {"is_local_doh": True,  "is_dhcp": False},
        "USB Tether":      {"is_local_doh": False, "is_dhcp": False},
    }
    targets = gui.adapters_to_reset(
        selected_adapter="Wi-Fi",
        all_adapters=list(fake_states.keys()),
        managed_adapters={"Wi-Fi", "USB Tether"},
        get_dns_fn=lambda name: fake_states[name],
    )
    check("seçili kart listede", "Wi-Fi" in targets, str(targets))
    check("uygulamanın yönettiği eski kart listede", "USB Tether" in targets, str(targets))
    check("127.0.0.1 kalmış kart listede", "Ethernet" in targets, str(targets))
    check("kurumsal VPN kartına dokunulmuyor", "CorpVPN" not in targets, str(targets))
    check("WSL sanal kartına dokunulmuyor", "vEthernet (WSL)" not in targets, str(targets))

    # Teardown runs from atexit / signal / console-close threads, where reading
    # the Tk variable raises. An unreadable preference must mean "restore".
    class _Var:
        def __init__(self, value=None, error=None):
            self.value, self.error = value, error

        def get(self):
            if self.error:
                raise self.error
            return self.value

    def run_cleanup(var, local_doh_state=False):
        calls = []
        fake = type("FakeApp", (), {})()
        fake._cleanup_done = False
        fake._autopilot_stop = threading.Event()
        fake.is_admin_user = True
        fake.selected_adapter = "Wi-Fi"
        fake.auto_restore_on_exit = var
        fake._restore_original_dns = lambda: calls.append("restore") or ""
        with patch.object(doh_proxy, "is_running", return_value=False), \
             patch.object(doh_proxy, "stop", return_value=(True, "")), \
             patch.object(dpi_bypass, "stop_dpi_bypass", return_value=(True, "")), \
             patch.object(dns_manager, "get_current_dns",
                          return_value={"is_local_doh": local_doh_state}):
            gui.NetFireDNSApp._emergency_cleanup(fake)
        return calls

    check("tercih okunamazsa (başka iş parçacığı) DNS yine de geri yükleniyor",
          run_cleanup(_Var(error=RuntimeError("main thread is not in main loop"))) == ["restore"])
    check("tercih kapalı + Kanal 1 → çıkışta dokunulmuyor", run_cleanup(_Var(False)) == [])
    check("tercih kapalı ama kartta 127.0.0.1 → geri yükleniyor",
          run_cleanup(_Var(False), local_doh_state=True) == ["restore"])
    check("tercih açık → geri yükleniyor", run_cleanup(_Var(True)) == ["restore"])


# ─── [6] Verified TLS target checker ────────────────────────────────────────────

def test_verified_tls_checker():
    print("\n[6] Doğrulanmış TLS bağlantı kontrolü")
    seen_flags = []

    def fake_probe_hijack(host, timeout=3.5, resolve_over_doh=True):
        seen_flags.append(resolve_over_doh)
        return strategy_finder.ProbeResult(
            host, False, 40.0, "SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED"
        )

    with patch.object(strategy_finder, "probe_host", side_effect=fake_probe_hijack):
        res = connection_checker.check_target_tls(timeout=2.0)

    check("sistem DNS yoluyla (resolve_over_doh=False) sınanıyor",
          bool(seen_flags) and all(f is False for f in seen_flags), str(seen_flags))
    check("sahte sertifikada accessible=False", not res["accessible"])
    check("teşhis metni DNS kaçırma bildiriyor", "DNS kaçırma" in res["details"], res["details"])

    def fake_probe_ok(host, timeout=3.5, resolve_over_doh=True):
        return strategy_finder.ProbeResult(host, True, 45.0, "TLSv1.3")

    with patch.object(strategy_finder, "probe_host", side_effect=fake_probe_ok):
        res_ok = connection_checker.check_target_tls(timeout=2.0)

    check("başarılı TLS'te accessible=True", res_ok["accessible"] and res_ok["ping_ms"] == 45)


# ─── [7] Log line cap ───────────────────────────────────────────────────────────

def test_log_line_cap():
    print("\n[7] Günlük satır sınırı ve güvenli pencere kapanışı")
    app = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
    app.log_box = _StubTextbox()
    app.MAX_LOG_LINES = 20

    for i in range(55):
        app.log(f"satır {i}")

    check("günlük satır sayısı sınırı aşmıyor",
          len(app.log_box.lines) <= 20, f"got {len(app.log_box.lines)}")
    check("en son satır korunuyor", app.log_box.lines[-1].endswith("satır 54"), app.log_box.lines[-1])

    with open(os.path.join(os.path.dirname(__file__), "..", "gui.py"), "r", encoding="utf-8") as f:
        gui_src = f.read()
    check("open_diagnostics winfo_exists() kontrolü içeriyor", "if window.winfo_exists():" in gui_src)


# ─── [8] dpi_engine.apply_config inbound handle restart ─────────────────────────

def test_apply_config_inbound_restart():
    print("\n[8] dpi_engine.apply_config() gelen paket kanalı yenileme")
    base = replace(dpi_engine.PRESETS["general"], auto_ttl=False, block_rst=False, block_quic=False, udp_voice=False)
    engine = dpi_engine.NativeDpiEngine(base)
    events = []

    engine._running = True
    engine._thread = type("T", (), {"is_alive": lambda self: True})()
    engine.stop = lambda: (events.append("stop"), (True, "ok"))[1]
    engine.start = lambda: (events.append("start"), (True, "ok"))[1]

    # Only split_position changed → no restart needed
    engine.apply_config(replace(base, split_position=1))
    check("yalnızca split değişince yeniden başlatılmıyor", events == [], str(events))

    # Turning block_rst ON (inbound handle needed) → must restart
    engine.apply_config(replace(base, block_rst=True))
    check("block_rst açılınca motor yeniden başlatılıyor", events == ["stop", "start"], str(events))

    # Switching from block_rst to auto_ttl (inbound handle stays open) → no restart
    events.clear()
    engine.apply_config(replace(base, block_rst=False, auto_ttl=True))
    check("gelen kanal zaten açıkken restart gerekmiyor", events == [], str(events))

    # Turning both off → must restart to release inbound handle
    events.clear()
    engine.apply_config(replace(base, block_rst=False, auto_ttl=False))
    check("auto_ttl ve block_rst kapanınca yeniden başlatılıyor", events == ["stop", "start"], str(events))


# ─── [9] HTTPS-only ISP detection ───────────────────────────────────────────────

def test_https_isp_detection():
    print("\n[9] Yalnızca HTTPS İSS tespiti")
    check("tüm İSS uç noktaları HTTPS kullanıyor",
          all(url.startswith("https://") for _, url in dpi_bypass.ISP_ENDPOINTS),
          str(dpi_bypass.ISP_ENDPOINTS))

    p1 = dpi_bypass.parse_isp_response("ipinfo", {"ip": "95.70.1.2", "org": "AS9121 Turk Telekomunikasyon"})
    check("ipinfo ASN ve İSS ayrıştırılıyor",
          p1 is not None and p1["as"] == "AS9121" and "Turk Telekom" in p1["isp"], str(p1))

    p2 = dpi_bypass.parse_isp_response("ipwhois", {
        "success": True, "ip": "1.2.3.4",
        "connection": {"asn": 12735, "isp": "TurkNet", "org": "TurkNet Iletisim"},
    })
    check("ipwhois ASN ve İSS ayrıştırılıyor",
          p2 is not None and p2["as"] == "AS12735" and p2["isp"] == "TurkNet", str(p2))
    check("ipwhois success=False reddediliyor",
          dpi_bypass.parse_isp_response("ipwhois", {"success": False}) is None)

    p3 = dpi_bypass.parse_isp_response("ipapico", {"ip": "5.6.7.8", "org": "Superonline", "asn": "AS34984"})
    check("ipapico ASN ve İSS ayrıştırılıyor",
          p3 is not None and p3["as"] == "AS34984" and p3["isp"] == "Superonline", str(p3))


# ─── [10] Strategy finder pure DNS hijack detection ─────────────────────────────

def test_strategy_finder_pure_dns_hijack():
    print("\n[10] Strateji bulucu saf DNS kaçırma tespiti")

    class _DummyEngine:
        is_running = False
        config = dpi_engine.PRESETS["general"]
        def start(self): return True, "ok"
        def stop(self): return True, "ok"

    # Case A: DoH works (no SNI block), system DNS fails (pure DNS hijack like TurkNet)
    def probe_dns_hijack_only(host, timeout=6.0, resolve_over_doh=True):
        if resolve_over_doh:
            return strategy_finder.ProbeResult(host, True, 35.0, "TLSv1.3")
        return strategy_finder.ProbeResult(host, False, 50.0,
                                           "SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED")

    with patch.object(dpi_engine, "get_engine", return_value=_DummyEngine()), \
         patch.object(doh_proxy, "is_running", return_value=False), \
         patch.object(strategy_finder, "probe_host", side_effect=probe_dns_hijack_only):
        report = strategy_finder.find_best_strategy(targets=("discord.com",), ladder=("general",))

    check("saf DNS kaçırmada bypass_needed=False", not report.bypass_needed)
    check("saf DNS kaçırmada dns_hijack_suspected=True", report.dns_hijack_suspected)
    check("block_kind 'DNS kaçırma' bildiriyor", report.block_kind == "DNS kaçırma", report.block_kind)
    check("özet Kanal 2 öneriyor", "Kanal 2" in report.summary() and "gerekmez" in report.summary(),
          report.summary())

    # Case B: truly unblocked line (both DoH and system DNS succeed)
    def probe_all_open(host, timeout=6.0, resolve_over_doh=True):
        return strategy_finder.ProbeResult(host, True, 25.0, "TLSv1.3")

    with patch.object(dpi_engine, "get_engine", return_value=_DummyEngine()), \
         patch.object(doh_proxy, "is_running", return_value=False), \
         patch.object(strategy_finder, "probe_host", side_effect=probe_all_open):
        clean_report = strategy_finder.find_best_strategy(targets=("discord.com",), ladder=("general",))

    check("gerçekten engelsiz hatta bypass_needed=False ve dns_hijack_suspected=False",
          not clean_report.bypass_needed and not clean_report.dns_hijack_suspected)
    check("gerçekten engelsiz hatta block_kind='engel yok'",
          clean_report.block_kind == "engel yok", clean_report.block_kind)


def run_tests():
    print("=" * 62)
    print(f"  {version.APP_TITLE.upper()} -- v3.9.1 BUGFIX TEST SUITE")
    print("=" * 62)
    test_failover_ui()
    test_adapter_autopilot()
    test_benchmark_fixes()
    test_dns_status_card()
    test_exit_restore_and_adapters()
    test_verified_tls_checker()
    test_log_line_cap()
    test_apply_config_inbound_restart()
    test_https_isp_detection()
    test_strategy_finder_pure_dns_hijack()
    print("\n" + "=" * 62)
    print(f"  {PASSED} passed, {FAILED} failed")
    print("=" * 62)
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(run_tests())
