"""
NetFire DNS v3.9.3 — Passive Start Test Suite
Opening the app must not change the system or contact the network; all of
that starts when the user presses Connect.

Needs no Administrator rights and touches no traffic.
Run: python -m tests.test_v393
"""

import inspect
import os
import sys
import time
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import connection_checker
import dns_benchmark
import dns_manager
import dpi_bypass
import gui
import heartbeat_guard
import network_memory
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


# ─── [1] Heartbeat does not probe until connected ────────────────────────────────

def test_heartbeat_idle():
    print("\n[1] Kalp atışı yalnızca bağlıyken çalışıyor")
    probes = []
    guard = heartbeat_guard.HeartbeatGuard(interval=1, active_interval=1, confirm_delay=1)
    guard.probe = lambda: probes.append(time.time()) or {"ok": True, "ping_ms": 10, "diagnosis": ""}
    guard.start()
    try:
        time.sleep(1.5)
        check("bağlı değilken hiç bağlantı denemesi yok", len(probes) == 0, f"{len(probes)} deneme")
        connected_at = time.time()
        guard.is_dns_active = True
        time.sleep(0.4)
        check("Bağlan'a basılınca hemen kontrol başlıyor (bir tur beklemeden)",
              len(probes) >= 1 and probes[0] - connected_at < 0.3, f"{len(probes)} deneme")
        guard.is_dns_active = False
        time.sleep(0.2)
        count = len(probes)
        time.sleep(1.5)
        check("bağlantı kesilince kontroller duruyor", len(probes) == count, f"{len(probes) - count} fazladan")
        check("bağlantı kesilince hata sayacı sıfırlanıyor", guard.consecutive_failures == 0)
    finally:
        guard.stop()
        time.sleep(0.1)
    check("durdurma bekleyen döngüyü hemen bitiriyor",
          guard._thread is None or not guard._thread.is_alive())


# ─── [2] Nothing at launch ───────────────────────────────────────────────────────

def test_launch_does_nothing():
    print("\n[2] Açılışta sisteme ve ağa dokunulmuyor")
    init = inspect.getsource(gui.NetFireDNSApp.__init__)
    for forbidden in ("_detect_isp_async()", "_start_dns_benchmark", "_check_updates_async",
                      "_identify_network_async()", "check_target_tls"):
        check(f"açılışta '{forbidden}' çağrılmıyor", forbidden not in init)
    check("açılışta DNS yalnızca 127.0.0.1 onarımı için değiştiriliyor",
          init.count("reset_dns_to_dhcp(") == 1
          and 'launch_state.get("is_local_doh") and not doh_proxy.is_running()' in init)
    check("otomatik bağlanma hâlâ yalnızca kullanıcı açtıysa", "_maybe_auto_connect" in init)
    auto = inspect.getsource(gui.NetFireDNSApp._maybe_auto_connect)
    check("otomatik bağlanma ayarı kontrol ediliyor", "auto_connect_var.get()" in auto)

    done = inspect.getsource(gui.NetFireDNSApp._on_connect_done)
    check("güncelleme denetimi ilk başarılı bağlantıdan sonra", "_check_updates_async()" in done
          and "_update_checked" in done)
    connect = inspect.getsource(gui.NetFireDNSApp._do_connect)
    check("ağ hazırlığı Bağlan'da yapılıyor", "self._prepare_connection()" in connect)


# ─── [3] Status refresh while disconnected ───────────────────────────────────────

def _fake_app(**attrs):
    app = gui.NetFireDNSApp.__new__(gui.NetFireDNSApp)
    for key, value in attrs.items():
        setattr(app, key, value)
    return app


def test_refresh_idle():
    print("\n[3] Bağlı değilken durum yenileme dışarıya bağlanmıyor")
    applied = {}
    app = _fake_app(connection_state="disconnected", user_dns_enabled=False,
                    selected_adapter="Ethernet",
                    _ui=lambda fn, *a: applied.setdefault("args", a))

    def no_probe(*a, **k):
        raise AssertionError("hedefe bağlanıldı")

    with patch.object(dns_manager, "get_current_dns", return_value={"preset_name": "DHCP"}), \
         patch.object(connection_checker, "check_target_tls", no_probe):
        try:
            gui.NetFireDNSApp._do_refresh(app)
            ok = True
        except AssertionError:
            ok = False
    check("bağlı değilken hedef kontrolü yapılmıyor", ok)
    disc = applied.get("args", (None, {}))[1]
    check("kart 'test edilmedi' durumunu alıyor", disc.get("accessible") is None, str(disc))

    called = []
    app2 = _fake_app(connection_state="connected", user_dns_enabled=True,
                     selected_adapter="Ethernet", _ui=lambda fn, *a: None)
    with patch.object(dns_manager, "get_current_dns", return_value={}), \
         patch.object(connection_checker, "check_target_tls",
                      lambda *a, **k: called.append(1) or {"accessible": True}):
        gui.NetFireDNSApp._do_refresh(app2)
    check("bağlıyken hedef kontrolü yapılıyor", called == [1])

    logged = []
    app3 = _fake_app(_last_block_kind=None, log=logged.append)
    gui.NetFireDNSApp._explain_failure_if_needed(app3, {"accessible": None})
    check("test edilmemiş durum hata olarak açıklanmıyor", not logged and app3._last_block_kind is None)


# ─── [4] Connect-time preparation ────────────────────────────────────────────────

def test_prepare_connection():
    print("\n[4] Ağ işleri Bağlan anında, oturumda bir kez")
    calls = []
    applied = []

    def make_app(**state):
        defaults = {"selected_adapter": "Ethernet", "isp_info": {}, "_network_key": "",
                    "_isp_detected": False, "_bench_done": False}
        app = _fake_app(**{**defaults, **state})
        app.split_dns_var = type("Var", (), {"get": lambda self: True})()
        app._build_split_rules = lambda: calls.append("split") or []
        app._set_progress = lambda text: None
        app._ui_wait = lambda fn, *a, **k: applied.append(fn.__name__)
        app._apply_isp_info = lambda *a: None
        app._apply_benchmark_results = lambda *a: None
        app._apply_network_memory = lambda *a: None
        return app

    fakes = (
        patch.object(dpi_bypass, "detect_isp", lambda: calls.append("isp") or {"isp": "Test", "as": "AS1"}),
        patch.object(dns_benchmark, "benchmark_all_providers",
                     lambda **k: calls.append("bench") or {"Cloudflare": {"ok": True, "ms": 5, "hijacked": False, "info": {}}}),
        patch.object(network_memory, "identify", lambda info, a: calls.append("identify") or ("key", "Test · Ethernet")),
        patch.object(network_memory, "recall", lambda key: None),
    )
    for f in fakes:
        f.start()
    try:
        gui.NetFireDNSApp._prepare_connection(make_app())
        check("ilk Bağlan'da İSS, hız testi ve ağ tanıma yapılıyor",
              sorted(c for c in calls if c != "split") == ["bench", "identify", "isp"], str(calls))
        check("sonuçlar arayüze uygulanıyor",
              applied == ["<lambda>", "<lambda>", "<lambda>"], str(applied))
        calls.clear()
        applied.clear()
        gui.NetFireDNSApp._prepare_connection(
            make_app(_isp_detected=True, _bench_done=True, _network_key="key"))
        check("aynı oturumda sonraki Bağlan beklemiyor (tekrar ölçüm yok)", calls == ["split"], str(calls))
    finally:
        for f in fakes:
            f.stop()

    memory = inspect.getsource(gui.NetFireDNSApp._apply_network_memory)
    check("ağ hafızası Bağlan sırasında da uygulanabiliyor", "during_connect" in memory)
    check("elle yapılan seçimler hâlâ korunuyor",
          "not self._channel_user_chosen" in memory and "not self._profile_user_chosen" in memory)


def test_version():
    print("\n[5] Sürüm")
    check("sürüm en az 3.9.3", version.parse_version(version.APP_VERSION) >= (3, 9, 3))
    workflow = open(os.path.join(ROOT, ".github", "workflows", "tests.yml"), encoding="utf-8").read()
    check("CI bu paketi çalıştırıyor", "python -m tests.test_v393" in workflow)


def run_tests():
    print("=" * 62)
    print(f"  {version.APP_TITLE.upper()} -- v3.9.3 PASSIVE START TEST SUITE")
    print("=" * 62)
    test_heartbeat_idle()
    test_launch_does_nothing()
    test_refresh_idle()
    test_prepare_connection()
    test_version()
    print("\n" + "=" * 62)
    print(f"  {PASSED} passed, {FAILED} failed")
    print("=" * 62)
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(run_tests())
