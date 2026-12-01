"""
NetFire DNS v3.9.2 — Robustness Test Suite
Covers: removal of the unverified GoodbyeDPI fallback, file logging with crash
capture, pinned dependencies, and the CI gate / SHA-256 release steps.

Needs no Administrator rights and touches no traffic.
Run: python -m tests.test_v392
"""

import logging
import os
import re
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import app_log
import dpi_bypass
import dpi_engine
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


def read(path: str) -> str:
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


# ─── [1] No unverified fallback engine ───────────────────────────────────────────

def test_no_fallback_engine():
    print("\n[1] Doğrulanmamış yedek motor kaldırıldı")
    source = read("dpi_bypass.py")
    for gone in ("ensure_goodbyedpi_installed", "_start_goodbyedpi", "GOODBYEDPI_ZIP_URL",
                 "GOODBYEDPI_EXE", "ENGINE_GOODBYEDPI"):
        check(f"{gone} artık yok", not hasattr(dpi_bypass, gone))
    check("zip indirme/açma kodu yok", "zipfile" not in source and "goodbyedpi.zip" not in source.lower())
    check("taskkill / tasklist çağrısı yok", "taskkill" not in source and '"tasklist"' not in source)
    check("arayüz yedek motora atıf yapmıyor", "ENGINE_GOODBYEDPI" not in read("gui.py"))

    def no_subprocess(*args, **kwargs):
        raise AssertionError(f"beklenmeyen süreç: {args}")

    import subprocess
    with patch.object(subprocess, "run", no_subprocess), \
         patch.object(subprocess, "Popen", no_subprocess), \
         patch.object(dpi_engine, "is_running", return_value=False):
        try:
            running = dpi_bypass.is_dpi_bypass_running()
            engine = dpi_bypass.active_engine()
            ok = True
        except AssertionError as e:
            ok, running, engine = False, None, str(e)
    check("durum kontrolü süreç başlatmıyor (eskiden her seferinde tasklist)", ok, str(engine))
    check("motor kapalıyken 'çalışmıyor'", running is False and engine is None)

    with patch.object(subprocess, "run", no_subprocess), \
         patch.object(subprocess, "Popen", no_subprocess), \
         patch.object(dpi_engine, "is_running", return_value=False), \
         patch.object(dpi_engine, "stop", return_value=(True, "")):
        try:
            stopped, _ = dpi_bypass.stop_dpi_bypass()
            killed_nothing = True
        except AssertionError:
            stopped, killed_nothing = False, False
    check("bağlantı kesmek başka programları kapatmıyor (eskiden taskkill /F)",
          killed_nothing and stopped)

    with patch.object(subprocess, "Popen", no_subprocess), \
         patch.object(dpi_engine, "start", return_value=(False, "sürücü açılamadı")), \
         patch.object(dpi_engine, "is_running", return_value=False), \
         patch.object(dpi_engine, "stop", return_value=(True, "")):
        ok, message = dpi_bypass.start_dpi_bypass("general")
    check("motor açılamazsa dürüstçe başarısız oluyor, yedek indirilmiyor",
          ok is False and message == "sürücü açılamadı", message)

    with patch.object(dpi_engine, "start", return_value=(True, "aktif")), \
         patch.object(dpi_engine, "is_running", return_value=False), \
         patch.object(dpi_engine, "stop", return_value=(True, "")):
        ok, _ = dpi_bypass.start_dpi_bypass("general")
    check("yerel motor normal şekilde başlıyor", ok)


# ─── [2] File logging ────────────────────────────────────────────────────────────

def test_file_logging():
    print("\n[2] Dosyaya günlük kaydı")
    app_log.shutdown()
    with tempfile.TemporaryDirectory() as tmp:
        path = app_log.setup(directory=tmp)
        try:
            check("günlük dosyası oluşturuldu", path is not None and os.path.exists(path), str(path))
            check("dosya adı netfire.log", os.path.basename(path or "") == "netfire.log")
            again = app_log.setup(directory=tmp)
            handlers = [h for h in logging.getLogger().handlers
                        if getattr(h, "baseFilename", None) == path]
            check("iki kez kurmak çift kayıt üretmiyor", again == path and len(handlers) == 1,
                  str(len(handlers)))
            check("log_dir() aktif klasörü veriyor", app_log.log_dir() == os.path.dirname(path))

            logging.getLogger("UI").info("Bağlandı ve doğrulandı ✓")
            logging.getLogger("Test").warning("uyarı satırı")

            try:
                raise ValueError("ana iş parçacığında patlama")
            except ValueError:
                sys.excepthook(*sys.exc_info())

            def boom():
                raise RuntimeError("arka planda patlama")
            t = threading.Thread(target=boom, name="TestWorker")
            t.start()
            t.join()

            try:
                raise KeyError("arayüz geri çağrısı")
            except KeyError:
                app_log.log_ui_exception(*sys.exc_info())

            for h in handlers:
                h.flush()
            text = open(path, encoding="utf-8").read()
            check("arayüz günlüğü dosyaya yazıldı (Türkçe karakterlerle)", "Bağlandı ve doğrulandı ✓" in text)
            check("uyarılar yazıldı", "uyarı satırı" in text)
            check("yakalanmamış hata tam dökümüyle yazıldı",
                  "ana iş parçacığında patlama" in text and "Traceback" in text)
            check("arka plan iş parçacığı hatası yazıldı",
                  "arka planda patlama" in text and "TestWorker" in text)
            check("arayüz geri çağrısı hatası yazıldı", "arayüz geri çağrısı" in text)

            handler = handlers[0]
            check("dosya dönüyor (1 MB × 5)",
                  handler.maxBytes == 1_000_000 and handler.backupCount == 4)
        finally:
            app_log.shutdown()

    check("paylaşılan raporda kullanıcı adı yok",
          app_log.DISPLAY_PATH.startswith("%APPDATA%")
          and os.environ.get("USERNAME", "§") not in app_log.DISPLAY_PATH)
    check("tanılama raporu günlük yerini gösteriyor", "app_log.DISPLAY_PATH" in read("diagnostics.py"))

    with patch("os.makedirs", side_effect=PermissionError("erişim yok")):
        failed = app_log.setup(directory=os.path.join(tempfile.gettempdir(), "nf-yok"))
    check("günlük açılamazsa uygulama yine başlıyor (None döner)", failed is None)
    app_log.shutdown()

    main_src = read("main.py")
    check("main.py günlüğü en başta kuruyor",
          main_src.index("app_log.setup()") < main_src.index("admin_utils.is_admin()"))
    gui_src = read("gui.py")
    check("arayüz satırları dosyaya da gidiyor", "_ui_log.info(text)" in gui_src)
    check("Tk geri çağrı hataları yakalanıyor", "def report_callback_exception" in gui_src)
    check("tepside 'Günlük Klasörünü Aç' var", "Günlük Klasörünü Aç" in gui_src)


# ─── [3] Pinned dependencies ─────────────────────────────────────────────────────

def test_pinned_dependencies():
    print("\n[3] Sabit bağımlılık sürümleri")
    for name in ("requirements.txt", "requirements-dev.txt"):
        lines = [l.split("#", 1)[0].strip() for l in read(name).splitlines()]
        lines = [l for l in lines if l]
        unpinned = [l for l in lines if not re.fullmatch(r"[A-Za-z0-9_.\-]+==[0-9][A-Za-z0-9_.\-]*", l)]
        check(f"{name}: her paket tam sürümle sabit ({len(lines)} paket)", not unpinned and lines,
              str(unpinned))
    req = read("requirements.txt").lower()
    for pkg in ("customtkinter==", "pillow==", "pystray==", "pyinstaller=="):
        check(f"{pkg[:-2]} sabit", pkg in req)


# ─── [4] CI gate & SHA-256 ───────────────────────────────────────────────────────

def test_ci_workflows():
    print("\n[4] CI: testler yayından önce, SHA-256 sürüm notlarında")
    tests_yml = read(os.path.join(".github", "workflows", "tests.yml"))
    release = read(os.path.join(".github", "workflows", "build-release.yml"))
    for suite in ("test_dpi_engine", "test_v37_features", "test_v391_fixes", "test_v392", "test_dpi_wire"):
        check(f"tests.yml {suite} çalıştırıyor", f"python -m tests.{suite}" in tests_yml)
        check(f"{suite} dosyası var", os.path.exists(os.path.join(ROOT, "tests", f"{suite}.py")))
    check("tests.yml statik denetim yapıyor", "python -m pyflakes ." in tests_yml)
    check("tests.yml PR'larda ve sürümden önce çağrılabiliyor",
          "pull_request" in tests_yml and "workflow_call" in tests_yml)
    check("yayın testleri çağırıyor", "uses: ./.github/workflows/tests.yml" in release)
    order = [release.index(k) for k in ("verify-tag:", "tests:", "build:")]
    check("sıra: etiket kontrolü → testler → derleme", order == sorted(order))
    check("derleme testlere bağlı", re.search(r"build:\s*\n\s*needs: tests", release) is not None)
    check("testler etiket kontrolüne bağlı", re.search(r"tests:\s*\n\s*needs: verify-tag", release) is not None)
    check("SHA-256 hesaplanıyor", "Get-FileHash dist/NetFire_DNS.exe -Algorithm SHA256" in release)
    check("SHA-256 sürüm notlarında", "${{ steps.hash.outputs.sha256 }}" in release)
    check(".sha256 dosyası da yükleniyor", "dist/NetFire_DNS.exe.sha256" in release)
    check("sürüm en az 3.9.2", version.parse_version(version.APP_VERSION) >= (3, 9, 2))


def run_tests():
    print("=" * 62)
    print(f"  {version.APP_TITLE.upper()} -- v3.9.2 ROBUSTNESS TEST SUITE")
    print("=" * 62)
    test_no_fallback_engine()
    test_file_logging()
    test_pinned_dependencies()
    test_ci_workflows()
    print("\n" + "=" * 62)
    print(f"  {PASSED} passed, {FAILED} failed")
    print("=" * 62)
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(run_tests())
