"""
NetFire DNS — Split DNS Test Suite
Internal names go to the network's own DNS, everything else stays encrypted,
and nothing internal ever reaches a public DoH provider.

A tiny fake DNS server on 127.0.0.1 plays the company DNS, so forwarding is
tested with real packets. Needs no Administrator rights.
Run: python -m tests.test_split_dns
"""

import inspect
import os
import socket
import struct
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import doh_proxy
import dpi_engine
import split_dns
import version
from split_dns import Rule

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


PROTECTED = list(dpi_engine.TARGET_DOMAINS) + [u.hostname for u in doh_proxy.DEFAULT_UPSTREAMS]


# ─── Fake company DNS ────────────────────────────────────────────────────────────

def answer_for(query: bytes, ip: str = "10.0.0.50", truncated: bool = False) -> bytes:
    """A response with one A record for whatever was asked."""
    flags = 0x8180 | (0x0200 if truncated else 0)
    header = query[:2] + struct.pack("!HHHHH", flags, 1, 1, 0, 0)
    question = query[12:]
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return header + question + record


class FakeDns:
    """UDP (and optionally TCP) DNS server on 127.0.0.1 for one test."""

    def __init__(self, truncate_udp=False, wrong_id=False):
        self.truncate_udp, self.wrong_id = truncate_udp, wrong_id
        self.udp_queries, self.tcp_queries = [], []
        for _ in range(20):
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        self.tcp.listen(4)
        self.udp.settimeout(0.2)
        self.tcp.settimeout(0.2)
        self.stop = threading.Event()
        self.threads = [threading.Thread(target=self._udp_loop, daemon=True),
                        threading.Thread(target=self._tcp_loop, daemon=True)]
        for t in self.threads:
            t.start()

    def _udp_loop(self):
        while not self.stop.is_set():
            try:
                query, addr = self.udp.recvfrom(4096)
            except OSError:
                continue
            self.udp_queries.append(query)
            reply = answer_for(query, truncated=self.truncate_udp)
            if self.wrong_id:
                reply = b"\xff\xff" + reply[2:]
            self.udp.sendto(reply, addr)

    def _tcp_loop(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                continue
            with conn:
                size = struct.unpack("!H", conn.recv(2))[0]
                query = conn.recv(size)
                self.tcp_queries.append(query)
                reply = answer_for(query, ip="10.0.0.51")
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    def close(self):
        self.stop.set()
        for t in self.threads:
            t.join(1)
        self.udp.close()
        self.tcp.close()


# ─── [1] Which suffixes may leave the encrypted path ────────────────────────────

def test_safety():
    print("\n[1] Ağın duyurduğu sonekler sınırlı güveniliyor")
    for good in ("sirket.local", "corp.example.com", "lan", "intranet", "ad.sirket.com.tr"):
        check(f"kabul: {good}", split_dns.is_safe_auto_suffix(good, PROTECTED))
    for bad in ("com", "tr", "net", "com.tr", "edu.tr", "co.uk", "gov.tr", "", "kötü ad", "a/b"):
        check(f"red: {bad!r}", not split_dns.is_safe_auto_suffix(bad, PROTECTED))
    check("hedef site soneki olarak duyurulamıyor",
          not split_dns.is_safe_auto_suffix("discord.com", PROTECTED))
    check("hedef sitenin alt alanı da olamaz",
          not split_dns.is_safe_auto_suffix("gateway.discord.gg", PROTECTED))
    check("şifreli DNS sağlayıcısının adı olamaz",
          not split_dns.is_safe_auto_suffix("cloudflare-dns.com", PROTECTED))
    check("özel adres sunucusu", split_dns.is_private_server("10.0.0.9")
          and split_dns.is_private_server("192.168.1.1") and not split_dns.is_private_server("8.8.8.8"))
    check("127.0.0.1 asla iç sunucu sayılmıyor (kendine döngü)",
          split_dns.usable_servers(["127.0.0.1", "::1", "10.0.0.9"], private_only=False) == ["10.0.0.9"])
    check("otomatik kurallarda genel sunucu kullanılmıyor",
          split_dns.usable_servers(["1.1.1.1", "10.0.0.9"], private_only=True) == ["10.0.0.9"])


# ─── [2] Rules ───────────────────────────────────────────────────────────────────

def test_rules():
    print("\n[2] Kurallar")
    manual = split_dns.parse_rules_text(
        "# yorum\n"
        "sirket.local 10.0.0.9, 10.0.0.10\n"
        "*.vpn.sirket.com 172.16.0.2\n"
        "\n"
        "kotu.local bu-ip-degil\n"
        "Buyuk.Harf.LOCAL. 10.1.1.1 # sonda yorum\n")
    check("elle yazılan kurallar okunuyor", [r.suffix for r in manual] ==
          ["sirket.local", "vpn.sirket.com", "buyuk.harf.local"], str([r.suffix for r in manual]))
    check("birden fazla sunucu, virgüllü", manual[0].servers == ["10.0.0.9", "10.0.0.10"])
    check("geçerli sunucusu olmayan satır atlanıyor", all(r.suffix != "kotu.local" for r in manual))

    adapters = [
        {"Alias": "Ethernet", "Suffix": "sirket.local", "Servers": ["127.0.0.1"]},     # about to be ours
        {"Alias": "Kurum VPN", "Suffix": "vpn.sirket.com", "Servers": ["172.16.0.2", "8.8.8.8"]},
        {"Alias": "Kafe Wi-Fi", "Suffix": "com", "Servers": ["192.168.1.1"]},           # hostile
        {"Alias": "Garip", "Suffix": "discord.com", "Servers": ["192.168.1.1"]},         # hostile
        "bozuk",
    ]
    auto = split_dns.rules_from_adapters(adapters, ["arama.sirket.local"], "Ethernet",
                                         ["10.0.0.9", "1.1.1.1"], PROTECTED)
    by = {r.suffix: r for r in auto}
    check("bağlı kartın soneki kartın ÖNCEKİ DNS'ine gidiyor", by.get("sirket.local") and
          by["sirket.local"].servers == ["10.0.0.9"], str(by.get("sirket.local")))
    check("VPN kartı kendi (özel) DNS'ini kullanıyor", by.get("vpn.sirket.com") and
          by["vpn.sirket.com"].servers == ["172.16.0.2"])
    check("kötü niyetli 'com' soneki reddedildi", "com" not in by)
    check("kötü niyetli hedef site soneki reddedildi", "discord.com" not in by)
    check("arama listesi soneki eklendi", "arama.sirket.local" in by)
    check("yerel bölgeler (lan, home.arpa, özel ters bölgeler) eklendi",
          "lan" in by and "home.arpa" in by and "168.192.in-addr.arpa" in by and "20.172.in-addr.arpa" in by)
    check("tek parçalı adlar kuralı eklendi", "" in by)

    none = split_dns.rules_from_adapters([], [], "Ethernet", ["1.1.1.1"], PROTECTED)
    check("ağın özel DNS'i yoksa hiçbir şey şifreli yoldan çıkmıyor", none == [])

    merged = split_dns.merge_rules([Rule("sirket.local", ["10.9.9.9"], "manual")], auto)
    check("elle yazılan kural otomatiğe baskın", next(r for r in merged if r.suffix == "sirket.local")
          .servers == ["10.9.9.9"])
    check("kural sayısı sınırlı", len(split_dns.merge_rules([Rule(f"x{i}.local", ["10.0.0.1"]) for i in range(200)]))
          == split_dns.MAX_RULES)

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "split_dns.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("sirket.local 10.9.9.9\n")
        built = split_dns.build_rules("Ethernet", ["10.0.0.9"], PROTECTED, manual_path=path,
                                      discover=lambda: (adapters, []))
        check("build_rules: dosya + otomatik birleşiyor, dosya öncelikli",
              built[0].suffix == "sirket.local" and built[0].servers == ["10.9.9.9"]
              and any(r.suffix == "vpn.sirket.com" for r in built))


def test_matching():
    print("\n[3] Eşleştirme")
    rules = [Rule("sirket.local", ["10.0.0.9"]), Rule("dev.sirket.local", ["10.0.0.20"]),
             Rule("", ["10.0.0.9"], "default")]
    m = split_dns.match
    check("alt alan eşleşiyor", m("intranet.sirket.local", rules).suffix == "sirket.local")
    check("tam ad eşleşiyor", m("sirket.local", rules) is not None)
    check("en uzun sonek kazanıyor", m("app.dev.sirket.local", rules).servers == ["10.0.0.20"])
    check("etiket sınırı korunuyor (notsirket.local eşleşmez)", m("notsirket.local", rules) is None)
    check("büyük/küçük harf ve sondaki nokta", m("FILES.Sirket.Local.", rules) is not None)
    check("tek parçalı ad yerel ağa", m("fileserver", rules).suffix == "")
    check("genel ad şifreli yolda kalıyor", m("www.google.com", rules) is None)
    check("hedef site şifreli yolda kalıyor", m("discord.com", rules) is None)


# ─── [4] Forwarding with real packets ───────────────────────────────────────────

def test_forwarding():
    print("\n[4] İç DNS'e iletim (gerçek paketlerle)")
    query = doh_proxy.build_query("intranet.sirket.local")
    query = b"\x12\x34" + query[2:]

    server = FakeDns()
    try:
        reply = split_dns.forward(query, ["127.0.0.1"], port=server.port)
        check("sorgu iç DNS'e ulaştı", len(server.udp_queries) == 1)
        check("yanıt geldi ve kimliği korundu", reply is not None and reply[:2] == b"\x12\x34")
        check("yanıttaki adres okunuyor", doh_proxy.parse_a_records(reply or b"") == ["10.0.0.50"])
    finally:
        server.close()

    server = FakeDns(truncate_udp=True)
    try:
        reply = split_dns.forward(query, ["127.0.0.1"], port=server.port)
        check("kesik UDP yanıtında TCP'ye geçiliyor", len(server.tcp_queries) == 1
              and doh_proxy.parse_a_records(reply or b"") == ["10.0.0.51"])
    finally:
        server.close()

    server = FakeDns(wrong_id=True)
    try:
        reply = split_dns.forward(query, ["127.0.0.1"], port=server.port, timeout=0.5)
        check("kimliği tutmayan (sahte) yanıt reddediliyor", reply is None)
    finally:
        server.close()

    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    try:
        reply = split_dns.forward(query, ["127.0.0.1"], port=silent.getsockname()[1], timeout=0.3)
        check("susan sunucuda None dönüyor", reply is None)
    finally:
        silent.close()


# ─── [5] Inside the resolver ─────────────────────────────────────────────────────

def test_proxy():
    print("\n[5] Yerel çözümleyicide")
    proxy = doh_proxy.LocalDohProxy()
    upstream_calls, forwarded = [], []

    def fake_upstream(q):
        upstream_calls.append(doh_proxy.parse_question(q)[0])
        return answer_for(q, ip="93.184.216.34")

    state = {"internal_up": True}

    def fake_forward(q, servers, **k):
        forwarded.append((doh_proxy.parse_question(q)[0], list(servers)))
        return answer_for(q) if state["internal_up"] else None

    proxy._query_upstreams = fake_upstream
    proxy.split_rules = [Rule("sirket.local", ["10.0.0.9"])]
    with patch.object(split_dns, "forward", fake_forward):
        r1 = proxy.resolve(doh_proxy.build_query("intranet.sirket.local"))
        check("iç ad kurumun DNS'ine gitti", forwarded == [("intranet.sirket.local", ["10.0.0.9"])])
        check("iç ad genel DoH'a GİTMEDİ", upstream_calls == [])
        check("iç adın yanıtı döndü", doh_proxy.parse_a_records(r1) == ["10.0.0.50"])

        proxy.resolve(doh_proxy.build_query("www.example.com"))
        check("genel ad şifreli DoH'a gitti", upstream_calls == ["www.example.com"])

        proxy.resolve(doh_proxy.build_query("intranet.sirket.local"))
        check("iç ad yanıtı önbellekten geliyor", len(forwarded) == 1)

        state["internal_up"] = False
        r2 = proxy.resolve(doh_proxy.build_query("printer.sirket.local"))
        check("kurum DNS'i yanıtsızsa SERVFAIL", len(r2) >= 4 and (r2[3] & 0x0F) == doh_proxy.RCODE_SERVFAIL)
        check("...ve iç ad yine de genel DoH'a KAÇMIYOR", "printer.sirket.local" not in upstream_calls)

    stats = proxy.stats.snapshot()
    check("istatistik: iç sorgu ve yanıtsız sayılıyor",
          stats["split_queries"] == 2 and stats["split_errors"] == 1, str(stats))

    singleton = doh_proxy.get_proxy()
    singleton._cache_put(("eski.sirket.local", 1), answer_for(doh_proxy.build_query("eski.sirket.local")))
    doh_proxy.set_split_rules([Rule("sirket.local", ["10.0.0.9"])])
    check("kural değişince önbellek temizleniyor", singleton._cache_get(("eski.sirket.local", 1)) is None)
    check("kurallar okunabiliyor", [r.suffix for r in doh_proxy.split_rules()] == ["sirket.local"])
    doh_proxy.stop()
    check("çözümleyici durunca kurallar siliniyor", doh_proxy.split_rules() == [])


# ─── [6] Wiring ──────────────────────────────────────────────────────────────────

def test_wiring():
    print("\n[6] Uygulamaya bağlantı")
    import gui
    prepare = inspect.getsource(gui.NetFireDNSApp._prepare_connection)
    check("kurallar DNS değişmeden önce (hazırlıkta) okunuyor", "_build_split_rules()" in prepare)
    connect = inspect.getsource(gui.NetFireDNSApp._do_connect)
    check("kurallar çözümleyici başlamadan kuruluyor",
          connect.index("doh_proxy.set_split_rules(rules)") < connect.index("doh_proxy.start("))
    check("Kanal 1'de iç ad uyarısı var", "Kanal 1 bunları çözemeyebilir" in connect)
    check("ayar kaydediliyor", '"split_dns": bool(self.split_dns_var.get())' in inspect.getsource(gui.NetFireDNSApp._save_settings))
    import dns_manager
    check("ayar şemada", dns_manager._CONFIG_SCHEMA.get("split_dns") is bool)
    diag = open(os.path.join(ROOT, "diagnostics.py"), encoding="utf-8").read()
    check("paylaşılan raporda yalnızca sayılar (kurum adı yok)",
          "kurum kuralı" in diag and "r.suffix" not in diag)
    workflow = open(os.path.join(ROOT, ".github", "workflows", "tests.yml"), encoding="utf-8").read()
    check("CI bu paketi çalıştırıyor", "python -m tests.test_split_dns" in workflow)
    check("sürüm en az 3.10.0", version.parse_version(version.APP_VERSION) >= (3, 10, 0))


def run_tests():
    print("=" * 62)
    print(f"  {version.APP_TITLE.upper()} -- SPLIT DNS TEST SUITE")
    print("=" * 62)
    test_safety()
    test_rules()
    test_matching()
    test_forwarding()
    test_proxy()
    test_wiring()
    print("\n" + "=" * 62)
    print(f"  {PASSED} passed, {FAILED} failed")
    print("=" * 62)
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(run_tests())
