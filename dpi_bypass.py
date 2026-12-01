"""
NetFire DNS v3.9 — DPI Bypass Facade & ISP Auto-Detector

The bypass itself is ours: dpi_engine.py drives the bundled WinDivert driver
directly. Nothing is downloaded and no external program is launched.

The old GoodbyeDPI fallback was removed in v3.9.2. It downloaded an executable
and ran it with administrator rights without verifying it, and it rarely
helped: GoodbyeDPI uses the same WinDivert driver, so on a machine where our
engine cannot open the driver it usually cannot either. It also treated any
goodbyedpi.exe the user ran themselves as ours (and killed it on disconnect),
and polled `tasklist` on every status check.

Public API (unchanged for gui.py):
    detect_isp() -> dict
    start_dpi_bypass(mode) -> (ok, message)
    stop_dpi_bypass() -> (ok, message)
    is_dpi_bypass_running() -> bool
"""

import os
import re
import json
import urllib.request
import logging
from typing import Optional, Tuple, Dict, Any

import dpi_engine

logger = logging.getLogger("DPIBypass")

ENGINE_NATIVE = "native"

# ─── APPDATA STORAGE ──────────────────────────────────────────────────────────────

def _get_bin_dir() -> str:
    appdata = os.environ.get("APPDATA", os.path.expanduser("~"))
    bin_dir = os.path.join(appdata, "NetFireDNS", "bin")
    os.makedirs(bin_dir, exist_ok=True)
    return bin_dir

BIN_DIR = _get_bin_dir()

# Whether the native engine was started through this facade
_active_engine: Optional[str] = None


# ─── ISP AUTO DETECTION ───────────────────────────────────────────────────────────

# Word-boundary patterns: plain substrings used to misfire (e.g. "sol" matched
# any "…Solutions" ISP and mislabelled it as Superonline).
_ISP_PATTERNS = (
    ("turknet",     r"\bturk\s*net\b|\bturknet\b"),
    ("superonline", r"\bsuperonline\b|\bturkcell\b"),
    # Türk Telekom trades under several names, and its mobile arm shows up as
    # "Avea" or "TT Mobil" in WHOIS/AS records. Missing those meant a TT mobile
    # line fell through to the weakest generic profile.
    ("ttnet",       r"\bt(?:ü|u)rk\s*telekom\b|\bttnet\b|\btt-?net\b|"
                    r"\bavea\b|\btt\s*mobil\b|\bas9121\b|\bas20978\b"),
    ("vodafone",    r"\bvodafone\b"),
    ("kablonet",    r"\bkablonet\b|\bkablo\s*net\b|\bturksat\b"),
    ("millenicom",  r"\bmillenicom\b"),
)

_ISP_PROFILES: Dict[str, Dict[str, str]] = {
    "turknet": {
        # TurkNet does not appear to do SNI-level blocking, but its resolver does
        # answer blocked domains with the national block server instead of the
        # real address (verifiable with: nslookup discord.com <ISS DNS>).
        # Encrypted DNS — not a DPI strategy — is what fixes that.
        "channel": "DoH Şifreli DNS",
        "text": "TurkNet -- DNS yönlendirmesi var (discord.com engel sunucusuna gidiyor). Şifreli DoH ÖNERİLİR!",
        "mode": "general",
    },
    "superonline": {
        "channel": "Superonline DPI Bypass",
        "text": "Superonline/Turkcell -- Ağır DPI & SNI engeli var. DPI Bypass Kanalı ÖNERİLİR!",
        "mode": "superonline",
    },
    "ttnet": {
        "channel": "Türk Telekom DPI Bypass",
        "text": "Türk Telekom / Avea -- DNS yönlendirmesi + SNI RST enjeksiyonu var. DoH + DPI Bypass ŞART!",
        "mode": "ttnet",
    },
    "vodafone": {
        "channel": "DoH Şifreli DNS",
        "text": "Vodafone -- DNS Hijacking var. DoH Şifreli DNS ÖNERİLİR!",
        "mode": "vodafone",
    },
    "kablonet": {
        "channel": "DoH Şifreli DNS",
        "text": "KabloNet/Türksat -- DNS müdahalesi var. DoH Şifreli DNS önerilir.",
        "mode": "vodafone",
    },
    "millenicom": {
        "channel": "Standart DNS",
        "text": "Millenicom -- Genelde engelsiz. Standart DNS yeterlidir.",
        "mode": "general",
    },
}


# HTTPS-only ISP lookup endpoints (plain HTTP can be tampered with on captive
# portals or transparent ISP proxies). Each entry is (source_kind, url).
ISP_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("ipinfo", "https://ipinfo.io/json"),
    ("ipwhois", "https://ipwho.is/"),
    ("ipapico", "https://ipapi.co/json/"),
)


def parse_isp_response(source: str, data: dict) -> Optional[Dict[str, str]]:
    """Normalise an ISP lookup JSON payload into {isp, org, as, ip}, or None."""
    if not isinstance(data, dict):
        return None

    isp = org = asn = ip = ""
    if source == "ipwhois":
        if data.get("success") is False:
            return None
        conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
        isp = str(conn.get("isp") or conn.get("org") or "").strip()
        org = str(conn.get("org") or isp).strip()
        raw_asn = conn.get("asn")
        asn = f"AS{raw_asn}" if raw_asn else ""
        ip = str(data.get("ip") or "").strip()
    elif source == "ipinfo":
        raw_org = str(data.get("org") or "").strip()
        ip = str(data.get("ip") or "").strip()
        org = raw_org
        match = re.match(r"^(AS\d+)\s*(.*)$", raw_org, re.IGNORECASE)
        if match:
            asn = match.group(1).upper()
            isp = match.group(2).strip() or raw_org
        else:
            isp = raw_org
    elif source == "ipapico":
        if data.get("error"):
            return None
        org = str(data.get("org") or "").strip()
        isp = org
        raw_asn = str(data.get("asn") or "").strip()
        asn = raw_asn.upper() if raw_asn.upper().startswith("AS") else (f"AS{raw_asn}" if raw_asn else "")
        ip = str(data.get("ip") or "").strip()
    else:
        return None

    if not isp:
        return None
    return {"isp": isp, "org": org, "as": asn, "ip": ip}


def detect_isp() -> Dict[str, Any]:
    """
    Detect the user's active Internet Service Provider (ISP).
    Returns dict with ISP name, organization, and recommended bypass mode.
    """
    info: Dict[str, Any] = {
        "isp": "Bilinmiyor",
        "org": "",
        "as": "",
        "ip": "",
        "is_turknet": False,
        "is_superonline": False,
        "is_ttnet": False,
        "is_vodafone": False,
        "is_kablonet": False,
        "bypass_mode": "general",
        "recommended_channel": "DoH Şifreli DNS",
        "recommendation_text": "İSS tespit edilemedi. DoH veya DPI Bypass kanalı önerilir.",
    }

    for source, url in ISP_ENDPOINTS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NetFireDNS"})
            with urllib.request.urlopen(req, timeout=4) as res:
                data = json.loads(res.read().decode("utf-8"))
            parsed = parse_isp_response(source, data)
            if parsed:
                info.update(parsed)
                break
        except Exception:
            continue

    full_str = f"{info['isp']} {info['org']} {info['as']}".lower()

    matched = None
    for key, pattern in _ISP_PATTERNS:
        if re.search(pattern, full_str):
            matched = key
            break

    if matched:
        info[f"is_{matched}"] = True
        profile = _ISP_PROFILES[matched]
        info["recommended_channel"] = profile["channel"]
        info["recommendation_text"] = profile["text"]
        info["bypass_mode"] = profile["mode"]
    else:
        info["recommendation_text"] = f"İSS: {info['isp']} -- DoH veya DPI Bypass kanalı önerilir."

    return info


def resolve_mode(isp_info: Optional[Dict[str, Any]]) -> str:
    """Pick the dpi_engine preset that fits a detect_isp() result."""
    if not isp_info:
        return "general"
    mode = isp_info.get("bypass_mode")
    if mode in dpi_engine.PRESETS:
        return mode
    if isp_info.get("is_superonline"):
        return "superonline"
    if isp_info.get("is_ttnet"):
        return "ttnet"
    if isp_info.get("is_vodafone") or isp_info.get("is_kablonet"):
        return "vodafone"
    return "general"


# ─── DPI BYPASS ENGINE (public) ──────────────────────────────────────────────────

def start_dpi_bypass(mode: str = "superonline") -> Tuple[bool, str]:
    """
    Start the native bypass engine with a named preset.
    Modes: "superonline", "ttnet", "vodafone", "general", "targets_only", ...
    """
    global _active_engine

    stop_dpi_bypass()

    ok, msg = dpi_engine.start(mode)
    if ok:
        _active_engine = ENGINE_NATIVE
        return True, msg

    logger.warning("Yerel motor başlatılamadı: %s", msg)
    return False, msg


def stop_dpi_bypass() -> Tuple[bool, str]:
    """Stop the engine and release the WinDivert driver."""
    global _active_engine

    if dpi_engine.is_running():
        _, msg = dpi_engine.stop()
    else:
        dpi_engine.stop()
        msg = ""
    _active_engine = None
    return True, msg or "DPI Bypass servisi kapalı [OK]"


def is_dpi_bypass_running() -> bool:
    """True while the native engine is diverting packets."""
    return dpi_engine.is_running()


def active_engine() -> Optional[str]:
    """Which engine is carrying traffic: "native" or None."""
    return ENGINE_NATIVE if dpi_engine.is_running() else None


def engine_stats() -> dict:
    """Live counters from the native engine (empty dict when it is off)."""
    return dpi_engine.stats() if dpi_engine.is_running() else {}


def self_test() -> Tuple[bool, str]:
    """Check whether the native engine can open the WinDivert driver here."""
    return dpi_engine.self_test()
