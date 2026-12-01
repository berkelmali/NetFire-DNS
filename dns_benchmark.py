"""
NetFire DNS v3.9 — Multi-DNS Speed Benchmark Engine
Concurrently measures DNS resolution latency to the target domain (discord.com)
across top DNS providers using direct socket DNS queries.
"""

import ipaddress
import os
import socket
import time
import threading
import struct
from typing import List, Optional, Tuple

import doh_proxy

# ─── DNS Providers to Benchmark ─────────────────────────────────────────────────

BENCHMARK_PROVIDERS = {
    "Cloudflare": {
        "v4_primary": "1.1.1.1",
        "v4_secondary": "1.0.0.1",
        "v6_primary": "2606:4700:4700::1111",
        "v6_secondary": "2606:4700:4700::1001",
    },
    "Google": {
        "v4_primary": "8.8.8.8",
        "v4_secondary": "8.8.4.4",
        "v6_primary": "2001:4860:4860::8888",
        "v6_secondary": "2001:4860:4860::8844",
    },
    "Quad9": {
        "v4_primary": "9.9.9.9",
        "v4_secondary": "149.112.112.112",
        "v6_primary": "2620:fe::fe",
        "v6_secondary": "2620:fe::9",
    },
    "AdGuard": {
        "v4_primary": "94.140.14.14",
        "v4_secondary": "94.140.15.15",
        "v6_primary": "2a10:50c0::ad1:ff",
        "v6_secondary": "2a10:50c0::ad2:ff",
    },
    "OpenDNS": {
        "v4_primary": "208.67.222.222",
        "v4_secondary": "208.67.220.220",
        "v6_primary": "2620:119:35::35",
        "v6_secondary": "2620:119:53::53",
    },
    "ControlD": {
        "v4_primary": "76.76.2.0",
        "v4_secondary": "76.76.10.0",
        "v6_primary": "2606:1a40::",
        "v6_secondary": "2606:1a40:1::",
    },
}

TARGET_HOST = "discord.com"


# ─── Raw DNS Query Builder (Standard A-record query) ────────────────────────────

def _build_dns_query(hostname: str, txid: int = 0x1234) -> bytes:
    """Build raw DNS A-record query packet for given hostname."""
    # Transaction ID (2 bytes) + Flags 0x0100 (Standard query)
    header = struct.pack(">HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = b""
    for part in hostname.split("."):
        encoded = part.encode("ascii")
        question += bytes([len(encoded)]) + encoded
    question += b"\x00"  # Null label
    question += struct.pack(">HH", 1, 1)  # Type A (1), Class IN (1)
    return header + question


def _is_bogon_ip(address: str) -> bool:
    """True for private, loopback, unspecified or link-local answers to a public host."""
    try:
        ip = ipaddress.ip_address(address)
        return ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local
    except ValueError:
        return False


def _prefix16(address: str) -> str:
    parts = address.split(".")
    return ".".join(parts[:2]) if len(parts) == 4 else address


# ─── Single Server Benchmark ────────────────────────────────────────────────────

def ping_dns_server_detail(ip: str, timeout: float = 2.0) -> Tuple[int, List[str]]:
    """
    Send direct raw DNS query packet to given DNS IP over UDP:53.
    Returns (latency_ms, answer_ips); latency_ms is -1 if unreachable/timeout.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        txid = int.from_bytes(os.urandom(2), "big")
        query = _build_dns_query(TARGET_HOST, txid=txid)

        start = time.perf_counter()
        sock.sendto(query, (ip, 53))
        reply, _ = sock.recvfrom(512)
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        ips = doh_proxy.parse_a_records(reply) if len(reply) >= 12 and reply[:2] == query[:2] else []
        return elapsed_ms, ips
    except Exception:
        # Fallback to TCP port 53 if UDP is throttled/blocked
        try:
            start = time.perf_counter()
            s = socket.create_connection((ip, 53), timeout=timeout)
            s.close()
            return int((time.perf_counter() - start) * 1000), []
        except Exception:
            return -1, []
    finally:
        if sock:
            sock.close()


def ping_dns_server(ip: str, timeout: float = 2.0) -> int:
    """
    Send direct raw DNS query packet to given DNS IP over UDP:53.
    Returns latency in ms, or -1 if unreachable/timeout.
    """
    ms, _ = ping_dns_server_detail(ip, timeout=timeout)
    return ms


def mark_hijacked_results(results: dict[str, dict], reference_ips: Optional[List[str]] = None) -> bool:
    """
    Flag UDP:53 benchmark answers that look intercepted by an ISP hijack box.
    Returns True if any provider's answer appears hijacked.
    """
    ref_set = set(reference_ips or ())
    ref_prefixes = {_prefix16(ip) for ip in ref_set}
    any_hijacked = False

    for data in results.values():
        ips = data.get("ips") or []
        hijacked = False
        if ips:
            if any(_is_bogon_ip(ip) for ip in ips):
                hijacked = True
            elif ref_set and not (set(ips) & ref_set):
                # Different IPs in the same /16 are normal anycast/CDN rotation;
                # a completely different network block indicates interception.
                if not ({_prefix16(ip) for ip in ips} & ref_prefixes):
                    hijacked = True
        data["hijacked"] = hijacked
        if hijacked:
            any_hijacked = True

    return any_hijacked


# ─── Multi-Provider Benchmark ───────────────────────────────────────────────────

def benchmark_all_providers(timeout: float = 2.5, check_hijack: bool = True) -> dict[str, dict]:
    """
    Benchmark all DNS providers concurrently.

    Returns:
        dict: provider_name -> {
            'ms': int,             # Latency in ms (-1 if unreachable)
            'ok': bool,
            'ip': str,
            'ips': list[str],      # Resolved A records (if UDP answered)
            'hijacked': bool,      # True if UDP:53 answer looks ISP-hijacked
            'info': dict
        }
    """
    results: dict[str, dict] = {}
    ref_ips: List[str] = []
    threads = []

    def _worker(name: str, info: dict):
        ip = info["v4_primary"]
        ms, ips = ping_dns_server_detail(ip, timeout=timeout)
        results[name] = {
            "ms": ms,
            "ok": ms >= 0,
            "ip": ip,
            "ips": ips,
            "hijacked": False,
            "info": info,
        }

    def _ref_worker():
        try:
            ref_ips.extend(doh_proxy.resolve_a(TARGET_HOST, timeout=timeout))
        except Exception:
            pass

    for name, info in BENCHMARK_PROVIDERS.items():
        t = threading.Thread(target=_worker, args=(name, info), daemon=True)
        threads.append(t)
        t.start()

    if check_hijack:
        ref_thread = threading.Thread(target=_ref_worker, daemon=True)
        threads.append(ref_thread)
        ref_thread.start()

    for t in threads:
        t.join(timeout=timeout + 1)

    mark_hijacked_results(results, ref_ips if check_hijack else None)
    return results


def pick_fastest(results: dict[str, dict]) -> tuple[Optional[str], int, dict]:
    """
    Select the fastest available provider from an existing benchmark_all_providers()
    result without re-running the network probes.
    """
    valid = [
        (name, data["ms"], data["info"], bool(data.get("hijacked")))
        for name, data in results.items()
        if data.get("ok") and data.get("ms", -1) >= 0
    ]

    if not valid:
        return None, -1, {}

    # Prefer answers that were not intercepted; if every UDP:53 reply was
    # hijacked, still pick the lowest-latency entry as the preset choice.
    clean = [v for v in valid if not v[3]]
    pool = clean or valid
    pool.sort(key=lambda x: x[1])
    fastest_name, fastest_ms, fastest_info, _ = pool[0]
    return fastest_name, fastest_ms, fastest_info


def find_fastest_provider(timeout: float = 2.5) -> tuple[Optional[str], int, dict]:
    """
    Run benchmark and return the fastest available provider.

    Returns:
        tuple: (fastest_name, latency_ms, provider_info_dict)
    """
    results = benchmark_all_providers(timeout=timeout)
    return pick_fastest(results)


if __name__ == "__main__":
    print("=== Multi-DNS Benchmark Test ===")
    res = benchmark_all_providers()
    for name, data in sorted(res.items(), key=lambda x: x[1]["ms"] if x[1]["ok"] else 9999):
        status = f"{data['ms']} ms" if data["ok"] else "Erişilemiyor"
        print(f"  {name:12s} ({data['ip']}): {status}")

    fastest, ms, _ = find_fastest_provider()
    print(f"\nEn Hızlı DNS: {fastest} ({ms} ms)")
