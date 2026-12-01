"""
NetFire DNS — Split DNS for company and campus networks

With Kanal 2/3 every lookup goes to the local encrypted resolver and on to a
public DoH provider. A public provider cannot know a company's internal names
(intranet.sirket.local, fileserver, printer.lan), so those stopped resolving
and the intranet broke as soon as the user connected.

Split DNS sends only internal names to the network's own DNS server and keeps
everything else encrypted:

  * automatic rules — the DNS suffix the network itself announces (DHCP option
    15 / adapter "connection-specific suffix") goes to that adapter's own DNS
    servers, plus well-known private zones (lan, home.arpa, private reverse
    zones, single-label names) to the original DNS of the connected adapter;
  * manual rules — %APPDATA%\\NetFireDNS\\split_dns.txt, one rule per line:
        sirket.local 10.0.0.9 10.0.0.10

Automatic rules come from the network, so they are not trusted blindly: a
hostile Wi-Fi could announce "com" or a target domain as its suffix and pull
those lookups out of the encrypted path. Such suffixes are refused, and only
private-address DNS servers are used for automatic rules.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger("SplitDNS")

FORWARD_TIMEOUT_S = 2.0
MAX_RULES = 64


@dataclass
class Rule:
    suffix: str                       # "sirket.local" ("" = single-label names)
    servers: List[str] = field(default_factory=list)
    source: str = "auto"              # auto | default | manual

    def describe(self) -> str:
        name = self.suffix or "(tek parçalı adlar)"
        return f"{name} → {', '.join(self.servers)}"


# Zones that only ever make sense on the local network
DEFAULT_ZONES: Tuple[str, ...] = (
    "lan", "home.arpa", "localdomain", "internal", "intranet", "corp", "home",
    "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa",
) + tuple(f"{n}.172.in-addr.arpa" for n in range(16, 32))

# Second-level labels used by public registries under country codes
# (com.tr, edu.tr, co.uk, ac.jp …) — never a company's own suffix.
_PUBLIC_SECOND_LEVEL = {
    "com", "net", "org", "edu", "gov", "mil", "co", "ac", "gen", "biz", "info",
    "k12", "av", "bel", "pol", "tsk", "name", "web", "nom", "or", "ne", "go", "gob",
}
# Single labels that are internal by convention and therefore acceptable alone
_INTERNAL_SINGLE_LABELS = {"lan", "home", "local", "localdomain", "internal",
                           "intranet", "corp", "private"}


def normalize(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def is_safe_auto_suffix(suffix: str, protected: Iterable[str] = ()) -> bool:
    """
    Whether a suffix announced by the network may be routed off the encrypted
    path. Refuses bare TLDs, public registry suffixes and anything covering a
    protected domain (target sites, DoH providers).
    """
    s = normalize(suffix)
    if not s or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-." for c in s):
        return False
    labels = s.split(".")
    if len(labels) == 1:
        return s in _INTERNAL_SINGLE_LABELS
    if len(labels) == 2 and labels[0] in _PUBLIC_SECOND_LEVEL and len(labels[1]) == 2:
        return False                                   # com.tr, co.uk …
    for domain in protected:
        d = normalize(domain)
        if d == s or d.endswith("." + s) or s.endswith("." + d):
            return False
    return True


def is_private_server(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return (ip.is_private or ip.is_link_local) and not ip.is_loopback


def usable_servers(servers: Iterable[str], private_only: bool) -> List[str]:
    out = []
    for server in servers or ():
        try:
            ip = ipaddress.ip_address(str(server).strip())
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified:
            continue                                   # never loop back into ourselves
        if private_only and not is_private_server(str(ip)):
            continue
        if str(ip) not in out:
            out.append(str(ip))
    return out


# ─── Building the rule set ───────────────────────────────────────────────────────

def parse_rules_text(text: str) -> List[Rule]:
    """Manual rules: 'suffix server [server …]' per line, '#' comments."""
    rules = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace(",", " ").split()
        suffix = normalize(parts[0].lstrip("*").lstrip("."))
        servers = usable_servers(parts[1:], private_only=False)
        if suffix and servers:
            rules.append(Rule(suffix, servers, "manual"))
    return rules


def rules_file_path() -> str:
    base = os.environ.get("APPDATA", os.path.expanduser("~"))
    return os.path.join(base, "NetFireDNS", "split_dns.txt")


def load_manual_rules(path: Optional[str] = None) -> List[Rule]:
    try:
        with open(path or rules_file_path(), encoding="utf-8") as f:
            return parse_rules_text(f.read())
    except OSError:
        return []


def rules_from_adapters(adapters: Sequence[dict], search_list: Sequence[str],
                        selected_adapter: str, original_servers: Sequence[str],
                        protected: Iterable[str] = ()) -> List[Rule]:
    """
    Automatic rules from what the network announces.

    `adapters` items: {"Alias", "Suffix", "Servers"} (from Get-DnsClient).
    The connected adapter's servers are about to be replaced by 127.0.0.1, so
    its *original* servers are passed in separately.
    """
    protected = list(protected)
    rules: List[Rule] = []
    selected_private = usable_servers(original_servers, private_only=True)

    for item in adapters or ():
        if not isinstance(item, dict):
            continue
        suffix = normalize(item.get("Suffix") or "")
        if not suffix or not is_safe_auto_suffix(suffix, protected):
            continue
        alias = item.get("Alias") or ""
        servers = selected_private if alias == selected_adapter else \
            usable_servers(item.get("Servers") or [], private_only=True)
        if servers:
            rules.append(Rule(suffix, servers, "auto"))

    # Global search suffixes belong to the connected network
    for suffix in search_list or ():
        suffix = normalize(suffix)
        if suffix and is_safe_auto_suffix(suffix, protected) and selected_private:
            rules.append(Rule(suffix, selected_private, "auto"))

    # Private zones and single-label names go to the router / company DNS
    if selected_private:
        for zone in DEFAULT_ZONES:
            rules.append(Rule(zone, selected_private, "default"))
        rules.append(Rule("", selected_private, "default"))
    return rules


def merge_rules(*groups: Sequence[Rule]) -> List[Rule]:
    """First occurrence of a suffix wins; pass manual rules first."""
    seen, out = set(), []
    for group in groups:
        for rule in group:
            if rule.suffix in seen:
                continue
            seen.add(rule.suffix)
            out.append(rule)
    return out[:MAX_RULES]


def discover_adapters() -> Tuple[List[dict], List[str]]:
    """Ask Windows which DNS suffix and servers each adapter has."""
    import dns_manager
    script = (
        "$items = Get-DnsClient | Where-Object { $_.ConnectionSpecificSuffix } | ForEach-Object { "
        "[pscustomobject]@{ Alias = $_.InterfaceAlias; Suffix = $_.ConnectionSpecificSuffix; "
        "Servers = @((Get-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex "
        "-AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) } }; "
        "[pscustomobject]@{ Adapters = @($items); "
        "Search = @((Get-DnsClientGlobalSetting).SuffixSearchList) } | ConvertTo-Json -Depth 4"
    )
    try:
        data = json.loads(dns_manager.run_powershell(script) or "{}")
    except Exception:
        return [], []
    adapters = data.get("Adapters") or []
    if isinstance(adapters, dict):
        adapters = [adapters]
    search = data.get("Search") or []
    if isinstance(search, str):
        search = [search]
    return [a for a in adapters if isinstance(a, dict)], [s for s in search if isinstance(s, str)]


def build_rules(selected_adapter: str, original_servers: Sequence[str],
                protected: Iterable[str] = (), manual_path: Optional[str] = None,
                discover=discover_adapters) -> List[Rule]:
    adapters, search = discover()
    auto = rules_from_adapters(adapters, search, selected_adapter, original_servers, protected)
    return merge_rules(load_manual_rules(manual_path), auto)


# ─── Matching and forwarding ─────────────────────────────────────────────────────

def match(name: str, rules: Sequence[Rule]) -> Optional[Rule]:
    """Longest matching suffix wins; '' matches single-label names only."""
    n = normalize(name)
    if not n:
        return None
    best: Optional[Rule] = None
    for rule in rules:
        if rule.suffix == "":
            if "." not in n and best is None:
                best = rule
            continue
        if n == rule.suffix or n.endswith("." + rule.suffix):
            if best is None or len(rule.suffix) > len(best.suffix):
                best = rule
    return best


def _valid_reply(query: bytes, reply: bytes) -> bool:
    return len(reply) >= 12 and reply[:2] == query[:2] and bool(reply[2] & 0x80)


def _tcp_exchange(query: bytes, server: str, port: int, timeout: float) -> Optional[bytes]:
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(query)) + query)
        head = b""
        while len(head) < 2:
            chunk = sock.recv(2 - len(head))
            if not chunk:
                return None
            head += chunk
        size = struct.unpack("!H", head)[0]
        body = b""
        while len(body) < size:
            chunk = sock.recv(size - len(body))
            if not chunk:
                return None
            body += chunk
        return body


def forward(query: bytes, servers: Sequence[str], port: int = 53,
            timeout: float = FORWARD_TIMEOUT_S) -> Optional[bytes]:
    """Plain DNS to the internal servers: UDP first, TCP when the reply is truncated."""
    for server in servers:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query, (server, port))
                reply, _ = sock.recvfrom(4096)
            if not _valid_reply(query, reply):
                continue
            if reply[2] & 0x02:                        # TC: answer too big for UDP
                full = _tcp_exchange(query, server, port, timeout)
                if full and _valid_reply(query, full):
                    return full
            return reply
        except OSError as e:
            logger.debug("İç DNS sunucusu yanıt vermedi (%s): %s", server, e)
            continue
    return None
