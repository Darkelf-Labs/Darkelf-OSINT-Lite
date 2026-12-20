# Darkelf CLI TL OSINT Tool Kit Lite v3.0 – Secure, Privacy-Focused Command-Line Web Browser
# Copyright (C) 2025 Dr. Kevin Moore
#
# SPDX-License-Identifier: LGPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# EXPORT COMPLIANCE NOTICE:
# This software contains publicly available encryption source code and is
# released under License Exception TSU in accordance with 15 CFR §740.13(e) of the
# U.S. Export Administration Regulations (EAR).
#
# A public notification of source code release has been submitted to the
# U.S. Bureau of Industry and Security (BIS) and the National Security Agency (NSA).
#
# The software includes implementations of standard cryptographic algorithms
# (e.g., AES, RSA, ChaCha20, TLS 1.3, X25519) for research and general-purpose use.
#
# This is source code only. No compiled binaries are included in this distribution.
# Redistribution, modification, or use must comply with all applicable U.S. export
# control laws and regulations.
#
# PROHIBITED DESTINATIONS:
# This software may not be exported or transferred, directly or indirectly, to:
# - Countries or territories under comprehensive U.S. embargo (OFAC or BIS lists),
# - Entities or individuals listed on the U.S. Denied Persons, Entity, or SDN Lists,
# - Parties on the BIS Country Group E:1 or E:2 lists.
#
# END-USE RESTRICTIONS:
# This software may not be used in the development or production of weapons of mass
# destruction, including nuclear, chemical, biological weapons, or missile systems
# as defined in EAR Part 744.
#
# By downloading, using, or distributing this software, you agree to comply with
# all applicable export control laws.
#
# This software is published under the LGPL v3.0 license and authored by
# Dr. Kevin Moore, 2025.
#
# NOTE: This is the CLI (Command-Line Interface) edition of Darkelf.
# It is entirely terminal-based and does not use PyQt5, PySide6, or any GUI frameworks.

# DISCLAIMER:
# This tool is intended for educational, research, and ethical OSINT (Open Source Intelligence) purposes only.
# It must only be used on systems and data for which you have explicit, authorized access.
# The developer assumes no responsibility for misuse or illegal activities performed using this tool.

# NOTE:
# This tool routes network traffic through the Tor network for anonymity.
# Ensure your use of Tor and any target services complies with all applicable laws and terms of service.

# © [Dr. Kevin Moore] – Original author of Darkelf Post-Quantum AI and DarkelfPQChat
# Released under the LGPL license. Contributions welcome.

# Darkelf CLI TL OSINT Tool Kit — Refactored & Enhanced Edition v3.1
# Copyright (C) 2025 Dr. Kevin Moore (original) — Refactor by Darkelf2024
#
# SPDX-License-Identifier: LGPL-3.0-or-later
#
# NOTE:
# - This is a refactor and UX-focused enhancement of the original Darkelf CLI.
# - The tool remains intended for ethical OSINT and research use only.
# - Be careful when running network code (Tor recommended for privacy).
#
# High-level goals of this rewrite:
# - Cleaner, modular structure (Utilities, Indicators, Scanners, CLI)
# - Safer defaults and clearer warnings about destructive operations
# - Improved UX via Rich (consistent console styling)
# - Simple plug-in friendly architecture for adding new scanners
# - Better error handling and logging
#
# Dependencies (selectively used):
# - rich, requests, tldextract, phonenumbers, bs4 (beautifulsoup4)
# - dnspython, python-whois (for WHOIS/DNS lookups)
#
# Always obey laws, terms-of-service, and use only on data/systems you are
# authorized to test or investigate.

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse, parse_qs, unquote
import requests
import tldextract
from bs4 import BeautifulSoup
from phonenumbers import PhoneNumberMatcher, PhoneNumberFormat, is_valid_number, format_number
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

# DNS and WHOIS imports
try:
    import dns.resolver
    import dns.reversename
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
    
try:
    import whois as python_whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False
    

try:
    import psutil  # optional, for RAM detection
except Exception:
    psutil = None
    
from typing import Any

from stem.control import Controller
from stem.process import launch_tor_with_config
from stem import Signal
from pathlib import Path

OUTPUT_DIR = Path.home() / "Documents" / "Darkelf"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

def resolve_redirect_url(url: str) -> str:
    if not url:
        return url

    # Fix scheme-less URLs
    if url.startswith("//"):
        url = "https:" + url

    parsed = urlparse(url)

    # DuckDuckGo redirect
    if "duckduckgo.com" in parsed.netloc and "uddg=" in url:
        qs = parse_qs(parsed.query)
        real = qs.get("uddg")

        if real:
            return unquote(real[0])

    return url
    
def output_path(filename: str) -> Path:
    return OUTPUT_DIR / filename

TOR_PORT = 9052  # detected from tor startup

def detect_tor():
    for port in (9050, 9052, 9150):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5)
            return f"socks5h://127.0.0.1:{port}"
        except (ConnectionError, OSError):
            continue
    return None

PROXY = detect_tor()
# ---------------------------
# Global Console and Logger
# ---------------------------
console = Console()
LOG_PATH = "darkelf_activity.log"

def _log(msg: str, level: str = "INFO"):
    line = f"{datetime.utcnow().isoformat()} [{level}] {msg}"

    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as exc:
        console.print(f"[yellow]Log write failed: {exc}[/yellow]")

    if level == "ERROR":
        console.print(f"[red]{line}[/red]")
    elif level == "WARN":
        console.print(f"[yellow]{line}[/yellow]")
    else:
        console.print(f"[cyan]{line}[/cyan]")

# ---------------------------
# Tor Manager Using Stem
# ---------------------------
class TorManager:
    def __init__(self, tor_binary="tor", socks_port=9052, control_port=9053):
        self.tor_binary = tor_binary
        self.socks_port = socks_port
        self.control_port = control_port
        self.tor_process = None
        self.tor_controller = None

    def start_tor(self):
        """Launch Tor process and establish a control connection."""
        try:
            self.tor_process = launch_tor_with_config(
                config={"SOCKSPort": str(self.socks_port), "ControlPort": str(self.control_port)},
                init_msg_handler=self._tor_output_handler,
                tor_cmd=self.tor_binary,
            )
            self.tor_controller = Controller.from_port(port=self.control_port)
            self.tor_controller.authenticate()
            self.tor_controller.signal(Signal.NEWNYM)
            console.print(
                f"[green]Tor started successfully.\n"
                f"SOCKSPort: {self.socks_port}\n"
                f"ControlPort: {self.control_port}[/green]"
            )
        except Exception as e:
            _log(f"Failed to start Tor: {e}", "ERROR")
            raise RuntimeError("Tor startup failed. Ensure that Tor is installed and accessible.")

    def new_identity(self):
        """Request a new identity from the Tor network."""
        if self.tor_controller:
            self.tor_controller.signal(Signal.NEWNYM)
            console.print("[green]Tor network identity refreshed successfully.[/green]")

    def stop_tor(self):
        """Stop the Tor process and clean up controller."""
        if self.tor_controller:
            self.tor_controller.close()
            console.print("[yellow]Tor controller closed.[/yellow]")
        if self.tor_process:
            self.tor_process.terminate()
            console.print("[yellow]Tor process terminated.[/yellow]")

    @staticmethod
    def _tor_output_handler(line):
        _log(line.strip(), level="INFO")

# ---------------------------
# Utility helpers
# ---------------------------
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[A-Za-z]{2,63}\b")
HASH_RE = re.compile(r"\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{56}|[a-fA-F0-9]{64})\b")
USERNAME_RE = re.compile(r"@([\w\-_]{3,32})")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b")


def normalize_domain(token: str) -> Optional[str]:
    ext = tldextract.extract(token)
    if ext.domain and ext.suffix:
        parts = [p for p in (ext.subdomain, ext.domain, ext.suffix) if p]
        return ".".join(parts)
    return None


def pretty_table(rows: Iterable[Tuple], columns: List[str], title: Optional[str] = None) -> None:
    table = Table(title=title, box=box.SIMPLE_HEAVY)
    for c in columns:
        table.add_column(c)
    for row in rows:
        table.add_row(*[str(x) for x in row])
    console.print(table)
    
SCRIBE_REPORT_SCHEMA = {
    "type": "object",
    "required": ["metadata", "summary", "evidence", "sources"],
    "properties": {
        "metadata": {
            "type": "object",
            "required": ["generated_at", "tool", "version", "report_type"],
        },
        "summary": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "sources": {"type": "array", "items": {"type": "string"}},
        "investigator_notes": {"type": "string"},
        "extracted_indicators": {"type": "object"},
        "legal_notice": {"type": "string"}
    }
}

# ---------------------------
# Indicator Extraction
# ---------------------------
@dataclass
class Indicators:
    emails: Set[str] = field(default_factory=set)
    domains: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)
    hashes: Set[str] = field(default_factory=set)
    usernames: Set[str] = field(default_factory=set)
    phones: Set[str] = field(default_factory=set)

    def ingest_text(self, text: str, region: str = "US"):
        text = text or ""
        # emails
        for m in EMAIL_RE.findall(text):
            self.emails.add(m.lower())
        # domains (loose)
        for token in re.findall(r"[A-Za-z0-9._-]+\.[A-Za-z]{2,63}", text):
            d = normalize_domain(token)
            if d:
                self.domains.add(d.lower())
        # ips
        for m in IPV4_RE.findall(text):
            try:
                # Quick sanity, keep only valid IPv4 addresses
                socket.inet_aton(m)  # raises OSError if invalid
                self.ips.add(m)
            except OSError:
                continue

        # hashes
        for h in HASH_RE.findall(text):
            if isinstance(h, tuple):
                h = h[0]
            self.hashes.add(h.lower())
        # usernames
        for u in USERNAME_RE.findall(text):
            self.usernames.add(u)
        # phones (phonenumbers offers better parsing)
        for m in PhoneNumberMatcherIter(text, region):
            self.phones.add(m)


def PhoneNumberMatcherIter(text: str, region="US"):
    # Small generator wrapper to return E164 formatted numbers
    for m in PhoneNumberMatcher(text, region):
        try:
            if is_valid_number(m.number):
                yield format_number(m.number, PhoneNumberFormat.E164)
        except (TypeError, ValueError):
            continue

class SearchManager:
    def __init__(self, proxy: Optional[str] = None):
        self.proxy = proxy

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Darkelf OSINT Engine)",
            "Accept-Encoding": "gzip, deflate"
        })

        if proxy:
            self.session.proxies = {
                "http": proxy,
                "https": proxy,
            }

    def _get(self, url, **kwargs):
        time.sleep(1.0)
        return self.session.get(url, timeout=15, **kwargs)

    def search(self, query: str, max_results=8):
        engines = [
            self._ddg_html,
            self._ddg_lite,
            self._brave
        ]

        all_results = []

        for engine in engines:
            try:
                results = engine(query, max_results)
                if results:
                    all_results.extend(results)
            except Exception as e:
                _log(f"{engine.__name__} failed: {e}", "WARN")

        # 🔥 Deduplicate + clean URLs
        seen = set()
        clean = []

        for title, url, snippet in all_results:
            url = resolve_redirect_url(url)

            if url and url not in seen:
                seen.add(url)
                clean.append((title, url, snippet))

            if len(clean) >= max_results:
                break

        return clean

    def _ddg_html(self, query, max_results):
        r = self._get("https://duckduckgo.com/html/", params={"q": query})
        soup = BeautifulSoup(r.text, "html.parser")

        out = []
        for a in soup.select("a.result__a"):
            href = resolve_redirect_url(a.get("href"))
            title = a.get_text(strip=True)

            if href and title:
                out.append((title, href, ""))

            if len(out) >= max_results:
                break

        return out

    def _ddg_lite(self, query, max_results):
        r = self._get("https://lite.duckduckgo.com/lite/", params={"q": query})
        soup = BeautifulSoup(r.text, "html.parser")

        out = []
        for a in soup.find_all("a"):
            href = resolve_redirect_url(a.get("href", ""))
            title = a.get_text(strip=True)

            if href.startswith("http") and title:
                out.append((title, href, ""))

            if len(out) >= max_results:
                break

        return out

    def _brave(self, query, max_results):
        r = self._get("https://search.brave.com/search", params={"q": query})
        soup = BeautifulSoup(r.text, "html.parser")

        out = []
        for a in soup.select("a[href]"):
            href = a.get("href")
            title = a.get_text(strip=True)

            if href and href.startswith("http") and len(title) > 3:
                out.append((title, href, ""))

            if len(out) >= max_results:
                break

        return out


# ---------------------------
# Lightweight fetch / safe rendering
# ---------------------------
def fetch_url_text(
    url: str,
    use_tor: bool = True,
    timeout: int = 15,
    safe_blocklist: Optional[Iterable[str]] = None,
) -> Tuple[str, str]:
    """
    Fetch a URL and return (final_url, text_content).
    Uses global PROXY if Tor is enabled.
    Includes safety, logging, and stability improvements.
    """

    safe_blocklist = safe_blocklist or []

    parsed = requests.utils.urlparse(url)
    host = parsed.netloc.lower()

    # 🔒 Block trackers / unsafe domains
    for banned in safe_blocklist:
        if banned in host:
            raise ValueError(f"Blocked host by policy: {host}")

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Darkelf OSINT Fetch Engine)"
    })

    # 🔥 FIX: dynamic proxy (no hardcoding)
    proxies = None
    if use_tor:
        if not PROXY:
            raise RuntimeError("Tor proxy not available")
        proxies = {
            "http": PROXY,
            "https": PROXY,
        }

    # 🔥 Prevent rate-limit / blocking
    if use_tor:
        time.sleep(1.0)

    try:
        # 🔥 FIX: resolve redirects BEFORE request
        url = resolve_redirect_url(url)

        # FINAL SAFETY
        if not url.startswith("http"):
            raise ValueError(f"Invalid URL after normalization: {url}")
        r = session.get(url, timeout=timeout, proxies=proxies)
        r.raise_for_status()
    except requests.RequestException as e:
        _log(f"Fetch failed for {url}: {e}", "ERROR")
        raise RuntimeError(f"Request failed: {e}")

    # 🔍 Parse safely
    soup = BeautifulSoup(r.text, "html.parser")

    # 🧼 Remove unsafe/noisy elements
    for tag in soup(["script", "style", "noscript", "iframe"]):
        tag.decompose()

    text = soup.get_text(separator="\n", strip=True)

    # 🔥 Prevent huge memory usage
    MAX_LEN = 100_000
    if len(text) > MAX_LEN:
        text = text[:MAX_LEN] + "\n...[truncated]..."

    # 🔎 Logging (clean, no spam)
    _log(f"Fetched: {r.url} ({len(text)} chars)", "INFO")

    return r.url, text


# ---------------------------
# WHOIS/DNS Lookup Module
# ---------------------------
class WHOISDNSLookup:
    """
    WHOIS and DNS lookup utility with Tor-aware routing.
    Uses global PROXY for consistency across the app.
    """

    def __init__(self, use_tor: bool = True):
        self.use_tor = use_tor
        self.resolver = None

        if not DNS_AVAILABLE:
            _log("dnspython not available - DNS disabled", "WARN")
            return

        self.resolver = dns.resolver.Resolver()

        # 🔥 TOR DNS PATCH (best possible approach)
        if use_tor and PROXY:
            try:
                import socks

                host = "127.0.0.1"
                port = int(PROXY.split(":")[-1])

                socks.set_default_proxy(socks.SOCKS5, host, port)
                socket.socket = socks.socksocket

                _log(f"DNS routed through Tor SOCKS ({host}:{port})", "INFO")

            except Exception as e:
                _log(f"Tor DNS patch failed: {e}", "WARN")
        else:
            _log("DNS using system resolver (no Tor)", "WARN")

    # 🔍 DOMAIN WHOIS
    def whois_domain(self, domain: str) -> Dict[str, Any]:
        if not WHOIS_AVAILABLE:
            return {"error": "python-whois library not installed"}

        try:
            _log(f"WHOIS lookup for domain: {domain}", "INFO")

            # ⚠ python-whois does NOT support Tor (limitation)
            w = python_whois.whois(domain)

            return {
                "domain": domain,
                "registrar": getattr(w, "registrar", None),
                "creation_date": str(getattr(w, "creation_date", None)),
                "expiration_date": str(getattr(w, "expiration_date", None)),
                "updated_date": str(getattr(w, "updated_date", None)),
                "status": getattr(w, "status", None),
                "nameservers": getattr(w, "name_servers", None),
                "emails": getattr(w, "emails", None),
            }

        except Exception as e:
            _log(f"WHOIS domain failed: {e}", "ERROR")
            return {"error": str(e), "domain": domain}

    # 🌐 IP WHOIS (TOR SAFE)
    def whois_ip(self, ip: str) -> Dict[str, Any]:
        try:
            _log(f"WHOIS lookup for IP: {ip}", "INFO")

            session = requests.Session()

            if self.use_tor and PROXY:
                session.proxies = {
                    "http": PROXY,
                    "https": PROXY,
                }

            url = f"https://ipwhois.app/json/{ip}"
            r = session.get(url, timeout=15)
            r.raise_for_status()

            data = r.json()

            return {
                "ip": ip,
                "country": data.get("country"),
                "region": data.get("region"),
                "city": data.get("city"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "asn": data.get("asn"),
                "continent": data.get("continent"),
            }

        except Exception as e:
            _log(f"IP WHOIS failed: {e}", "ERROR")
            return {"error": str(e), "ip": ip}

    # 🌐 DNS QUERY
    def dns_query(self, domain: str, record_type: str = "A") -> List[Dict[str, Any]]:
        if not self.resolver:
            return [{"error": "DNS not available"}]

        try:
            _log(f"DNS {record_type} query: {domain}", "INFO")

            answers = self.resolver.resolve(domain, record_type)
            results = []

            for rdata in answers:
                entry = {
                    "type": record_type,
                    "domain": domain,
                    "ttl": answers.rrset.ttl,
                }

                if record_type == "MX":
                    entry["priority"] = rdata.preference
                    entry["value"] = str(rdata.exchange)
                elif record_type == "SOA":
                    entry["mname"] = str(rdata.mname)
                    entry["rname"] = str(rdata.rname)
                    entry["serial"] = rdata.serial
                else:
                    entry["value"] = str(rdata)

                results.append(entry)

            return results

        except dns.resolver.NXDOMAIN:
            return [{"error": "Domain does not exist", "domain": domain}]
        except dns.resolver.NoAnswer:
            return [{"error": f"No {record_type} records", "domain": domain}]
        except Exception as e:
            _log(f"DNS query failed: {e}", "ERROR")
            return [{"error": str(e), "domain": domain}]

    # 🔁 REVERSE DNS
    def reverse_dns(self, ip: str) -> Dict[str, Any]:
        if not self.resolver:
            return {"error": "DNS not available"}

        try:
            _log(f"Reverse DNS lookup: {ip}", "INFO")

            addr = dns.reversename.from_address(ip)
            answers = self.resolver.resolve(addr, "PTR")

            return {
                "ip": ip,
                "hostnames": [str(r) for r in answers],
                "ttl": answers.rrset.ttl if answers else None
            }

        except Exception as e:
            _log(f"Reverse DNS failed: {e}", "ERROR")
            return {"error": str(e), "ip": ip}

    # 🔁 BULK DNS
    def bulk_dns_lookup(self, domains: Iterable[str], record_type: str = "A"):
        results = {}
        for domain in domains:
            results[domain] = self.dns_query(domain, record_type)
            time.sleep(0.1)
        return results

    # 🔁 BULK REVERSE DNS
    def bulk_reverse_dns(self, ips: Iterable[str]):
        results = {}
        for ip in ips:
            results[ip] = self.reverse_dns(ip)
            time.sleep(0.1)
        return results
        
PWA_INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Darkelf Scribe Viewer</title>
  <link rel="manifest" href="manifest.json">

  <style>
    body {
      background: radial-gradient(circle at top, #0f1f17, #030806);
      color: #d0f5df;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
      margin: 0;
      padding: 2rem;
    }

    h1, h2 {
      color: #3aff9e;
    }

    input {
      margin: 1rem 0;
    }

    section {
      background: rgba(0, 0, 0, 0.55);
      border-radius: 12px;
      padding: 1.5rem;
      margin-top: 1.5rem;
      box-shadow: 0 0 40px rgba(0, 255, 140, 0.18);
    }

    ul {
      padding-left: 1.2rem;
    }
  </style>
</head>

<body>
  <h1>📝 Darkelf Scribe Reports</h1>

  <input type="file" id="fileInput" accept=".json"/>

  <section id="report">
    <p>Select a Darkelf Scribe JSON report to view.</p>
  </section>

<script>
(function () {
  const reportEl = document.getElementById("report");
  const fileInput = document.getElementById("fileInput");

  fileInput.addEventListener("change", e => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      try {
        const data = JSON.parse(reader.result);
        render(data);
      } catch {
        reportEl.innerHTML = "<p>Invalid or unsupported file.</p>";
      }
    };
    reader.readAsText(file);
  });

  function render(data) {
    /* ---- Legacy Darkelf Scribe compatibility ---- */
    if (!data.summary && data.content) {
      const parts = data.content.split(/\n\n+/);

      const summaryPart = parts.find(p => p.startsWith("Summary:"));
      const evidencePart = parts.find(p => p.startsWith("Evidence:"));
      const sourcesPart = parts.find(p => p.startsWith("Sources:"));

      data.summary = summaryPart
        ? summaryPart.replace("Summary:", "").trim()
        : "";

      data.evidence = evidencePart
        ? evidencePart
            .split("\n")
            .slice(1)
            .map(l => l.replace(/^-\s*/, "").trim())
            .filter(Boolean)
        : [];

      data.sources = sourcesPart
        ? sourcesPart
            .split("\n")
            .slice(1)
            .map(l => l.replace(/^-\s*/, "").trim())
            .filter(Boolean)
        : [];
    }

    /* ---- Render normalized report ---- */
    reportEl.innerHTML = `
      <h2>Summary</h2>
      <p>${data.summary || ""}</p>

      <h2>Evidence</h2>
      <ul>${(data.evidence || []).map(e => `<li>${e}</li>`).join("")}</ul>

      <h2>Sources</h2>
      <ul>${(data.sources || []).map(s => `<li>${s}</li>`).join("")}</ul>
    `;
  }
})();
</script>

</body>
</html>
"""

PWA_MANIFEST_JSON = """{
  "name": "Darkelf Scribe",
  "short_name": "Darkelf",
  "start_url": "./index.html",
  "display": "standalone",
  "background_color": "#000000",
  "theme_color": "#111111"
}
"""

PWA_SERVICE_WORKER_JS = """self.addEventListener("install", e => {
  e.waitUntil(
    caches.open("darkelf-scribe").then(cache =>
      cache.addAll(["index.html", "manifest.json"])
    )
  );
});
"""

# ---------------------------
# CLI: Lightweight, guided interactions
# ---------------------------
class DarkelfCLI:
    def __init__(self):
        self.indicators = Indicators()
        # Always enable Tor/Stealth by default
        self.search = SearchManager(proxy=PROXY)
        self.whois_dns = WHOISDNSLookup(use_tor=True)
        self.safe_blocklist = {"google-analytics.com", "doubleclick.net", "facebook.net"}
        self.running = True
        self.stealth_mode = True  # explicit flag for UI/logic if needed
        
        # Darkelf OSINT Ai Queue
        self.ai_queue = []
        self.ai_worker_running = False
        self.ai_lock = threading.Lock()
        self.last_scribe_output = None
        self.pwa_server_running = False
        self.pwa_port = 8765

    def write_pwa_assets(self, base_dir: str):
        os.makedirs(base_dir, exist_ok=True)

        files = {
            "index.html": PWA_INDEX_HTML,
            "manifest.json": PWA_MANIFEST_JSON,
            "service-worker.js": PWA_SERVICE_WORKER_JS,
        }

        for name, content in files.items():
            path = os.path.join(base_dir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)

    def banner(self):
        console.clear()
        dns_status = "available" if DNS_AVAILABLE else "unavailable"
        whois_status = "available" if WHOIS_AVAILABLE else "unavailable"
        console.print(Panel.fit(
            Text.from_markup(
                "[bold green]ＤＡＲＫＥＬＦ[/bold green] — OSINT Toolkit (Refactored)\n"
                f"[dim]Stealth: ON · Tor: enabled · DNS: {dns_status} · WHOIS: {whois_status}[/dim]"
            ),
            border_style="bright_magenta",
        ))

    def main_menu(self):
        menu = Table(box=box.MINIMAL_DOUBLE_HEAD, show_header=False)
        menu.add_column("cmd", style="cyan", no_wrap=True)
        menu.add_column("description", style="white")
        menu.add_row("1) scan", "Quick OSINT scan (email/username/phone/url) — via Tor")
        menu.add_row("2) dork", "Run a DuckDuckGo dork (onion/clearnet) — via Tor")
        menu.add_row("3) indicators", "Show extracted indicators and export")
        menu.add_row("4) fetch", "Fetch & preview a URL (safe-blocked) — via Tor")
        menu.add_row("5) whois/dns", "WHOIS & DNS lookups (via Tor)")
        menu.add_row("6) scribe", "Darkelf Scribe — Draft TraceLabs / CTF submission (local AI)")
        menu.add_row("7) viewer", "Open Darkelf Scribe PWA Viewer (offline)")
        menu.add_row("8) help", "Show help")
        menu.add_row("q) quit", "Exit")
        console.print(menu)
        choice = Prompt.ask("Select", choices=["1", "2", "3", "4", "5", "6", "7", "8", "q"], default="1")
        return choice

    def cmd_scan(self):
        query = Prompt.ask("Enter email / username / phone / domain / URL").strip()
        if not query:
            return

        console.print(Rule(title=f"Scanning: {query}"))

        # 🔍 Extract indicators locally
        self.indicators.ingest_text(query)

        # 📧 Email handling
        if "@" in query:
            console.print("[green]Email detected — running OSINT expansions[/green]")
            dorks = [
                f'"{query}"',
                f'"{query}" site:pastebin.com',
                f'"{query}" site:github.com',
                f'"{query}" filetype:txt',
            ]
            for d in dorks:
                console.print(f" • {d}")

        # 📱 Phone handling
        elif re.match(r"^\+?\d[\d\s()\-]{7,}$", query):
            console.print("[green]Phone detected — normalizing[/green]")
            try:
                pnorm = next(PhoneNumberMatcherIter(query), None)
                if pnorm:
                    console.print(f"Normalized: {pnorm}")
                    self.indicators.phones.add(pnorm)
            except AttributeError as exc:
                _log(f"Phone indicator error: {exc}", "WARN")

        # 🔥 MULTI-ENGINE SEARCH (NEW)
        queries = [
            query,
            f'"{query}"',
            f"{query} username",
            f"{query} profile",
            f"{query} site:reddit.com",
            f"{query} site:github.com",
        ]

        results = []
        for q in queries:
            results = self.search.search(q, max_results=6)
            if results:
                break

        # 📊 OUTPUT
        if results:
            pretty_table(
                [(i + 1, t, u) for i, (t, u, s) in enumerate(results)],
                ["#", "Title", "URL"],
                title=f"Top {len(results)} OSINT results"
            )

            # ingest results into indicators
            for title, url, snippet in results:
                self.indicators.ingest_text(f"{title} {url} {snippet}")

        else:
            console.print(
                "[yellow]No OSINT results found.[/yellow]\n"
                "[dim]Possible reasons: no footprint, weak query, or search engines blocking Tor.[/dim]"
            )

    def cmd_dork(self):
        query = Prompt.ask(
            "Dork query (raw) — e.g. \"'email@example.com' site:pastebin.com\""
        ).strip()

        if not query:
            return

        console.print(Rule(title=f"Dorking: {query}"))

        # 🔥 MULTI-ENGINE SEARCH
        results = self.search.search(query, max_results=12)

        if not results:
            console.print("[yellow]No results found.[/yellow]")
            return

        table_rows = []
        for i, (title, url, snippet) in enumerate(results, 1):
            table_rows.append((i, title, url))

        pretty_table(table_rows, ["#", "Title", "URL"], title="Dork Results")

        # 🔎 Optional fetch
        if Confirm.ask("Fetch a result to preview content?", default=False):
            idx = Prompt.ask(f"Result # to fetch (1..{len(results)})", default="1")

            try:
                idxi = int(idx) - 1
                _, raw_url, _ = results[idxi]
                url = resolve_redirect_url(raw_url)

                final_url, text = fetch_url_text(
                    url,
                    use_tor=bool(PROXY),
                    safe_blocklist=self.safe_blocklist
                )

                console.print(
                    Panel(
                        Text("\n".join(text.splitlines()[:30])),
                        title=final_url
                    )
                )

                self.indicators.ingest_text(text)

            except Exception as e:
                _log(f"Fetch failed: {e}", "WARN")

    def cmd_indicators(self):
        console.print(Rule("Indicators Summary"))
        rows = [
            ("Emails", len(self.indicators.emails)),
            ("Usernames", len(self.indicators.usernames)),
            ("Domains", len(self.indicators.domains)),
            ("IPs", len(self.indicators.ips)),
            ("Hashes", len(self.indicators.hashes)),
            ("Phones", len(self.indicators.phones)),
        ]
        pretty_table(rows, ["Type", "Count"])
        if Confirm.ask("Export indicators to JSON?", default=False):
            path = Prompt.ask("Filename", default="indicators.json")
            payload = {
                "exported_at": datetime.utcnow().isoformat(),
                "indicators": {
                    "emails": sorted(self.indicators.emails),
                    "usernames": sorted(self.indicators.usernames),
                    "domains": sorted(self.indicators.domains),
                    "ips": sorted(self.indicators.ips),
                    "hashes": sorted(self.indicators.hashes),
                    "phones": sorted(self.indicators.phones),
                }
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            console.print(f"[green]Exported to {path}[/green]")

    def cmd_fetch(self):
        url = Prompt.ask("URL to fetch").strip()
        if not url:
            return
        try:
            # Enforced Tor/proxy by default
            final, text = fetch_url_text(url, use_tor=True, safe_blocklist=self.safe_blocklist)
            console.print(Panel(Text("\n".join(text.splitlines()[:40])), title=f"Preview: {final}"))
            self.indicators.ingest_text(text)
        except Exception as e:
            console.print(f"[red]Fetch error: {e}[/red]")
            _log(f"Fetch error: {e}", "ERROR")

    def cmd_whois_dns(self):
        """WHOIS/DNS lookup command with submenu."""
        console.print(Rule("WHOIS / DNS Lookup"))
        
        table = Table(show_header=False, box=box.MINIMAL)
        table.add_column("", style="cyan")
        table.add_column("", style="white")
        table.add_row("1) domain whois", "WHOIS lookup for a domain")
        table.add_row("2) ip whois", "WHOIS lookup for an IP address")
        table.add_row("3) dns records", "Query DNS records (A, MX, TXT, etc.)")
        table.add_row("4) reverse dns", "Reverse DNS (PTR) lookup for IP")
        table.add_row("5) bulk lookup", "Bulk DNS/reverse DNS from indicators")
        table.add_row("6) back", "Return to main menu")
        console.print(table)
        
        choice = Prompt.ask("Choose", choices=["1", "2", "3", "4", "5", "6"], default="1")
        
        if choice == "1":
            self._whois_domain_lookup()
        elif choice == "2":
            self._whois_ip_lookup()
        elif choice == "3":
            self._dns_records_lookup()
        elif choice == "4":
            self._reverse_dns_lookup()
        elif choice == "5":
            self._bulk_lookup()
        # choice == "6" returns to main menu
    
    def _whois_domain_lookup(self):
        """Perform WHOIS lookup for a domain."""
        domain = Prompt.ask("Domain to lookup (e.g., example.com)").strip()
        if not domain:
            return
        
        with console.status(f"[bold green]Looking up WHOIS for {domain}..."):
            result = self.whois_dns.whois_domain(domain)
        
        if "error" in result:
            console.print(f"[red]Error: {result['error']}[/red]")
            return
        
        # Display in a panel
        lines = []
        lines.append(f"[bold cyan]Domain:[/bold cyan] {result.get('domain', 'N/A')}")
        lines.append(f"[bold cyan]Registrar:[/bold cyan] {result.get('registrar', 'N/A')}")
        lines.append(f"[bold cyan]Created:[/bold cyan] {result.get('creation_date', 'N/A')}")
        lines.append(f"[bold cyan]Expires:[/bold cyan] {result.get('expiration_date', 'N/A')}")
        lines.append(f"[bold cyan]Updated:[/bold cyan] {result.get('updated_date', 'N/A')}")
        
        if result.get('nameservers'):
            ns = result['nameservers']
            if isinstance(ns, list):
                lines.append(f"[bold cyan]Nameservers:[/bold cyan] {', '.join(ns[:3])}")
            else:
                lines.append(f"[bold cyan]Nameservers:[/bold cyan] {ns}")
        
        if result.get('emails'):
            emails = result['emails']
            if isinstance(emails, list):
                lines.append(f"[bold cyan]Emails:[/bold cyan] {', '.join(emails)}")
            else:
                lines.append(f"[bold cyan]Emails:[/bold cyan] {emails}")
        
        console.print(Panel("\n".join(lines), title=f"WHOIS: {domain}", border_style="green"))
        
        # Auto-ingest discovered data
        if result.get('emails'):
            emails = result['emails'] if isinstance(result['emails'], list) else [result['emails']]
            for email in emails:
                self.indicators.emails.add(email.lower())
        
        if Confirm.ask("Export to JSON?", default=False):
            filename = f"whois_{domain.replace('.', '_')}_{int(time.time())}.json"
            full_path = output_path(filename)

            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            console.print(f"[green]Saved to {full_path}[/green]")
    
    def _whois_ip_lookup(self):
        """Perform WHOIS lookup for an IP address."""
        ip = Prompt.ask("IP address to lookup (e.g., 8.8.8.8)").strip()
        if not ip:
            return
        
        with console.status(f"[bold green]Looking up WHOIS for {ip}..."):
            result = self.whois_dns.whois_ip(ip)
        
        if "error" in result:
            console.print(f"[red]Error: {result['error']}[/red]")
            return
        
        # Display in a panel
        lines = []
        lines.append(f"[bold cyan]IP:[/bold cyan] {result.get('ip', 'N/A')}")
        lines.append(f"[bold cyan]Country:[/bold cyan] {result.get('country', 'N/A')}")
        lines.append(f"[bold cyan]Region:[/bold cyan] {result.get('region', 'N/A')}")
        lines.append(f"[bold cyan]City:[/bold cyan] {result.get('city', 'N/A')}")
        lines.append(f"[bold cyan]ISP:[/bold cyan] {result.get('isp', 'N/A')}")
        lines.append(f"[bold cyan]Organization:[/bold cyan] {result.get('org', 'N/A')}")
        lines.append(f"[bold cyan]ASN:[/bold cyan] {result.get('asn', 'N/A')}")
        
        console.print(Panel("\n".join(lines), title=f"IP WHOIS: {ip}", border_style="green"))
        
        if Confirm.ask("Export to JSON?", default=False):
            filename = f"whois_{ip.replace('.', '_')}_{int(time.time())}.json"
            full_path = output_path(filename)

            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            console.print(f"[green]Saved to {full_path}[/green]")
    
    def _dns_records_lookup(self):
        """Query DNS records for a domain."""
        domain = Prompt.ask("Domain to query (e.g., example.com)").strip()
        if not domain:
            return
        
        console.print("\n[dim]Available record types: A, AAAA, MX, TXT, NS, CNAME, SOA[/dim]")
        record_type = Prompt.ask("Record type", default="A").strip().upper()
        
        with console.status(f"[bold green]Querying {record_type} records for {domain}..."):
            results = self.whois_dns.dns_query(domain, record_type)
        
        if not results or "error" in results[0]:
            error = results[0].get("error", "Unknown error") if results else "No results"
            console.print(f"[red]Error: {error}[/red]")
            return
        
        # Display as table
        table = Table(title=f"DNS {record_type} Records: {domain}", box=box.SIMPLE_HEAVY)
        
        if record_type == "MX":
            table.add_column("Priority", style="cyan")
            table.add_column("Value", style="white")
            table.add_column("TTL", style="dim")
            for r in results:
                table.add_row(str(r.get("priority", "")), r.get("value", ""), str(r.get("ttl", "")))
        elif record_type == "SOA":
            table.add_column("Field", style="cyan")
            table.add_column("Value", style="white")
            for r in results:
                table.add_row("MNAME", r.get("mname", ""))
                table.add_row("RNAME", r.get("rname", ""))
                table.add_row("Serial", str(r.get("serial", "")))
                table.add_row("TTL", str(r.get("ttl", "")))
        else:
            table.add_column("Value", style="white")
            table.add_column("TTL", style="dim")
            for r in results:
                table.add_row(r.get("value", ""), str(r.get("ttl", "")))
        
        console.print(table)
        
        # Auto-ingest discovered IPs and domains
        for r in results:
            value = r.get("value", "")
            if IPV4_RE.match(value):
                self.indicators.ips.add(value)
            elif "." in value:
                domain_normalized = normalize_domain(value)
                if domain_normalized:
                    self.indicators.domains.add(domain_normalized)
        
        if Confirm.ask("Export to JSON?", default=False):
            filename = f"dns_{record_type}_{domain.replace('.', '_')}_{int(time.time())}.json"
            full_path = output_path(filename)

            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)

            console.print(f"[green]Saved to {full_path}[/green]")
    
    def _reverse_dns_lookup(self):
        """Perform reverse DNS lookup for an IP."""
        ip = Prompt.ask("IP address for reverse DNS (e.g., 8.8.8.8)").strip()
        if not ip:
            return
        
        with console.status(f"[bold green]Reverse DNS lookup for {ip}..."):
            result = self.whois_dns.reverse_dns(ip)
        
        if "error" in result:
            console.print(f"[red]Error: {result['error']}[/red]")
            return
        
        hostnames = result.get("hostnames", [])
        if not hostnames:
            console.print(f"[yellow]No PTR records found for {ip}[/yellow]")
            return
        
        # Display
        lines = [f"[bold cyan]IP:[/bold cyan] {ip}"]
        lines.append("[bold cyan]Hostnames:[/bold cyan]")
        for hostname in hostnames:
            lines.append(f"  • {hostname}")
        lines.append(f"[dim]TTL: {result.get('ttl', 'N/A')}[/dim]")
        
        console.print(Panel("\n".join(lines), title="Reverse DNS", border_style="green"))
        
        # Auto-ingest domains
        for hostname in hostnames:
            domain = normalize_domain(hostname)
            if domain:
                self.indicators.domains.add(domain)
        
        if Confirm.ask("Export to JSON?", default=False):
            filename = f"rdns_{ip.replace('.', '_')}_{int(time.time())}.json"
            full_path = output_path(filename)

            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            console.print(f"[green]Saved to {full_path}[/green]")

    def _bulk_lookup(self):
        """Perform bulk DNS/reverse DNS lookups from indicators."""
        console.print(Rule("Bulk Lookup from Indicators"))
        
        if not self.indicators.domains and not self.indicators.ips:
            console.print("[yellow]No domains or IPs in indicators. Run a scan first.[/yellow]")
            return
        
        table = Table(show_header=False, box=box.MINIMAL)
        table.add_column("", style="cyan")
        table.add_column("", style="white")
        table.add_row("1) dns", f"DNS A records for {len(self.indicators.domains)} domains")
        table.add_row("2) reverse", f"Reverse DNS for {len(self.indicators.ips)} IPs")
        table.add_row("3) both", "Both DNS and reverse DNS")
        
        console.print(table)
        choice = Prompt.ask("Choose", choices=["1", "2", "3"], default="1")
        
        all_results = {}
        
        if choice in ("1", "3"):
            console.print(f"\n[cyan]Querying DNS A records for {len(self.indicators.domains)} domains...[/cyan]")
            with console.status("[bold green]Running bulk DNS lookups..."):
                dns_results = self.whois_dns.bulk_dns_lookup(self.indicators.domains, "A")
            all_results["dns"] = dns_results
            
            # Summary
            success = sum(1 for r in dns_results.values() if r and "error" not in r[0])
            console.print(f"[green]✓ {success}/{len(dns_results)} successful[/green]")
        
        if choice in ("2", "3"):
            console.print(f"\n[cyan]Querying reverse DNS for {len(self.indicators.ips)} IPs...[/cyan]")
            with console.status("[bold green]Running bulk reverse DNS lookups..."):
                rdns_results = self.whois_dns.bulk_reverse_dns(self.indicators.ips)
            all_results["reverse_dns"] = rdns_results
            
            # Summary
            success = sum(1 for r in rdns_results.values() if "error" not in r)
            console.print(f"[green]✓ {success}/{len(rdns_results)} successful[/green]")
        
        if Confirm.ask("\nExport all results to JSON?", default=False):
            filename = f"bulk_lookup_{int(time.time())}.json"
            full_path = output_path(filename)

            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(all_results, f, indent=2)

            console.print(f"[green]Saved to {full_path}[/green]")

    def cmd_scribe(self):

        console.print(Rule("Darkelf Scribe 📝"))

        console.print(
            "[dim]Local AI drafting via Ollama. Uses only your notes and extracted indicators. "
            "No data leaves your system.[/dim]\n"
            "[dim]Paste investigator notes below. Finish with Enter then CTRL+D (Linux/macOS) or "
            "CTRL+Z then Enter (Windows).[/dim]\n"
        )

        # --- Multiline-safe input ---
        try:
            notes = sys.stdin.read().strip()
        except KeyboardInterrupt:
            console.print("\n[yellow]Input cancelled.[/yellow]")
            return

        if not notes:
            console.print("[yellow]No notes provided. Aborting.[/yellow]")
            return

        # --- Redaction preview ---
        redacted = self._scribe_redact_preview(notes)
        console.print(Panel(redacted, title="Redaction Preview"))

        # --- Single confirmation AFTER input ---
        if not Confirm.ask("Proceed with these notes?", default=True):
            console.print("[yellow]Cancelled by user.[/yellow]")
            return

        model_choice = Prompt.ask(
            "Model",
            choices=["auto", "mistral", "mixtral"],
            default="auto"
        )

        model = self._scribe_select_model(model_choice)

        prompt = self._scribe_prompt(
            redacted_notes=redacted,
            indicators={
                "emails": sorted(self.indicators.emails),
                "usernames": sorted(self.indicators.usernames),
                "domains": sorted(self.indicators.domains),
                "ips": sorted(self.indicators.ips),
                "hashes": sorted(self.indicators.hashes),
                "phones": sorted(self.indicators.phones),
            }
        )

        use_queue = Confirm.ask(
            "Run AI in background (non-blocking)?",
            default=False
        )

        def on_result(output: str):
            # Store the result for later export
            self.last_scribe_output = output

            console.print(Panel(output, title="Draft Submission"))
            console.print(
                "[yellow]Draft ready. Use the export option to save it.[/yellow]"
            )

        if use_queue:
            console.print(
                "[cyan]Darkelf AI task queued. You may continue using the tool.[/cyan]"
            )
            self._enqueue_ai_task(prompt, model, on_result)
            return

        # Blocking execution (default)
        try:
            with console.status("[bold green]Darkelf OSINT AI is thinking…"):
                output = self._scribe_run_ollama(prompt, model)
        except Exception as e:
            console.print(f"[red]Darkelf Scribe error: {e}[/red]")
            _log(f"Scribe error: {e}", "ERROR")
            return

        console.print(Panel(output, title="Draft Submission"))

        if Confirm.ask("Export this draft?", default=False):
            self._scribe_export(output)
            
    def _scribe_export(self, text: str):
        export_format = Prompt.ask(
            "Export format",
            choices=["json", "md"],
            default="json"
        )

        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

        if export_format == "json":
            filename = f"darkelf_scribe_{timestamp}.json"
            full_path = output_path(filename)

            payload = {
                "schema": "darkelf.scribe.v1",
                "generated_at": datetime.utcnow().isoformat(),
                "summary": self._extract_section(text, "Summary"),
                "evidence": self._extract_list(text, "Evidence"),
                "sources": self._extract_list(text, "Sources"),
                "raw_output": text
            }

            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)

            self._launch_pwa_viewer(str(full_path))

        elif export_format == "md":
            filename = f"darkelf_scribe_{timestamp}.md"
            full_path = output_path(filename)

            with open(full_path, "w", encoding="utf-8") as f:
                f.write(text)

            self._launch_pwa_viewer(str(full_path))

        console.print(f"[green]Saved to {full_path}[/green]")
        
    def _extract_section(self, text: str, header: str) -> str:
        match = re.search(rf"{header}:\n(.*?)(\n[A-Z][a-z]+:|\Z)", text, re.S)
        return match.group(1).strip() if match else ""

    def _extract_list(self, text: str, header: str) -> list:
        section = self._extract_section(text, header)
        return [line.strip("- ").strip() for line in section.splitlines() if line.strip()]

    def _darkelf_ai_run(
        self,
        prompt: str,
        model: str,
        purpose: str = "scribe",
    ) -> str:
        """
        Central Darkelf OSINT AI execution layer.
        All local AI usage should go through here.
        """
        _log(f"Darkelf OSINT AI invoked | purpose={purpose} | model={model}")

        VALID_MODELS = {
            "mistral",
            "mixtral",
        }

        if model not in VALID_MODELS:
            raise ValueError(f"Unsupported Ollama model: {model}")

        try:
            with requests.Session() as session:
                session.trust_env = False

                response = session.post(
                    "http://127.0.0.1:11434/api/generate",
                    json={
                        "model": model,
                        "prompt": prompt,
                        "stream": False,
                    },
                    timeout=(5, 180),
                    allow_redirects=False,
                )

                if 300 <= response.status_code < 400:
                    raise RuntimeError("Unexpected Ollama redirect.")

                response.raise_for_status()
                payload = response.json()

        except requests.Timeout as exc:
            raise RuntimeError("Ollama request timed out.") from exc
        except requests.RequestException as exc:
            raise RuntimeError(
                f"Local Ollama API request failed: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise RuntimeError("Invalid Ollama response.")

        result = payload.get("response")

        if not isinstance(result, str):
            raise RuntimeError("Invalid Ollama response content.")

        return result.strip()
        
    def _scribe_run_ollama(self, prompt: str, model: str) -> str:
        """
        Darkelf Scribe wrapper around Darkelf OSINT AI.
        """
        result = self._darkelf_ai_run(prompt=prompt,model=model,purpose="scribe")

        if result is None:
            raise RuntimeError("Ollama returned no output")

        return str(result)

    def _scribe_select_model(self, choice: str) -> str:
        if choice != "auto":
            return choice

        if psutil:
            try:
                ram_gb = psutil.virtual_memory().total / (1024 ** 3)
                return "mixtral" if ram_gb >= 24 else "mistral"
            except (AttributeError, OSError) as exc:
                _log(
                    f"Unable to determine system RAM ({exc}); defaulting to mistral.",
                    "WARN",
                )

        return "mistral"
        
    def _scribe_redact_preview(self, text: str) -> str:
        text = EMAIL_RE.sub("[REDACTED_EMAIL]", text)
        text = IPV4_RE.sub("[REDACTED_IP]", text)
        return text
        
    def _scribe_prompt(self, redacted_notes: str, indicators: dict) -> str:
        return f"""
    You are an OSINT reporting assistant drafting a TraceLabs or CTF submission.

    Rules:
    - Use ONLY the provided notes and indicators
    - Do NOT speculate or invent facts
    - Neutral, professional tone
    - Draft only; human review required

    Output format EXACTLY as follows:

    Summary:
    <concise factual summary>

    Evidence:
    - <bullet points tied directly to notes or indicators>

    Sources:
    - <general source types only>

    Investigator Notes:
    {redacted_notes}

    Extracted Indicators:
    {json.dumps(indicators, indent=2)}
    """
    
    def _parse_scribe_output(self, text: str) -> Dict[str, Any]:
        def section(name, next_name=None):
            pattern = rf"{name}:\s*(.*)"
            if next_name:
                pattern = rf"{name}:\s*(.*?)\n\s*{next_name}:"
            m = re.search(pattern, text, re.S | re.I)
            return m.group(1).strip() if m else ""

        summary = section("Summary", "Evidence")
        evidence_raw = section("Evidence", "Sources")
        sources_raw = section("Sources", "Investigator Notes")

        evidence = [
            line.strip("-• ").strip()
            for line in evidence_raw.splitlines()
            if line.strip()
        ]

        sources = [
            line.strip("-• ").strip()
            for line in sources_raw.splitlines()
            if line.strip()
        ]

        return {
            "summary": summary,
            "evidence": evidence,
            "sources": sources,
        }
        
    def _validate_schema(self, data: dict, schema: dict) -> None:
        for key in schema.get("required", []):
            if key not in data:
                raise ValueError(f"Missing required field: {key}")
                
    def _scribe_to_markdown(self, report: dict) -> str:
        md = []
        md.append("# OSINT Draft Report\n")
        md.append("## Summary\n")
        md.append(report["summary"] + "\n")

        md.append("## Evidence\n")
        for e in report["evidence"]:
            md.append(f"- {e}")
        md.append("")

        md.append("## Sources\n")
        for s in report["sources"]:
            md.append(f"- {s}")
        md.append("")

        if report.get("investigator_notes"):
            md.append("## Investigator Notes\n")
            md.append(report["investigator_notes"] + "\n")

        return "\n".join(md)
        
    def _ai_worker(self):
        while True:
            with self.ai_lock:
                if not self.ai_queue:
                    self.ai_worker_running = False
                    return

                prompt, model, callback = self.ai_queue.pop(0)

            try:
                result = self._scribe_run_ollama(prompt, model)
                callback(result)
            except Exception as e:
                callback(f"[ERROR] {e}")
        
    def _enqueue_ai_task(self, prompt: str, model: str, callback):
        with self.ai_lock:
            self.ai_queue.append((prompt, model, callback))

            if self.ai_worker_running:
                return

            self.ai_worker_running = True

        threading.Thread(
            target=self._ai_worker,
            daemon=True
        ).start()

            
    def _launch_pwa_viewer(self, filename=None):
        import http.server
        import socketserver
        import webbrowser

        pwa_dir = os.path.join(os.getcwd(), "darkelf_pwa")
        self.write_pwa_assets(pwa_dir)

        if self.pwa_server_running:
            webbrowser.open(f"http://127.0.0.1:{self.pwa_port}/index.html")
            console.print("[green]Darkelf PWA Viewer already running.[/green]")
            return

        port = self.pwa_port

        class PWARequestHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=pwa_dir, **kwargs)

            def log_message(self, format, *args):
                # Silence noisy default logging
                pass

            def do_GET(self):
                if self.path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return
                super().do_GET()

        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        def serve():
            try:
                with ReusableTCPServer(("127.0.0.1", port), PWARequestHandler) as httpd:
                    httpd.serve_forever()
            except Exception as e:
                _log(f"PWA server error: {e}", "ERROR")

        threading.Thread(target=serve, daemon=True).start()
        self.pwa_server_running = True

        time.sleep(0.4)
        webbrowser.open(f"http://127.0.0.1:{port}/index.html")

        console.print(
            "[green]Darkelf PWA Viewer launched (offline, local-only).[/green]"
        )
        
    def cmd_help(self):
        console.print(
            "[bold green]Darkelf CLI Help[/bold green]\n\n"
            "[cyan]scan[/cyan]       — Quick OSINT scan (email, username, phone, domain)\n"
            "[cyan]dork[/cyan]       — Run DuckDuckGo dorks via Tor\n"
            "[cyan]indicators[/cyan] — View/export extracted indicators\n"
            "[cyan]fetch[/cyan]      — Fetch and preview a URL safely\n"
            "[cyan]whois/dns[/cyan]  — WHOIS & DNS lookups (domain, IP, reverse DNS)\n"
            "[cyan]scribe[/cyan]     — Draft TraceLabs/CTF report (local AI)\n"
            "[cyan]viewer[/cyan]     — Open Darkelf Scribe Viewer\n"
            "[cyan]quit[/cyan]       — Exit Darkelf\n"
        )
        
    def run(self):
        while self.running:
            choice = self.main_menu()
            if choice == "1":
                self.cmd_scan()
            elif choice == "2":
                self.cmd_dork()
            elif choice == "3":
                self.cmd_indicators()
            elif choice == "4":
                self.cmd_fetch()
            elif choice == "5":
                self.cmd_whois_dns()
            elif choice == "6":
                self.cmd_scribe()
            elif choice == "7":
                self._launch_pwa_viewer()
            elif choice == "8":
                self.cmd_help()
            elif choice == "q":
                if Confirm.ask("Exit Darkelf CLI?"):
                    self.running = False
            # small pause for UX
            time.sleep(0.15)

# ---------------------------
# CLI Entrypoint
# ---------------------------
def parse_args():
    p = argparse.ArgumentParser(description="Darkelf CLI TL OSINT Tool Kit — Refactored Edition (Stealth/Tor enforced)")
    p.add_argument("--no-banner", action="store_true", help="Don't show banner on startup")
    p.add_argument("--quiet", action="store_true", help="Minimal console output")
    return p.parse_args()


def main():
    args = parse_args()
    if args.quiet:
        # minimal bootstrap logging
        _log("Starting Darkelf (quiet mode)")
    cli = DarkelfCLI()
    if not args.no_banner:
        cli.banner()
    try:
        cli.run()
    except KeyboardInterrupt:
        console.print("\n[red]Interrupted by user — exiting.[/red]")
    except Exception as e:
        _log(f"Unhandled exception: {e}", "ERROR")
        console.print(f"[red]Fatal error: {e}[/red]")
    finally:
        _log("Darkelf session ended")


if __name__ == "__main__":
    main()
