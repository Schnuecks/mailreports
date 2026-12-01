# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Schnuecks
"""Checks the DNS records of a domain: DMARC, SPF, DKIM, MTA-STS, TLS-RPT, MX and DANE, BIMI.

Texts are German (translation keys) and are translated when the page is rendered.
"""
from __future__ import annotations

import base64
import ipaddress
import logging
import re
import socket
import ssl
import threading
import time
import urllib.request
from dataclasses import dataclass, field

import dns.exception
import dns.name
import dns.resolver
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .i18n import N_

log = logging.getLogger(__name__)

TIMEOUT = 4
CACHE_SECONDS = 600
MAX_CACHE = 256
SPF_LOOKUP_LIMIT = 10
_SPF_MAX_EVAL = 20
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SELECTOR_RE = re.compile(r"^[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*$")
_BAD_NAME_ERRORS = (
    dns.name.EmptyLabel,
    dns.name.LabelTooLong,
    dns.name.NameTooLong,
    dns.name.BadEscape,
    dns.exception.SyntaxError,
    dns.resolver.YXDOMAIN,
)


def _has_version(record: str, prefix: str) -> bool:
    low = record.strip().lower()
    return low == prefix or low.startswith((prefix + ";", prefix + " ", prefix + "\t"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise DnsError("redirects not allowed")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


@dataclass
class Finding:
    level: str              # ok, info, warn, bad
    text: str               # German key
    args: dict = field(default_factory=dict)


@dataclass
class Section:
    key: str
    title: str
    record: str = ""
    findings: list[Finding] = field(default_factory=list)

    def add(self, level: str, text: str, **args) -> None:
        self.findings.append(Finding(level, text, args))

    @property
    def level(self) -> str:
        order = {"bad": 3, "warn": 2, "info": 1, "ok": 0}
        return max((f.level for f in self.findings), key=lambda x: order[x], default="ok")


class DnsError(Exception):
    pass


def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = TIMEOUT
    return r


def txt(name: str) -> list[str]:
    try:
        answer = _resolver().resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, *_BAD_NAME_ERRORS):
        return []
    except dns.exception.DNSException as exc:
        raise DnsError(str(exc)) from exc
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]


def mx(domain: str) -> list[str]:
    try:
        answer = _resolver().resolve(domain, "MX")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, *_BAD_NAME_ERRORS):
        return []
    except dns.exception.DNSException as exc:
        raise DnsError(str(exc)) from exc
    return [str(r.exchange).rstrip(".").lower() for r in sorted(answer, key=lambda r: r.preference)]


def has_record(name: str, rtype: str) -> bool:
    try:
        _resolver().resolve(name, rtype)
        return True
    except dns.exception.DNSException:
        return False


def tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


# ---------------------------------------------------------------- DMARC

def check_dmarc(domain: str, mailbox: str) -> Section:
    sec = Section("dmarc", N_("DMARC"))
    records = [t for t in txt(f"_dmarc.{domain}") if _has_version(t, "v=dmarc1")]
    if not records:
        sec.add("bad", N_("Kein DMARC-Eintrag unter _dmarc.{domain} gefunden."), domain=domain)
        return sec
    if len(records) > 1:
        sec.add("bad", N_("Mehrere DMARC-Einträge gefunden; empfangende Server ignorieren dann alle."))
    sec.record = records[0]
    t = tags(records[0])
    policy = t.get("p", "").lower()
    if policy == "reject":
        sec.add("ok", N_("Richtlinie p=reject: E-Mails, die DMARC nicht bestehen, werden abgewiesen."))
    elif policy == "quarantine":
        sec.add("ok", N_("Richtlinie p=quarantine: E-Mails, die DMARC nicht bestehen, landen in Quarantäne."))
    elif policy == "none":
        sec.add("warn", N_("Richtlinie p=none: Nur Überwachung, gefälschte E-Mails werden nicht blockiert."))
    else:
        sec.add("bad", N_("Das Pflichtfeld p= fehlt oder ist ungültig."))
    if t.get("pct", "100") != "100":
        sec.add("warn", N_("pct={pct}: Die Richtlinie gilt nur für einen Teil der E-Mails."), pct=t["pct"])
    if "sp" not in t:
        sec.add("info", N_("Kein sp= angegeben: Subdomains übernehmen die Richtlinie p=."))
    rua = [a.strip() for a in t.get("rua", "").split(",") if a.strip()]
    if not rua:
        sec.add("warn", N_("Kein rua= angegeben: Es werden keine Aggregate-Berichte versendet."))
    else:
        addresses = [a[7:].split("!")[0].lower() for a in rua if a.lower().startswith("mailto:")]
        if mailbox and "@" in mailbox and mailbox.lower() not in addresses:
            sec.add("warn", N_("rua= enthält das abgerufene Postfach {mailbox} nicht."), mailbox=mailbox)
        for addr in addresses:
            if "@" not in addr:
                continue
            target = addr.rsplit("@", 1)[-1].rstrip(".")
            if not target:
                continue
            if target != domain and not target.endswith("." + domain) and not domain.endswith("." + target):
                auth = [x for x in txt(f"{domain}._report._dmarc.{target}") if _has_version(x, "v=dmarc1")]
                if auth:
                    sec.add("ok", N_("Berichte an {target} sind dort freigegeben."), target=target)
                else:
                    sec.add("bad", N_("Berichte an {target} sind dort nicht freigegeben (Eintrag {name} fehlt)."),
                            target=target, name=f"{domain}._report._dmarc.{target}")
    for key, label in (("adkim", "DKIM"), ("aspf", "SPF")):
        if t.get(key, "r").lower() == "s":
            sec.add("info", N_("Strenge Ausrichtung für {what}."), what=label)
    return sec


# ---------------------------------------------------------------- SPF

def _spf_record(domain: str) -> list[str]:
    return [t for t in txt(domain) if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]


def _count_lookups(domain: str, path: set[str], budget: list[int], depth: int = 0) -> int:
    domain = domain.lower().rstrip(".")
    if not domain or "%{" in domain or depth > SPF_LOOKUP_LIMIT or budget[0] <= 0:
        return 0
    if domain in path:
        budget[0] = 0
        return SPF_LOOKUP_LIMIT + 1
    records = _spf_record(domain)
    if not records:
        return 0
    terms = [t.lower() for t in records[0].split()[1:]]
    has_all = any(t in ("all", "+all", "-all", "~all", "?all") for t in terms)
    next_path = path | {domain}
    total = 0
    for raw in terms:
        if budget[0] <= 0:
            break
        term = raw[1:] if raw[:1] in "+-~?" else raw
        if term.startswith("include:"):
            budget[0] -= 1
            total += 1 + _count_lookups(term[8:], next_path, budget, depth + 1)
        elif term.startswith("redirect=") and not has_all:
            budget[0] -= 1
            total += 1 + _count_lookups(term[9:], next_path, budget, depth + 1)
        elif term in ("a", "mx", "ptr") or term.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            budget[0] -= 1
            total += 1
    return total


def check_spf(domain: str) -> Section:
    sec = Section("spf", N_("SPF"))
    records = _spf_record(domain)
    if not records:
        sec.add("bad", N_("Kein SPF-Eintrag gefunden."))
        return sec
    if len(records) > 1:
        sec.add("bad", N_("Mehrere SPF-Einträge gefunden; das ist ungültig und führt zu einem Fehler bei der Prüfung."))
    sec.record = records[0]
    terms = records[0].lower().split()[1:]
    final = next((t for t in terms if t in ("all", "+all", "-all", "~all", "?all")), "")
    if final == "-all":
        sec.add("ok", N_("Endet mit -all: Alle anderen Server sind ausdrücklich nicht erlaubt."))
    elif final == "~all":
        sec.add("ok", N_("Endet mit ~all (Softfail); mit DMARC ist das üblich."))
    elif final == "?all":
        sec.add("warn", N_("Endet mit ?all (neutral): Andere Server werden weder erlaubt noch abgelehnt."))
    elif final in ("+all", "all"):
        sec.add("bad", N_("Endet mit +all: Jeder Server der Welt darf im Namen der Domain senden."))
    elif not any(t.startswith("redirect=") for t in terms):
        sec.add("warn", N_("Kein abschließendes all-Element vorhanden."))
    if any((t[1:] if t[:1] in "+-~?" else t) == "ptr"
           or (t[1:] if t[:1] in "+-~?" else t).startswith("ptr:") for t in terms):
        sec.add("warn", N_("Der Mechanismus ptr ist veraltet und sollte nicht mehr verwendet werden."))
    lookups = _count_lookups(domain, set(), [_SPF_MAX_EVAL])
    if lookups > SPF_LOOKUP_LIMIT:
        sec.add("bad", N_("{n} DNS-Abfragen nötig; erlaubt sind höchstens 10, sonst schlägt SPF fehl."), n=lookups)
    else:
        sec.add("ok", N_("{n} von höchstens 10 DNS-Abfragen."), n=lookups)
    return sec


# ---------------------------------------------------------------- DKIM

def _key_bits(p: str) -> tuple[str, int]:
    key = load_der_public_key(base64.b64decode(p))
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size
    return "?", 0


def check_dkim(domain: str, selectors: list[str]) -> Section:
    sec = Section("dkim", N_("DKIM"))
    valid = [sel for sel in selectors if _SELECTOR_RE.match(sel)]
    if not valid:
        sec.add("info", N_("In den Berichten wurde noch kein DKIM-Selektor dieser Domain gesehen."))
        return sec
    for sel in valid:
        name = f"{sel}._domainkey.{domain}"
        records = [t for t in txt(name) if "p=" in t]
        if not records:
            sec.add("info", N_("Selektor {sel}: nicht veröffentlicht. Falls der Schlüssel stillgelegt wurde, "
                               "ist das in Ordnung."), sel=sel)
            continue
        t = tags(records[0])
        p = re.sub(r"\s+", "", t.get("p", ""))
        if not p:
            sec.add("info", N_("Selektor {sel}: Schlüssel widerrufen (leeres p=)."), sel=sel)
            continue
        if t.get("k", "rsa").lower() == "ed25519":
            try:
                raw_key = base64.b64decode(p, validate=True)
                if len(raw_key) != 32:
                    raise ValueError("invalid ed25519 key length")
            except ValueError:
                sec.add("bad", N_("Selektor {sel}: Der Schlüssel lässt sich nicht lesen."), sel=sel)
            else:
                sec.add("ok", N_("Selektor {sel}: Ed25519-Schlüssel."), sel=sel)
            continue
        try:
            algo, bits = _key_bits(p)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            sec.add("bad", N_("Selektor {sel}: Der Schlüssel lässt sich nicht lesen."), sel=sel)
            continue
        if algo == "RSA" and bits < 1024:
            sec.add("bad", N_("Selektor {sel}: RSA mit {bits} Bit ist unsicher."), sel=sel, bits=bits)
        elif algo == "RSA" and bits < 2048:
            sec.add("warn", N_("Selektor {sel}: RSA mit {bits} Bit; empfohlen sind mindestens 2048 Bit."),
                    sel=sel, bits=bits)
        else:
            sec.add("ok", N_("Selektor {sel}: {algo} mit {bits} Bit."), sel=sel, algo=algo, bits=bits)
    return sec


# ---------------------------------------------------------------- MTA-STS, TLS-RPT, MX/DANE

def _is_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None or addr in _NAT64:
            return False
    return (addr.is_global and not addr.is_multicast and not addr.is_private
            and not addr.is_loopback and not addr.is_link_local and not addr.is_reserved)


def _public_host(host: str) -> bool:
    """True if every address of host is public (no internal targets for the policy fetch)."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    addrs = {ipaddress.ip_address(i[4][0]) for i in infos}
    return bool(addrs) and all(_is_public_ip(a) for a in addrs)


def fetch_sts_policy(domain: str) -> str:
    host = f"mta-sts.{domain}"
    if not _public_host(host):
        raise DnsError("not a public address")
    req = urllib.request.Request(f"https://{host}/.well-known/mta-sts.txt", headers={"User-Agent": "mailreports"})
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    with opener.open(req, timeout=TIMEOUT) as resp:
        return resp.read(65536).decode("utf-8", "replace")


def _mx_matches(host: str, pattern: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host.count(".") == pattern.count(".")
    return host == pattern


def check_mta_sts(domain: str, mx_hosts: list[str]) -> Section:
    sec = Section("mta_sts", N_("MTA-STS"))
    records = [t for t in txt(f"_mta-sts.{domain}") if _has_version(t, "v=stsv1")]
    if not records:
        sec.add("info", N_("Kein MTA-STS: Verschlüsselung bei der Zustellung wird nicht erzwungen."))
        return sec
    sec.record = records[0]
    try:
        policy = fetch_sts_policy(domain)
    except (OSError, DnsError, ssl.SSLError, ValueError) as exc:
        log.info("MTA-STS policy of %s: %s", domain, exc)
        sec.add("bad", N_("Die Richtlinie unter https://mta-sts.{domain}/.well-known/mta-sts.txt ist nicht abrufbar."),
                domain=domain)
        return sec
    fields: dict[str, list[str]] = {}
    for line in policy.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields.setdefault(k.strip().lower(), []).append(v.strip())
    mode = (fields.get("mode") or [""])[0].lower()
    if mode == "enforce":
        sec.add("ok", N_("Modus enforce: Zustellung nur über gültiges TLS."))
    elif mode == "testing":
        sec.add("warn", N_("Modus testing: Fehler werden nur gemeldet, nicht erzwungen."))
    else:
        sec.add("warn", N_("Modus {mode}: MTA-STS ist nicht aktiv."), mode=mode or "?")
    patterns = fields.get("mx", [])
    missing = [h for h in mx_hosts if h and not any(_mx_matches(h, p) for p in patterns)]
    if missing:
        sec.add("bad", N_("Diese MX-Server fehlen in der Richtlinie: {hosts}"), hosts=", ".join(missing))
    elif mx_hosts:
        sec.add("ok", N_("Alle MX-Server sind in der Richtlinie enthalten."))
    return sec


def check_tlsrpt(domain: str) -> Section:
    sec = Section("tlsrpt", N_("TLS-RPT"))
    records = [t for t in txt(f"_smtp._tls.{domain}") if _has_version(t, "v=tlsrptv1")]
    if not records:
        sec.add("warn", N_("Kein TLS-RPT-Eintrag: Es werden keine TLS-Berichte versendet."))
        return sec
    sec.record = records[0]
    rua = tags(records[0]).get("rua", "")
    if rua:
        sec.add("ok", N_("TLS-Berichte gehen an {rua}."), rua=rua)
    else:
        sec.add("bad", N_("Der Eintrag enthält kein rua=."))
    return sec


def check_mx(domain: str, mx_hosts: list[str]) -> Section:
    sec = Section("mx", N_("MX und DANE"))
    if mx_hosts == [""]:
        sec.record = "MX 0 ."
        sec.add("info", N_("Null-MX (RFC 7505): Die Domain empfängt ausdrücklich keine E-Mails."))
        return sec
    hosts = [h for h in mx_hosts if h]
    if not hosts:
        sec.add("warn", N_("Keine MX-Einträge: Die Domain empfängt keine E-Mails."))
        return sec
    sec.record = ", ".join(hosts)
    for host in hosts:
        if has_record(f"_25._tcp.{host}", "TLSA"):
            sec.add("ok", N_("{host}: TLSA-Eintrag vorhanden (DANE)."), host=host)
        else:
            sec.add("info", N_("{host}: kein TLSA-Eintrag (kein DANE)."), host=host)
    return sec


# ---------------------------------------------------------------- BIMI

def check_bimi(domain: str, dmarc: Section) -> Section:
    """Brand logo (default selector). The logo itself is not downloaded."""
    sec = Section("bimi", N_("BIMI"))
    records = [t for t in txt(f"default._bimi.{domain}") if _has_version(t, "v=bimi1")]
    if not records:
        sec.add("info", N_("Kein BIMI-Eintrag. Das ist optional: Mit BIMI zeigen unterstützende Postfächer das "
                           "Logo der Marke neben den E-Mails."))
        return sec
    if len(records) > 1:
        sec.add("bad", N_("Mehrere BIMI-Einträge gefunden; empfangende Server ignorieren dann alle."))
    sec.record = records[0]
    t = tags(records[0])
    logo, cert = t.get("l", ""), t.get("a", "")
    if not logo and not cert:
        sec.add("info", N_("Leerer Eintrag: Die Domain zeigt ausdrücklich kein Logo."))
        return sec
    if not logo:
        sec.add("bad", N_("Die Adresse des Logos (l=) fehlt."))
    elif not logo.lower().startswith("https://"):
        sec.add("bad", N_("Das Logo muss über HTTPS abrufbar sein (l=https://…)."))
    elif not logo.lower().split("?")[0].endswith(".svg"):
        sec.add("warn", N_("Das Logo muss ein SVG-Bild im Format SVG Tiny PS sein."))
    else:
        sec.add("ok", N_("Logo: {url}"), url=logo)
    if cert:
        if cert.lower().startswith("https://"):
            sec.add("ok", N_("Zertifikat für das Logo angegeben (a=)."))
        else:
            sec.add("bad", N_("Das Zertifikat muss über HTTPS abrufbar sein (a=https://…)."))
    else:
        sec.add("info", N_("Kein Zertifikat (a=): Viele große Postfachanbieter zeigen das Logo nur mit einem "
                           "Markenzertifikat (VMC oder CMC)."))
    policy = tags(dmarc.record).get("p", "").lower() if dmarc.record else ""
    pct = tags(dmarc.record).get("pct", "100") if dmarc.record else "100"
    if policy not in ("quarantine", "reject") or pct != "100":
        sec.add("warn", N_("BIMI wirkt nur mit der DMARC-Richtlinie p=quarantine oder p=reject für alle E-Mails "
                           "(pct=100)."))
    return sec


# ---------------------------------------------------------------- all together

_cache: dict[tuple, tuple[float, list[Section]]] = {}
_lock = threading.Lock()


def check_domain(domain: str, selectors: list[str], mailbox: str, refresh: bool = False) -> list[Section]:
    key = (domain, tuple(selectors), mailbox)
    with _lock:
        hit = _cache.get(key)
        if hit and not refresh and hit[0] > time.time():
            return hit[1]
    sections: list[Section] = []
    failed = False
    try:
        mx_hosts = mx(domain)
        dmarc = check_dmarc(domain, mailbox)
        sections = [dmarc, check_spf(domain), check_dkim(domain, selectors),
                    check_mx(domain, mx_hosts), check_mta_sts(domain, mx_hosts), check_tlsrpt(domain),
                    check_bimi(domain, dmarc)]
    except DnsError as exc:
        failed = True
        err = Section("error", N_("DNS"))
        err.add("bad", N_("Die DNS-Abfrage ist fehlgeschlagen: {error}"), error=str(exc)[:200])
        sections.append(err)
    if not failed:
        now = time.time()
        with _lock:
            if len(_cache) >= MAX_CACHE:
                expired = [k for k, (exp, _) in _cache.items() if exp <= now]
                for k in expired:
                    _cache.pop(k, None)
                while len(_cache) >= MAX_CACHE:
                    _cache.pop(next(iter(_cache)))
            _cache[key] = (now + CACHE_SECONDS, sections)
    return sections
