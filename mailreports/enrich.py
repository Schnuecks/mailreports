# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Schnuecks
"""Reverse DNS and GeoIP data for sending IPs (cached in ip_info, refreshed monthly)."""
from __future__ import annotations

import ipaddress
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

import dns.exception
import dns.resolver
import dns.reversename

from .config import Settings
from .db import Database

log = logging.getLogger(__name__)

DNS_TIMEOUT = 4
_COUNTRY_LANGS = ("de", "en", "fr", "es", "it", "nl")


class GeoIP:
    def __init__(self, settings: Settings):
        self.city = self.country = self.asn = None
        try:
            import maxminddb
        except ImportError:  # pragma: no cover - dependency is in requirements.txt
            return
        targets = [("city", settings.geoip_city_db), ("asn", settings.geoip_asn_db)]
        if not settings.geoip_city_db:
            targets.append(("country", settings.geoip_country_db))
        for attr, path in targets:
            if not path:
                continue
            try:
                setattr(self, attr, maxminddb.open_database(path))
                log.info("GeoIP database %s loaded", path)
            except (OSError, ValueError) as exc:
                log.warning("GeoIP database %s not usable: %s", path, exc)

    def close(self) -> None:
        for attr in ("city", "country", "asn"):
            reader = getattr(self, attr, None)
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
                setattr(self, attr, None)

    @property
    def available(self) -> bool:
        return bool(self.city or self.country)

    def lookup(self, ip: str) -> dict:
        out: dict = {}
        try:
            rec = (self.city or self.country).get(ip) if (self.city or self.country) else None
        except (ValueError, RuntimeError):
            rec = None
        if rec:
            country = rec.get("country") or rec.get("registered_country") or {}
            out["country"] = country.get("iso_code")
            names = country.get("names") or {}
            out["country_names"] = {k: v for k, v in names.items() if k in _COUNTRY_LANGS}
            city = (rec.get("city") or {}).get("names", {}).get("en")
            if city:
                out["city"] = city
        if self.asn:
            try:
                asn = self.asn.get(ip)
            except (ValueError, RuntimeError):
                asn = None
            if asn:
                out["asn"] = asn.get("autonomous_system_number")
                out["as_org"] = asn.get("autonomous_system_organization")
        return out


def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = DNS_TIMEOUT
    return r


def reverse_dns(ip: str) -> tuple[str | None, bool]:
    """PTR name and whether it resolves back to the same IP (forward-confirmed)."""
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None, False
    res = _resolver()
    try:
        ptr_ans = res.resolve(dns.reversename.from_address(str(addr)), "PTR")
        name = str(ptr_ans[0]).rstrip(".").lower()
    except (dns.exception.DNSException, IndexError, ValueError):
        return None, False
    rtype = "AAAA" if addr.version == 6 else "A"
    try:
        fwd = res.resolve(name, rtype)
        addrs = {ipaddress.ip_address(str(r)) for r in fwd}
    except (dns.exception.DNSException, ValueError):
        return name, False
    return name, addr in addrs


def enrich(db: Database, settings: Settings, geo: GeoIP, ips: list[str] | None = None) -> int:
    """Look up all IPs without (current) data. Returns the number of updated IPs."""
    todo = ips if ips is not None else db.ips_without_info(limit=100)
    if not todo:
        return 0
    ptrs: dict[str, tuple[str | None, bool]] = {}
    timed_out: set[str] = set()
    if settings.dns_lookups:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {ip: pool.submit(reverse_dns, ip) for ip in todo}
            for ip, fut in futures.items():
                try:
                    ptrs[ip] = fut.result(timeout=DNS_TIMEOUT + 1)
                except FutureTimeout:
                    ptrs[ip] = (None, False)
                    timed_out.add(ip)
                except Exception:
                    log.debug("reverse DNS lookup failed for %r", ip, exc_info=True)
                    ptrs[ip] = (None, False)
    now = int(time.time())
    retry_ts = now - 29 * 86400   # retry timed-out lookups after 1 day instead of 30
    batch = []
    for ip in todo:
        info = geo.lookup(ip)
        ptr, confirmed = ptrs.get(ip, (None, False))
        info["ptr"] = ptr
        info["ptr_confirmed"] = int(confirmed)
        batch.append((ip, info, retry_ts if ip in timed_out else now))
    db.save_ip_info_many(batch)
    log.info("IP data updated for %d addresses", len(todo))
    return len(todo)
