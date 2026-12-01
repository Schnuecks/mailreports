# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for security, parsing, DNS, concurrency, and RBAC hardening."""
import ipaddress
import json
import re
import time
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from mailreports import (
    accounts,
    advice,
    dnscheck,
    enrich,
    fetch,
    notify,
    notifyconfig,
    oidc,
    parsing,
    queries,
    secretbox,
    web,
)
from mailreports.ingest import ingest_payload
from mailreports.main import _prom_escape, _safe_name, create_app
from mailreports.service import Service
from mailreports.sources import Source, classify
from tests.conftest import DMARC_XML, REPORT_BEGIN, REPORT_END, TLS_JSON, make_settings

# ---------------------------------------------------------------- parsing & ingestion

def test_dmarc_rejects_bad_domain_timestamps_counts_and_ip():
    bad_domain = DMARC_XML.replace(b"<domain>example.org</domain>", b'<domain>x",a="1\n.example.org</domain>')
    with pytest.raises(parsing.ReportError):
        parsing.parse_dmarc(bad_domain)

    future = DMARC_XML.replace(str(REPORT_END).encode(), b"99999999999999")
    with pytest.raises(parsing.ReportError):
        parsing.parse_dmarc(future)

    neg_count = DMARC_XML.replace(b"<count>12</count>", b"<count>-5</count>")
    with pytest.raises(parsing.ReportError):
        parsing.parse_dmarc(neg_count)

    bad_ip = DMARC_XML.replace(b"<source_ip>192.0.2.10</source_ip>", b"<source_ip>not-an-ip</source_ip>")
    with pytest.raises(parsing.ReportError):
        parsing.parse_dmarc(bad_ip)


def test_tls_rejects_malformed_types_and_null_byte_ip():
    bad_range = json.loads(TLS_JSON)
    bad_range["date-range"] = []
    with pytest.raises(parsing.ReportError):
        parsing.parse_tls(json.dumps(bad_range).encode())

    neg = json.loads(TLS_JSON)
    neg["policies"][0]["summary"]["total-failure-session-count"] = -1
    with pytest.raises(parsing.ReportError):
        parsing.parse_tls(json.dumps(neg).encode())

    null_ip = json.loads(TLS_JSON)
    null_ip["policies"][0]["failure-details"][0]["sending-mta-ip"] = "198.51.100.1\u0000"
    rep = parsing.parse_tls(json.dumps(null_ip).encode())
    assert rep.policies[0].failures[0].sending_mta_ip == ""
    assert enrich.reverse_dns("198.51.100.1\x00") == (None, False)


def test_uncompressed_payload_consumes_budget():
    budget = parsing.Budget(limit=100)
    with pytest.raises(parsing.ReportError):
        parsing.unpack(parsing.Payload("big.xml", b"<" + b"a" * 150), budget=budget)


def test_tls_multi_policy_filters_foreign_domains(service):
    doc = json.loads(TLS_JSON)
    foreign = json.loads(json.dumps(doc["policies"][0]))
    foreign["policy"]["policy-domain"] = "foreign.example"
    doc["policies"].append(foreign)
    out = ingest_payload(service.db, parsing.Payload("t.json", json.dumps(doc).encode()), domains=["example.org"])
    assert len(out.new_tls) == 1
    assert queries.all_domains(service.db) == ["example.org"]


# ---------------------------------------------------------------- sources classification

def test_sources_require_confirmed_ptr_and_aligned_dkim():
    ptr_src = [Source("Own", "own", ptr=["mail.example.org"])]
    rec = {
        "source_ip": "203.0.113.99", "count": 1, "disposition": "none",
        "dkim_eval": "fail", "spf_eval": "fail", "dmarc_pass": 0,
        "header_from": "example.org", "envelope_from": "example.org",
        "reasons": "[]", "dkim": "[]", "spf": "[]",
    }
    unconfirmed = {"ptr": "mail.example.org", "ptr_confirmed": 0, "asn": None}
    confirmed = {"ptr": "mail.example.org", "ptr_confirmed": 1, "asn": None}
    assert classify(ptr_src, rec, unconfirmed).kind == "unknown"
    assert classify(ptr_src, rec, confirmed).kind == "own"

    dkim_src = [Source("Newsletter", "relay", dkim_selectors=["S1"])]
    spoof = {**rec, "dkim": json.dumps([{"domain": "evil.example", "selector": "s1", "result": "pass"}])}
    legit = {**rec, "dkim": json.dumps([{"domain": "example.org", "selector": "s1", "result": "pass"}])}
    assert classify(dkim_src, spoof, None).kind == "unknown"
    assert classify(dkim_src, legit, None).kind == "relay"


# ---------------------------------------------------------------- DNS & notifications

def test_dnscheck_blocks_redirects_bad_selectors_and_spf_loops(monkeypatch):
    with pytest.raises(dnscheck.DnsError):
        dnscheck._NoRedirect().http_error_302(None, None, 302, "Found", {})
    assert not dnscheck._is_public_ip(ipaddress.ip_address("224.0.0.1"))
    assert not dnscheck._is_public_ip(ipaddress.ip_address("64:ff9b::127.0.0.1"))

    # Malformed selector is ignored instead of raising dns.name.EmptyLabel
    called = []
    monkeypatch.setattr(dnscheck, "txt", lambda name: called.append(name) or [])
    sec = dnscheck.check_dkim("example.org", ["bad..sel", "good1"])
    assert called == ["good1._domainkey.example.org"] and sec.key == "dkim"

    # SPF loop exceeds limit; diamond include is counted twice
    zone = {
        "loop.example": ["v=spf1 include:loop2.example -all"],
        "loop2.example": ["v=spf1 include:loop.example -all"],
        "diamond.example": ["v=spf1 include:a.example include:b.example -all"],
        "a.example": ["v=spf1 include:shared.example"],
        "b.example": ["v=spf1 include:shared.example"],
        "shared.example": ["v=spf1 a mx a:1.example a:2.example"],
    }
    monkeypatch.setattr(dnscheck, "txt", lambda name: zone.get(name, []))
    assert dnscheck.check_spf("loop.example").level == "bad"
    assert dnscheck.check_spf("diamond.example").level == "bad"


def test_notify_blocks_redirects_and_invalid_ntfy_url(tmp_path):
    with pytest.raises(RuntimeError, match="redirect"):
        notify._NoRedirect().http_error_302(None, None, 302, "Found", {})
    svc = Service(make_settings(tmp_path))
    with pytest.raises(notifyconfig.Invalid):
        notifyconfig.save(svc.db, svc.settings, {"ntfy_url": "https://ntfy.sh"}, set())


def test_fetch_describe_error_masks_quoted_passwords():
    err = 'IMAP: LOGIN "my user" "my \\"secret\\" pass" failed'
    masked = fetch.describe_error(err)
    assert "secret" not in masked and "pass" not in masked and "***" in masked
    # Unclosed quote with many escapes must finish linearly without backtracking
    pathological = 'LOGIN "a" "' + "\\!" * 2000
    assert fetch.describe_error(pathological).startswith('LOGIN "a" ')


# ---------------------------------------------------------------- auth, cookies & OIDC

def test_2fa_start_blocked_when_enabled_and_code_rate_limited(tmp_path):
    svc = Service(make_settings(tmp_path, auth_disabled=False, admin_password="admin-password-123"))
    with svc.db.connect() as con:
        accounts.create_user(con, "reader", "reader-password-456")
    client = TestClient(create_app(svc), headers={"accept-language": "de"})

    client.post("/login", data={"username": "reader", "password": "reader-password-456"})
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/account").text).group(1)
    page = client.post("/account/2fa/start", data={"csrf": csrf}).text
    secret = re.search(r"<code>([A-Z2-7 ]+)</code>", page).group(1).replace(" ", "")
    from mailreports import totp
    code = totp._code(secret, int(time.time() // 30))
    assert client.post("/account/2fa/confirm", data={"csrf": csrf, "code": code}).status_code == 200

    # Calling /account/2fa/start while TOTP is enabled must be refused (403)
    assert client.post("/account/2fa/start", data={"csrf": csrf}).status_code == 403
    with svc.db.connect() as con:
        assert con.execute("SELECT totp_enabled FROM users WHERE username = 'reader'").fetchone()[0] == 1

    # New pending login invalidates older pending tokens and /login/code enforces rate limit
    client.post("/logout", data={"csrf": csrf})
    r1 = client.post("/login", data={"username": "reader", "password": "reader-password-456"})
    p1 = re.search(r'name="pending" value="([^"]+)"', r1.text).group(1)
    r2 = client.post("/login", data={"username": "reader", "password": "reader-password-456"})
    p2 = re.search(r'name="pending" value="([^"]+)"', r2.text).group(1)
    assert client.post("/login/code", data={"pending": p1, "code": "111111"}).status_code == 401
    # Known IP allows up to 10 attempts across fresh pending logins before 429
    for _ in range(2):
        r_p = client.post("/login", data={"username": "reader", "password": "reader-password-456"})
        tok = re.search(r'name="pending" value="([^"]+)"', r_p.text).group(1)
        for _ in range(5):
            client.post("/login/code", data={"pending": tok, "code": "111111"})
    assert client.post("/login/code", data={"pending": p2, "code": "111111"}).status_code == 429
    assert client.post("/login", data={"username": "reader", "password": "reader-password-456"}).status_code == 429


def test_logout_deletes_host_cookie_with_secure_flag(tmp_path):
    svc = Service(make_settings(tmp_path, auth_disabled=False, admin_password="admin-password-123",
                                public_url="https://dmarc.example.org"))
    client = TestClient(create_app(svc), base_url="https://dmarc.example.org", headers={"accept-language": "de"})
    r = client.post("/login", data={"username": "admin", "password": "admin-password-123"}, follow_redirects=False)
    assert "__Host-mailreports_session=" in r.headers["set-cookie"]
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/account").text).group(1)
    out = client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    sc = out.headers["set-cookie"].lower()
    assert "__host-mailreports_session=" in sc and "secure" in sc


def test_multiple_xff_headers_and_oidc_empty_admin_group(tmp_path):
    class MultiHeaders:
        def getlist(self, name):
            return ["198.51.100.99", "203.0.113.7"] if name == "x-forwarded-for" else []

        def get(self, name, default=""):
            return "198.51.100.99" if name == "x-forwarded-for" else default

    settings = SimpleNamespace(trusted_proxies=[ipaddress.ip_network("172.20.1.1/32")])
    app = SimpleNamespace(state=SimpleNamespace(svc=SimpleNamespace(settings=settings)))
    req = SimpleNamespace(client=SimpleNamespace(host="172.20.1.1"), app=app, headers=MultiHeaders())
    assert web.client_ip(req) == "203.0.113.7"

    # Empty oidc_admin_group must not let an empty group entry bypass oidc_allowed_group
    svc = Service(make_settings(tmp_path, auth_disabled=False, oidc_allowed_group="readers", oidc_admin_group=""))
    who = oidc.Person(sub="s1", username="bob", email="b@example.org", email_verified=True, name="Bob", groups=("",))
    with svc.db.connect() as con, pytest.raises(oidc.OidcError):
        oidc.user_for(con, svc.settings, who)


# ---------------------------------------------------------------- RBAC, queries, metrics & secretbox

def test_readonly_user_status_and_dns_refresh_restricted(tmp_path, monkeypatch):
    svc = Service(make_settings(tmp_path, auth_disabled=False, admin_password="admin-password-123",
                                imap_host="imap.secret.internal", imap_user="dmarc@example.org"))
    with svc.db.connect() as con:
        accounts.create_user(con, "reader", "reader-password-456")
    ingest_payload(svc.db, parsing.Payload("a.xml", DMARC_XML))
    svc.db.log_mail("<1>", "Private Subject", "sender@example.org", "new", "")
    svc.db.set_meta("last_fetch_error", "IMAP: internal error detail")

    seen_refresh = []
    monkeypatch.setattr(dnscheck, "check_domain",
                        lambda d, s, m, refresh=False: seen_refresh.append((refresh, m)) or [])

    client = TestClient(create_app(svc), headers={"accept-language": "de"})
    client.post("/login", data={"username": "reader", "password": "reader-password-456"})
    status_html = client.get("/status").text
    assert "imap.secret.internal" not in status_html
    assert "Private Subject" not in status_html
    assert "internal error detail" not in status_html
    assert client.get("/domain/example.org/dns?refresh=1").status_code == 200
    assert seen_refresh == [(False, "")]


def test_metrics_escape_safe_name_page_clamp_and_search_wildcards(service):
    assert _prom_escape('a"b\nc\\d') == 'a\\"b\\nc\\\\d'
    assert _safe_name("Яндекс!example.org.xml").isascii()
    ingest_payload(service.db, parsing.Payload("a.xml", DMARC_XML))
    assert queries.search(service.db, "%%") == {"ips": [], "reports": [], "tls": []}
    with TestClient(create_app(service)) as c:
        assert c.get("/reports?page=99999999999999999999").status_code == 200
        r = c.get("/reports/1/raw")
        assert r.status_code == 200 and r.headers["x-content-type-options"] == "nosniff"


def test_advice_warns_on_reject_with_blockers_and_migrate_notify(tmp_path):
    svc = Service(make_settings(tmp_path))
    now = int(time.time())
    for day in range(15):
        end = now - day * 86400
        xml = DMARC_XML.replace(b"<report_id>1234567890</report_id>", f"<report_id>r-{day}</report_id>".encode())
        xml = xml.replace(str(REPORT_BEGIN).encode(), str(end - 86399).encode())
        xml = xml.replace(str(REPORT_END).encode(), str(end).encode())
        xml = xml.replace(b"<dkim>pass</dkim><spf>pass</spf>", b"<dkim>fail</dkim><spf>fail</spf>")
        ingest_payload(svc.db, parsing.Payload(f"{day}.xml", xml))
    adv = advice.policy_advice(svc.db, svc.sources, "example.org", {"p": "reject", "pct": "100"}, ZoneInfo("UTC"))
    assert adv.level == "warn" and adv.points

    # Plain notify secret gets encrypted on startup once SECRET_KEY is added
    notifyconfig.save(svc.db, svc.settings, {"pushover_token": "plain-tok"}, set())
    assert "plain-tok" in svc.db.get_meta("notify_settings")
    svc2 = Service(make_settings(tmp_path, secret_key="k" * 32))
    assert "plain-tok" not in svc2.db.get_meta("notify_settings")
    assert notifyconfig.load(svc2.db, "k" * 32).values["pushover_token"] == "plain-tok"
    assert secretbox.PREFIX in svc2.db.get_meta("notify_settings")
