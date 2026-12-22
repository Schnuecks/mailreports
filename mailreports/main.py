# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Schnuecks
"""Web app: pages, access check, background fetch."""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import logging
import math
import re
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

from . import (
    __version__,
    accounts,
    advice,
    config,
    dnscheck,
    dnswatch,
    i18n,
    notify,
    notifyconfig,
    queries,
    routes_auth,
    web,
)
from . import sources as known
from .explain import explain_record
from .ingest import Outcome, ingest_payload
from .parsing import Budget, Payload
from .service import Service
from .sources import classify, classify_ip

logging.basicConfig(level=config.env("LOG_LEVEL", "INFO").upper(),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("mailreports")

_SECRET_PARAMS = re.compile(r"([?&](?:code|state|token)=)[^&\s]*")


class _MaskSecrets(logging.Filter):
    """Keeps authorization codes and state values of single sign-on out of the access log."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(_SECRET_PARAMS.sub(lambda m: m.group(1) + "***", a) if isinstance(a, str) else a
                                for a in record.args)
        return True


logging.getLogger("uvicorn.access").addFilter(_MaskSecrets())

MAX_UPLOAD = 20 * 1024 * 1024
_UPLOADED_RE = re.compile(r"^\d+-\d+-\d+-\d+$")


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.!@-]", "_", name)[:150]


def _prom_escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _iso(ts) -> str:
    try:
        return datetime.fromtimestamp(int(ts or 0), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _csv_cell(value):
    """Report data is untrusted: keep spreadsheet programs from running it as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.lstrip(" ")[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") else value
# Reachable without a session (built-in accounts)
PUBLIC_PATHS = ("/static/", "/login", "/setup", "/oidc/callback", "/lang/",
                "/favicon.ico", "/apple-touch-icon.png", "/manifest.webmanifest")
# Only for admins
ADMIN_PATHS = ("/users", "/sign-ins", "/fetch", "/upload", "/settings", "/known-sources")


def _origin(url: str) -> str:
    """scheme://host[:port] of an HTTPS address (or http on localhost), else empty."""
    parts = urlsplit(url or "")
    local = parts.hostname in ("localhost", "127.0.0.1")
    if parts.netloc and (parts.scheme == "https" or (parts.scheme == "http" and local)):
        return f"{parts.scheme}://{parts.netloc}".lower()
    return ""


def content_security_policy(logo_url: str, form_targets: list[str] | tuple = ()) -> str:
    """Strict policy. Images from elsewhere only from the origin of an external LOGO_URL.
    Forms only to this page and to the sign-in pages in form_targets (AUTH_PORTAL_URL, the
    single sign-on provider): when the proxy's session has expired, it redirects a form such
    as "Sign out" there, and without the address the browser silently blocks the submit."""
    img = "'self' data:"
    logo = _origin(logo_url)
    if logo.startswith("https://"):
        img += f" {logo}"
    forms = ["'self'"]
    for url in form_targets:
        origin = _origin(url)
        if origin and origin not in forms:
            forms.append(origin)
    return ("default-src 'self'; "
            f"img-src {img}; style-src 'self'; script-src 'self'; "
            "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
            f"form-action {' '.join(forms)}")


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    # credentialless instead of require-corp: an external LOGO_URL without CORP header still loads
    "Cross-Origin-Embedder-Policy": "credentialless",
}


def create_app(service: Service | None = None) -> FastAPI:
    svc = service or Service()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        svc.start()
        yield
        svc.stop()

    app = FastAPI(title="mailreports", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.svc = svc
    web.setup(svc)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    settings = svc.settings
    csp = content_security_policy(settings.logo_url, [*settings.auth_portal_urls, settings.oidc_issuer])
    headers = {**SECURITY_HEADERS, "Content-Security-Policy": csp}

    # ------------------------------------------------------------ access and language

    def _with_headers(response: Response) -> Response:
        for name, value in headers.items():
            response.headers.setdefault(name, value)
        return response

    def _resolve_auth(cookie_val: str):
        with svc.db.connect() as con:
            acc = accounts.resolve_session(con, cookie_val)
            no_users = acc is None and not accounts.has_users(con)
        return acc, no_users

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if path == "/healthz" or (path in ("/metrics", "/api/metrics") and _metrics_allowed(request)):
            return _with_headers(await call_next(request))
        if settings.trusted_proxies:
            try:
                addr = ipaddress.ip_address(web.peer_ip(request))
            except ValueError:
                addr = None
            if addr is None or not any(addr in net for net in settings.trusted_proxies):
                return _with_headers(PlainTextResponse("Forbidden", status_code=403))
        i18n.set_language(i18n.pick_language(request.cookies.get("lang"), settings.default_language,
                                             request.headers.get("accept-language")))
        request.state.user, request.state.account, request.state.is_admin = "", None, False
        if request.method == "POST" and not same_origin(request):
            return _with_headers(PlainTextResponse("Forbidden: cross-site request", status_code=403))
        if settings.auth_header:
            user = request.headers.get(settings.auth_header, "").strip()
            if not user:
                return _with_headers(PlainTextResponse("Unauthorized: no login information from the proxy",
                                                       status_code=401))
            if settings.allowed_groups:
                groups = {g.strip() for g in request.headers.get("Remote-Groups", "").split(",")}
                if not groups & set(settings.allowed_groups):
                    return _with_headers(PlainTextResponse("Forbidden: not in an allowed group", status_code=403))
            request.state.user = request.headers.get("Remote-Name", "").strip() or user
            request.state.is_admin = True
        elif settings.auth_disabled:
            request.state.is_admin = True
        else:
            acc, no_users = await asyncio.to_thread(
                _resolve_auth, request.cookies.get(web.session_cookie(request, settings), ""))
            if acc is not None:
                request.state.account = acc
                request.state.user = acc["display_name"] or acc["username"]
                request.state.is_admin = bool(acc["is_admin"])
            elif not path.startswith(PUBLIC_PATHS):
                if no_users:
                    return _with_headers(RedirectResponse("/setup", status_code=303))
                if request.method == "GET":
                    target = path + (f"?{request.url.query}" if request.url.query else "")
                    return _with_headers(RedirectResponse(f"/login?next={quote(target)}", status_code=303))
                return _with_headers(PlainTextResponse("Unauthorized", status_code=401))
        if path.startswith(ADMIN_PATHS) and not request.state.is_admin:
            return _with_headers(web.render(request, "error.html", status=403,
                                            message=i18n._("Für diese Seite fehlt die Berechtigung.")))
        return _with_headers(await call_next(request))

    def same_origin(request: Request) -> bool:
        """Form posts only from our own pages (Sec-Fetch-Site, otherwise Origin or Referer against Host)."""
        site = request.headers.get("sec-fetch-site")
        if site:
            return site in ("same-origin", "none")
        host = request.headers.get("host", "").lower()
        origin = request.headers.get("origin")
        if origin:
            return urlsplit(origin).netloc.lower() == host
        referer = request.headers.get("referer")
        if referer:
            return urlsplit(referer).netloc.lower() == host
        return True

    days_of, page_of, render = web.days_of, web.page_of, web.render

    def explained(records, report_rows: dict):
        """Records with classification and plain-language explanation."""
        info = svc.db.ip_info(sorted({r["source_ip"] for r in records}))
        out = []
        for r in records:
            inf = info.get(r["source_ip"])
            verdict = classify(svc.sources, r, inf)
            rep = report_rows[r["report_id"]]
            out.append({"r": r, "info": inf, "verdict": verdict, "report": rep,
                        "ex": explain_record(r, verdict, inf, rep)})
        return out

    # ------------------------------------------------------------ pages

    def _metrics_allowed(request: Request) -> bool:
        if not settings.metrics_token:
            return False
        auth = request.headers.get("authorization", "")
        given = auth[7:] if auth.lower().startswith("bearer ") else request.query_params.get("token", "")
        return bool(given) and secrets.compare_digest(given, settings.metrics_token)

    @app.get("/api/metrics")
    def metrics_json():
        return queries.metrics(svc.db, svc.sources, svc.tz, settings.domains or None)

    @app.get("/metrics")
    def metrics_prometheus():
        data = queries.metrics(svc.db, svc.sources, svc.tz, settings.domains or None)
        lines = []
        names = {"messages": "Emails reported", "failed": "Emails that failed DMARC",
                 "pass_rate": "Share of emails that passed DMARC in percent",
                 "tls_failure": "Failed TLS sessions", "tls_success": "Successful TLS sessions",
                 "unknown_sources": "Sending IPs not in sources.toml"}
        for key, help_text in names.items():
            lines += [f"# HELP mailreports_{key} {help_text}", f"# TYPE mailreports_{key} gauge"]
            for domain, windows in data["domains"].items():
                escaped = _prom_escape(domain)
                for window, values in windows.items():
                    if values.get(key) is not None:
                        lines.append(f'mailreports_{key}{{domain="{escaped}",window="{window}"}} {values[key]}')
        lines += ["# HELP mailreports_reports Stored reports", "# TYPE mailreports_reports gauge",
                  f'mailreports_reports{{kind="dmarc"}} {data["reports"]["dmarc"]}',
                  f'mailreports_reports{{kind="tls"}} {data["reports"]["tls"]}',
                  "# HELP mailreports_last_fetch_timestamp_seconds Time of the last fetch",
                  "# TYPE mailreports_last_fetch_timestamp_seconds gauge",
                  f"mailreports_last_fetch_timestamp_seconds {data['last_fetch'] or 0}",
                  "# HELP mailreports_last_fetch_ok 1 if the last fetch succeeded",
                  "# TYPE mailreports_last_fetch_ok gauge",
                  f"mailreports_last_fetch_ok {int(data['last_fetch_ok'])}"]
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    @app.get("/healthz")
    def healthz():
        try:
            svc.db.get_meta("schema")
        except Exception:  # pragma: no cover
            log.exception("health check: database not readable")
            return JSONResponse({"status": "error", "detail": "database not readable"}, status_code=503)
        return {"status": "ok", "version": __version__}

    icons = Path(__file__).parent / "static" / "icons"

    @app.get("/favicon.ico")
    def favicon():
        return FileResponse(icons / f"{settings.theme}.ico", media_type="image/x-icon")

    @app.get("/apple-touch-icon.png")
    def apple_touch_icon():
        return FileResponse(icons / f"{settings.theme}-180.png", media_type="image/png")

    @app.get("/manifest.webmanifest")
    def manifest():
        name = settings.app_title or "mailreports"
        background = "#f3f5e6" if settings.theme == "olive" else "#eef2f8"
        return JSONResponse({
            "name": name, "short_name": name, "id": "/", "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": background, "theme_color": background,
            "icons": [{"src": f"/static/icons/{settings.theme}-{size}.png", "sizes": f"{size}x{size}",
                       "type": "image/png", "purpose": purpose}
                      for size in (192, 512) for purpose in ("any", "maskable")],
        }, media_type="application/manifest+json")

    @app.get("/")
    def overview(request: Request):
        days = days_of(request)
        only = settings.domains or None
        summaries = queries.domain_summaries(svc.db, days, svc.tz, only)
        problems = []
        found = queries.problems(svc.db, days, only)
        info = svc.db.ip_info(sorted({p.record["source_ip"] for p in found}))
        for p in found:
            inf = info.get(p.record["source_ip"])
            verdict = classify(svc.sources, p.record, inf)
            problems.append({"p": p, "ex": explain_record(p.record, verdict, inf, p.report)})
        return render(request, "overview.html", summaries=summaries, problems=problems,
                      counts=queries.counts(svc.db), last_fetch=svc.db.get_meta("last_fetch"),
                      fetch_error=svc.db.get_meta("last_fetch_error") if web.is_admin(request) else "",
                      imap=settings.imap_enabled)

    @app.get("/domain/{domain}")
    def domain_page(request: Request, domain: str):
        days = days_of(request)
        domain = domain.lower()
        summaries = queries.domain_summaries(svc.db, days, svc.tz, only=[domain])
        if not summaries and domain not in queries.all_domains(svc.db):
            raise HTTPException(404)
        summary = summaries[0] if summaries else queries.DomainSummary(domain)
        sources = queries.sources_for(svc.db, svc.sources, days, domain, limit=25)
        tls = [t for t in queries.tls_overview(svc.db, days) if t["policy_domain"] == domain]
        reports, total = queries.list_reports(svc.db, days, domain=domain)
        current = {"p": summary.policy, "sp": summary.sp, "pct": summary.pct, "adkim": summary.adkim,
                   "aspf": summary.aspf}
        recommendation = advice.policy_advice(svc.db, svc.sources, domain, current, svc.tz) if summary.policy else None
        return render(request, "domain.html", s=summary, sources=sources, tls=tls,
                      reports=reports[:10], total=total, advice=recommendation)

    @app.get("/domain/{domain}/dns")
    def dns_page(request: Request, domain: str):
        domain = domain.lower()
        if domain not in queries.all_domains(svc.db):
            raise HTTPException(404)
        admin = web.is_admin(request)
        mailbox = settings.imap_user if (admin and "@" in settings.imap_user) else ""
        refresh = request.query_params.get("refresh") == "1" and admin
        sections = dnscheck.check_domain(domain, queries.selectors_of(svc.db, domain), mailbox, refresh=refresh)
        return render(request, "dns.html", domain=domain, sections=sections,
                      changes=dnswatch.recent(svc.db, domain), watch=svc.notify_settings().dns_watch == "on",
                      last_watch=svc.db.get_meta("last_dns_watch"), describe=dnswatch.describe)

    @app.get("/reports")
    def reports_page(request: Request):
        days = days_of(request)
        page = page_of(request)
        domain = request.query_params.get("domain", "")
        org = request.query_params.get("org", "")
        failed = request.query_params.get("failed") == "1"
        rows, total = queries.list_reports(svc.db, days, domain, org, failed, page)
        return render(request, "reports.html", rows=rows, total=total, page=page,
                      pages=max(1, math.ceil(total / queries.PAGE_SIZE)), domain=domain, org=org,
                      failed=failed, domains=queries.all_domains(svc.db), orgs=queries.organisations(svc.db))

    @app.get("/reports/{report_id}")
    def report_page(request: Request, report_id: int):
        rep, records = queries.report_detail(svc.db, report_id)
        if not rep:
            raise HTTPException(404)
        items = explained(records, {rep["id"]: rep})
        total = sum(r["count"] for r in records)
        passed = sum(r["count"] for r in records if r["dmarc_pass"])
        return render(request, "report.html", rep=rep, items=items, total=total, passed=passed,
                      has_raw=svc.db.has_raw("dmarc", report_id))

    @app.get("/sources/{ip}")
    def source_page(request: Request, ip: str):
        days = days_of(request)
        rows = queries.sources_for(svc.db, svc.sources, days, ip=ip)
        records = queries.records_of_ip(svc.db, ip, days)
        if not rows and not records:
            with svc.db.connect() as con:
                known = con.execute("SELECT 1 FROM dmarc_records WHERE source_ip = ? LIMIT 1", (ip,)).fetchone()
            if not known:
                raise HTTPException(404)
        info = svc.db.ip_info([ip]).get(ip)
        items = []
        for r in records:
            verdict = classify(svc.sources, r, info)
            report = {"id": r["rep_id"], "domain": r["domain"], "adkim": r["adkim"], "aspf": r["aspf"]}
            items.append({"r": r, "verdict": verdict, "ex": explain_record(r, verdict, info, report)})
        row = rows[0] if rows else None
        if row is None:
            matched = classify_ip(svc.sources, ip, info)
            if matched:
                row = queries.SourceRow(ip, info, source=matched)
                row.kinds[matched.kind] = 1
        return render(request, "source.html", ip=ip, row=row, info=info, items=items,
                      daily=queries.daily_of_ip(svc.db, ip, days, svc.tz),
                      saved=request.query_params.get("saved") == "1")

    @app.get("/search")
    def search_page(request: Request):
        q = request.query_params.get("q", "")[:100]
        return render(request, "search.html", q=q, results=queries.search(svc.db, q))

    @app.get("/reports/{report_id}/raw")
    def report_raw(report_id: int):
        rep = queries.report_header(svc.db, report_id)
        data = svc.db.raw_report("dmarc", report_id) if rep else None
        if data is None:
            raise HTTPException(404)
        name = f"{rep['org_name']}!{rep['domain']}!{rep['date_begin']}!{rep['date_end']}.xml"
        return Response(data, media_type="application/xml",
                        headers={"Content-Disposition": f'attachment; filename="{_safe_name(name)}"'})

    @app.get("/tls/{report_id}/raw")
    def tls_raw(report_id: int):
        rep = queries.tls_header(svc.db, report_id)
        data = svc.db.raw_report("tls", report_id) if rep else None
        if data is None:
            raise HTTPException(404)
        name = f"{rep['org_name']}!{rep['date_begin']}!{rep['date_end']}.json"
        return Response(data, media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{_safe_name(name)}"'})

    @app.get("/export/dmarc.csv")
    def export_csv(request: Request):
        days = days_of(request)
        rows = queries.export_records(svc.db, days, request.query_params.get("domain", ""),
                                      request.query_params.get("org", ""), request.query_params.get("failed") == "1")

        def generate():
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["begin_utc", "end_utc", "reporter", "report_id", "domain", "policy", "source_ip", "ptr",
                             "country", "asn", "count", "disposition", "dkim", "spf", "dmarc_pass", "header_from",
                             "envelope_from", "dkim_results", "spf_results"])
            yield buf.getvalue()
            for r in rows:
                buf.seek(0)
                buf.truncate(0)
                values = [_iso(r["date_begin"]), _iso(r["date_end"]), r["org_name"], r["report_id"], r["domain"],
                          r["p"], r["source_ip"], r["ptr"] or "", r["country"] or "", r["asn"] or "", r["count"],
                          r["disposition"], r["dkim_eval"], r["spf_eval"], int(r["dmarc_pass"]), r["header_from"],
                          r["envelope_from"], r["dkim"], r["spf"]]
                writer.writerow([_csv_cell(v) for v in values])
                yield buf.getvalue()

        return StreamingResponse(generate(), media_type="text/csv; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="dmarc-records-{days}d.csv"'})

    @app.get("/sources")
    def sources_page(request: Request):
        days = days_of(request)
        domain = request.query_params.get("domain", "")
        rows = queries.sources_for(svc.db, svc.sources, days, domain or None)
        return render(request, "sources.html", rows=rows, domain=domain, domains=queries.all_domains(svc.db),
                      known=svc.sources, saved=request.query_params.get("saved") == "1",
                      deleted=request.query_params.get("deleted") == "1")

    # ------------------------------------------------------------ known senders added in the app

    def known_source_page(request: Request, src=None, status: int = 200, **ctx):
        ip = ctx.pop("ip", "") or request.query_params.get("ip", "")[:64]
        row = info = None
        if ip:
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                ip = ""
        if ip:
            rows = queries.sources_for(svc.db, svc.sources, 90, ip=ip)
            row = rows[0] if rows else None
            info = svc.db.ip_info([ip]).get(ip)
            if src is None and "values" not in ctx:
                ctx["values"] = {"ips": ip}
        ctx.setdefault("values", {})
        return render(request, "known_source.html", status=status, src=src, ip=ip, row=row, info=info, **ctx)

    async def save_known_source(request: Request, source_id: int | None):
        form = await request.form()
        if not web.check_csrf(request, str(form.get("csrf", ""))):
            raise HTTPException(403)
        values = {k: str(v)[:2000] for k, v in form.items() if k != "csrf"}
        raw_ip = values.pop("from_ip", "").strip()[:64]
        try:
            ip = str(ipaddress.ip_address(raw_ip)) if raw_ip else ""
        except ValueError:
            ip = ""

        def _load_current():
            if source_id is None:
                return None
            with svc.db.connect() as con:
                return known.stored_source(con, source_id)

        current = await asyncio.to_thread(_load_current)
        if source_id is not None and current is None:
            raise HTTPException(404)
        try:
            src = known.parse_form(values)
        except known.Invalid as exc:
            return known_source_page(request, current, status=400, error=i18n._(exc.message, **exc.params),
                                     error_field=exc.field, values=values, ip=ip)
        src.id = source_id

        def _persist():
            with svc.db.connect() as con:
                known.save_source(con, src, request.state.user)
            svc.reload_sources()

        await asyncio.to_thread(_persist)
        return RedirectResponse(f"/sources/{quote(ip, safe='')}?saved=1" if ip else "/sources?saved=1",
                                status_code=303)

    @app.get("/known-sources/new")
    def known_source_new(request: Request):
        return known_source_page(request)

    @app.post("/known-sources")
    async def known_source_create(request: Request):
        return await save_known_source(request, None)

    @app.get("/known-sources/{source_id}")
    def known_source_edit(request: Request, source_id: int):
        with svc.db.connect() as con:
            src = known.stored_source(con, source_id)
        if src is None:
            raise HTTPException(404)
        return known_source_page(request, src)

    @app.post("/known-sources/{source_id}")
    async def known_source_update(request: Request, source_id: int):
        return await save_known_source(request, source_id)

    @app.post("/known-sources/{source_id}/delete")
    def known_source_delete(request: Request, source_id: int, csrf: str = Form("")):
        if not web.check_csrf(request, csrf):
            raise HTTPException(403)
        with svc.db.connect() as con:
            known.delete_source(con, source_id)
        svc.reload_sources()
        return RedirectResponse("/sources?deleted=1", status_code=303)

    @app.get("/tls")
    def tls_page(request: Request):
        days = days_of(request)
        page = page_of(request)
        domain = request.query_params.get("domain", "")
        failed = request.query_params.get("failed") == "1"
        rows, total = queries.list_tls(svc.db, days, domain, failed, page)
        return render(request, "tls.html", overview=queries.tls_overview(svc.db, days), rows=rows, total=total,
                      page=page, pages=max(1, math.ceil(total / queries.PAGE_SIZE)), domain=domain, failed=failed,
                      domains=queries.all_domains(svc.db))

    @app.get("/tls/{report_id}")
    def tls_report_page(request: Request, report_id: int):
        rep, policies = queries.tls_detail(svc.db, report_id)
        if not rep:
            raise HTTPException(404)
        return render(request, "tls_report.html", rep=rep, policies=policies, has_raw=svc.db.has_raw("tls", report_id))

    @app.get("/help")
    def help_page(request: Request):
        return render(request, "help.html")

    @app.get("/status")
    def status_page(request: Request):
        admin = web.is_admin(request)
        summary = (svc.db.get_meta("last_fetch_summary") or "0|0|0|0|0").split("|")
        uploaded = request.query_params.get("uploaded", "")
        if not _UPLOADED_RE.match(uploaded):
            uploaded = ""
        return render(request, "status.html", mails=queries.recent_mails(svc.db) if admin else [],
                      counts=queries.counts(svc.db), last_fetch=svc.db.get_meta("last_fetch"),
                      last_ok=svc.db.get_meta("last_fetch_ok"),
                      fetch_error=svc.db.get_meta("last_fetch_error") if admin else "", summary=summary,
                      notify_error=svc.db.get_meta("last_notify_error") if admin else "",
                      settings=svc.notify_settings(), geo=svc.geo, sources=svc.sources, uploaded=uploaded,
                      sources_name=Path(settings.sources_file).name if settings.sources_file else "")

    def settings_page(request: Request, status: int = 200, **ctx):
        stored = notifyconfig.load(svc.db, settings.secret_key)
        unreadable = sorted({i18n._(notifyconfig.CHANNEL_OF[f]) for f in stored.unreadable})
        ctx.setdefault("values", {})
        return render(request, "settings.html", status=status, s=svc.notify_settings(), stored=stored.values,
                      unreadable=unreadable, given=settings.env_given, env_names=notifyconfig.NOTIFY_VARS,
                      secrets=notifyconfig.SECRETS, encrypted=bool(settings.secret_key), **ctx)

    @app.get("/settings")
    def settings_get(request: Request):
        return settings_page(request, saved=request.query_params.get("saved") == "1")

    @app.post("/settings")
    async def settings_post(request: Request):
        form = await request.form()
        if not web.check_csrf(request, str(form.get("csrf", ""))):
            raise HTTPException(403)
        values = {k: str(v) for k, v in form.items() if k in notifyconfig.NOTIFY_VARS}
        clear = {k[len("clear_"):] for k in form if k.startswith("clear_")}
        try:
            await asyncio.to_thread(notifyconfig.save, svc.db, settings, values, clear)
        except notifyconfig.Invalid as exc:
            return settings_page(request, status=400, error=i18n._(exc.message, **exc.params),
                                 error_field=exc.field, values=values)
        if form.get("action") == "test":
            current = svc.notify_settings()
            if not current.notify_enabled:
                return settings_page(request, error=i18n._("Es ist noch kein Kanal vollständig eingerichtet."))
            results = await asyncio.to_thread(notify.send_test, svc.db, current)
            return settings_page(request, results=results)
        return RedirectResponse("/settings?saved=1", status_code=303)

    @app.post("/fetch")
    def fetch_now(request: Request, csrf: str = Form("")):
        if not web.check_csrf(request, csrf):
            raise HTTPException(403)
        if settings.imap_enabled:
            svc.trigger()
        return RedirectResponse("/status?triggered=1", status_code=303)

    @app.post("/upload")
    async def upload(request: Request, files: list[UploadFile] = File(...), csrf: str = Form("")):
        if not web.check_csrf(request, csrf):
            raise HTTPException(403)
        total = Outcome()
        payloads: list[Payload] = []
        for f in files[:50]:
            data = await f.read(MAX_UPLOAD + 1)
            if len(data) > MAX_UPLOAD:
                total.errors.append(f"{f.filename}: too large")
                continue
            payloads.append(Payload(f.filename or "upload", data))

        def _ingest_all():
            budget = Budget()
            for payload in payloads:
                total.merge(ingest_payload(svc.db, payload, budget=budget, domains=settings.domains))
            svc.after_import(total)

        await asyncio.to_thread(_ingest_all)
        return RedirectResponse(
            f"/status?uploaded={len(total.new_dmarc)}-{len(total.new_tls)}-{total.duplicates}-{len(total.errors)}",
            status_code=303)

    @app.get("/lang/{code}")
    def set_lang(request: Request, code: str):
        ref = urlsplit(request.headers.get("referer", ""))
        same_host = ref.netloc and ref.netloc.lower() == request.headers.get("host", "").lower()
        target = (ref.path or "/") + (f"?{ref.query}" if ref.query else "") if same_host else "/"
        resp = RedirectResponse(web.safe_next(target), status_code=303)
        lang = next((known for known in i18n.LANGUAGES if known == code), None)
        if lang:
            resp.set_cookie("lang", lang, max_age=365 * 86400, samesite="lax", httponly=True,
                            secure=web.cookie_secure(request, settings))
        return resp

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        return render(request, "error.html", status=404, message=i18n._("Die angeforderte Seite wurde nicht gefunden."))

    @app.exception_handler(403)
    async def forbidden(request: Request, exc):
        return render(request, "error.html", status=403, message=i18n._("Diese Aktion ist nicht erlaubt."))

    app.include_router(routes_auth.router)

    return app
