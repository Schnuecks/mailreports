# Contributing to mailreports

Thanks for your interest! Bug reports, ideas and pull requests are welcome.

## Reporting problems

Use the issue forms: **Bug report** or **Feature request**. For bugs, please add the
container log. German is fine too. If a report file is not read correctly, attach it with
your own domains and IP addresses replaced.

Security problems go to **Security → Report a vulnerability** instead, see
[SECURITY.md](SECURITY.md).

## Development

How to run it locally with demo data, the checks and translations are
described in [docs/en/development.md](docs/en/development.md).

## Pull requests

1. Open an issue first for larger changes, so we can agree on the approach.
2. Tests, linter and translation check must pass (`python -m ruff check`, `python -m pytest -q`,
   `python tools/i18n_extract.py`).
3. Texts in the code are German and serve as keys; add translations to all catalogs under
   `mailreports/locales/` (`en.json`, `es.json`, `fr.json`, `it.json`, `nl.json`).
4. Nothing from third parties in the page, and no inline scripts or styles (the Content
   Security Policy blocks them).
5. Update `docs/en` and `docs/de` if users notice the change, and add a line under
   "Unreleased" in `CHANGELOG.md`.

## Code layout

| Path | Contents |
|---|---|
| `mailreports/config.py` | Settings from the environment, `*_FILE` support |
| `mailreports/parsing.py` | Unpacking attachments, DMARC XML and TLS JSON parser |
| `mailreports/db.py` | SQLite schema, storing and housekeeping |
| `mailreports/ingest.py` | Mail or file → stored reports |
| `mailreports/fetch.py` | IMAP fetch, flagging and moving |
| `mailreports/sources.py` | Known senders (file + app) and classification |
| `mailreports/enrich.py` | Reverse DNS and GeoIP |
| `mailreports/explain.py`, `advice.py` | Plain-language explanations and policy recommendations |
| `mailreports/dnscheck.py`, `dnswatch.py` | Live DNS checks and daily change watch |
| `mailreports/notify.py`, `notifyconfig.py` | Notifications (Pushover, ntfy, webhook, email) and settings |
| `mailreports/accounts.py`, `routes_auth.py` | Built-in accounts, sessions, login limits and user management |
| `mailreports/totp.py`, `passkeys.py`, `oidc.py`, `secretbox.py` | 2FA (TOTP), passkeys, OpenID Connect and secret encryption |
| `mailreports/queries.py` | Queries for the pages and metrics |
| `mailreports/service.py`, `__main__.py` | Background worker and CLI subcommands |
| `mailreports/main.py`, `web.py`, `i18n.py` | Web app, middleware, templates, charts and translations |
| `mailreports/locales/`, `templates/`, `static/` | Translation catalogs, pages, styles, scripts and icons |
| `tools/make_demo.py` | Demo reports |
| `tools/i18n_extract.py` | Translation check |

## License

By contributing you agree that your contribution is released under the
[GNU Affero General Public License, version 3 or later](LICENSE).
