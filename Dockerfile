# Pinned by digest; Dependabot proposes new digests weekly
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

LABEL org.opencontainers.image.title="mailreports" \
      org.opencontainers.image.description="DMARC and SMTP TLS report viewer with plain-language explanations" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

WORKDIR /srv
# Security fixes Debian has published since the base image was built (e.g. zlib)
RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
# pip is only needed for the build; removing it also drops the libraries it bundles
RUN pip install --no-cache-dir -r requirements.txt \
 && rm -f requirements.txt \
 && pip uninstall --yes pip \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin mailreports \
 && mkdir -p /data && chown mailreports /data
COPY mailreports ./mailreports

USER mailreports
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"
CMD ["uvicorn", "--factory", "mailreports.main:create_app", "--host", "0.0.0.0", "--port", "8080"]
