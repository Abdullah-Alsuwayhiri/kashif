# Kashif app image. Build context = repo root (see docker-compose.yml).
#   target "app" – the image of BOTH editions (Lite and Full): Kashif + the analysis engine (DeTT&CT 2.2.0,
#                  unmodified, copied from vendor/DeTTECT). No browser in it: the Full edition's PDF service,
#                  ATT&CK Navigator and DeTT&CT Editor are separate containers (docker compose --profile full).
#                  The reference data (ATT&CK 18.1, DeTT&CT lists, SigmaHQ, Splunk, CTID mappings; made by
#                  scripts/collect_core.py) is built in, read-only, from the build context "core".
#   target "dev" – app + pytest, for the test suite only (never shipped).
FROM python:3.12-slim-bookworm AS app
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY vendor/DeTTECT/requirements.txt /tmp/dettect-requirements.txt
COPY app/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/dettect-requirements.txt -r /tmp/requirements.txt \
    && find /usr/local/lib/python3.12 -name '__pycache__' -prune -exec rm -rf {} + \
    && find /usr/local/lib/python3.12/site-packages -path '*/tests/*' -delete 2>/dev/null; \
    pip uninstall -y -q pip 2>/dev/null; true   # no installer in the running image (smaller, nothing to patch)
COPY vendor/DeTTECT /opt/DeTTECT
COPY --from=core --chmod=a=rX . /srv/core
RUN test -f /srv/core/manifest.yaml && mkdir -p /data && chown 1000:1000 /data
COPY samples /srv/samples
COPY app/kashif /srv/app/kashif
COPY LICENSE NOTICE /srv/
ENV PYTHONPATH=/srv/app HOME=/tmp PYTHONDONTWRITEBYTECODE=1 DETTECT_HOME=/opt/DeTTECT KASHIF_SAMPLES=/srv/samples \
    KASHIF_DATA=/data KASHIF_CORE=/srv/core
LABEL org.opencontainers.image.title="Kashif" \
      org.opencontainers.image.description="Detection coverage assessment: threat-informed visibility and detection with MITRE ATT&CK and DeTT&CT" \
      org.opencontainers.image.licenses="GPL-3.0-only"
WORKDIR /srv/app
USER 1000:1000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "kashif.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM app AS dev
HEALTHCHECK NONE
USER root
COPY app/requirements-dev.txt /tmp/requirements-dev.txt
RUN python -m ensurepip >/dev/null && python -m pip install --no-cache-dir -q -r /tmp/requirements-dev.txt
COPY app/tests /srv/app/tests
USER 1000:1000
