# Kashif PDF service (Full edition): headless Chromium behind a tiny HTTP endpoint on the compose network.
FROM python:3.12-slim-bookworm
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir playwright==1.49.1 && playwright install --with-deps --only-shell chromium \
    && rm -rf /var/lib/apt/lists/* /root/.cache && chmod -R a+rX /ms-playwright && pip uninstall -y -q pip
COPY server.py /srv/server.py
USER 65534:65534
ENV HOME=/tmp
EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/healthz')"
CMD ["python", "/srv/server.py"]
