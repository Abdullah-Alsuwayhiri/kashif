# DeTT&CT Editor 2.2.0 (official built files, unmodified) served as static files by Kashif's own web server, so the
# browser can be told not to fetch anything from the internet (nginx.conf). DeTT&CT's own server cannot do that.
# Build contexts: default = vendor/DeTTECT (pinned by scripts/fetch_vendor.sh), "kashif" = this folder.
# FILES.sha256 = the checksum of every Editor file in the pinned DeTT&CT commit; the build stops when one differs.
FROM nginxinc/nginx-unprivileged:1.27-alpine
USER root
RUN rm -rf /usr/share/nginx/html/*
COPY editor/dist/dettect-editor /usr/share/nginx/html
COPY --from=kashif FILES.sha256 /usr/share/licenses/dettect/FILES.sha256
COPY LICENSE /usr/share/licenses/dettect/LICENSE
RUN cd /usr/share/nginx/html && sha256sum -c /usr/share/licenses/dettect/FILES.sha256 >/dev/null \
    && test "$(find . -type f | wc -l)" = "$(wc -l < /usr/share/licenses/dettect/FILES.sha256)"
COPY --from=kashif nginx.conf /etc/nginx/conf.d/default.conf
USER 101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
