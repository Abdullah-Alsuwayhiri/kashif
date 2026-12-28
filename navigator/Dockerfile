# ATT&CK Navigator 5.3.2 (official source, unmodified) built once and served as static files, offline on ATT&CK 18.1.
# 5.2.0 is the first release that reads the detection strategies of ATT&CK 18; 5.3.2 has the fixes since then.
# Build contexts: default = vendor/attack-navigator (pinned by scripts/fetch_vendor.sh),
#                 "kashif" = this folder, "symbols" = vendor/material-symbols (icon font), "core" = Kashif reference data (ATT&CK 18.1 bundle).
FROM node:22-bookworm-slim AS build
WORKDIR /src/nav-app
COPY nav-app/package*.json ./
RUN npm ci --no-audit --no-fund --loglevel=error
COPY nav-app/ ./
COPY layers/ /src/layers/
COPY *.md /src/
COPY --from=kashif config.json src/assets/config.json
RUN npx ng build --configuration production --base-href / \
    && test -f dist/browser/index.html

FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY --from=build /src/nav-app/dist/browser /usr/share/nginx/html
COPY --from=core attack/stix-18.1/enterprise-attack/enterprise-attack.json /usr/share/nginx/html/assets/attack-18.1/enterprise-attack.json
COPY --from=kashif nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=kashif material-symbols.css /usr/share/nginx/html/kashif/
COPY --from=symbols MaterialSymbolsOutlined.woff2 /usr/share/nginx/html/kashif/
COPY --from=symbols LICENSE /usr/share/licenses/material-symbols/
COPY LICENSE.txt NOTICE.txt /usr/share/licenses/attack-navigator/
EXPOSE 4200
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:4200/ || exit 1
