# ATT&CK Navigator 4.9.5 (official source, unmodified) built once and served as static files, offline on ATT&CK 16.1.
# Build contexts: default = vendor/attack-navigator (pinned by scripts/fetch_vendor.sh),
#                 "kashif" = this folder (config.json), "core" = Kashif reference data (ATT&CK 16.1 bundle).
FROM node:18-bookworm-slim AS build
ENV NODE_OPTIONS=--openssl-legacy-provider
WORKDIR /src/nav-app
COPY nav-app/package*.json ./
RUN npm ci --no-audit --no-fund --loglevel=error
COPY nav-app/ ./
COPY --from=kashif config.json src/assets/config.json
RUN npx ng build --configuration production --base-href / \
    && test -f dist/index.html

FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY --from=build /src/nav-app/dist /usr/share/nginx/html
COPY --from=core attack/stix-16.1/enterprise-attack/enterprise-attack.json /usr/share/nginx/html/assets/attack-16.1/enterprise-attack.json
COPY --from=kashif nginx.conf /etc/nginx/conf.d/default.conf
COPY LICENSE.txt NOTICE.txt /usr/share/licenses/attack-navigator/
EXPOSE 4200
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:4200/ || exit 1
