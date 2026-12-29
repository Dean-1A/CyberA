# Candidate validation only. Production integration follows successful probes.
FROM cyberagent-dast-worker:local
USER root
WORKDIR /opt/cyberagent-browser
COPY deploy/local_data/browser/package.json deploy/local_data/browser/package-lock.json ./
RUN npm ci --ignore-scripts --omit=optional --legacy-peer-deps --no-audit --no-fund \
    && chmod -R a+rX /opt/cyberagent-browser
USER kali
WORKDIR /home/kali/workspace
