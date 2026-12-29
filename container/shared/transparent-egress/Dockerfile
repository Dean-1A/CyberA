ARG WORKER_BASE_IMAGE=dast-worker:local
FROM ${WORKER_BASE_IMAGE}

# The Worker runs as root: installing the gateway CA into the system
# bundle needs it, and Docker is the isolation boundary. Chromium then runs
# --no-sandbox (CYBER_AGENT_BROWSER_CHROMIUM_SANDBOX=disabled in the profile).
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends libnss3-tools

# Keep the original symlink in the same directory so relative targets survive.
RUN test "$(readlink -f /usr/local/bin)" = /usr/local/bin \
    && test -L /usr/local/bin/pi \
    && test -x /usr/local/bin/pi \
    && test ! -e /usr/local/bin/pi.real \
    && test ! -L /usr/local/bin/pi.real \
    && mv /usr/local/bin/pi /usr/local/bin/pi.real

COPY trust.py worker_entrypoint.sh /opt/cyber-agent-egress/
COPY pi_wrapper.sh /usr/local/bin/pi
RUN chmod 0755 /usr/local/bin/pi /opt/cyber-agent-egress/worker_entrypoint.sh

# Image defaults only. The Dispatcher's egress_proxy injects the real proxy, CA and
# NO_PROXY values per container; inherited base-image proxies never apply.
ENV HTTP_PROXY="" HTTPS_PROXY="" ALL_PROXY="" NO_PROXY="" \
    http_proxy="" https_proxy="" all_proxy="" no_proxy=""

ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    NODE_EXTRA_CA_CERTS=/run/cyber-agent-proxy/ca.crt

ENTRYPOINT ["/opt/cyber-agent-egress/worker_entrypoint.sh"]
