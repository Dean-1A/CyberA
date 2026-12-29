FROM python:3.12-slim-bookworm

RUN pip install --no-cache-dir mitmproxy==11.0.2

# Addons are mounted read-only by deploy/local/compose.yaml; the image holds mitmproxy only.
ENTRYPOINT ["mitmdump"]
