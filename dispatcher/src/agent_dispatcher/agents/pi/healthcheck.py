"""Standalone stdlib probe executed inside the worker, via python3 -c."""

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request


def safe(value):
    text = str(value)
    for name, secret in os.environ.items():
        if not secret or not name.endswith(("_KEY", "_TOKEN", "_SECRET")):
            continue
        for form in {
            secret,
            json.dumps(secret)[1:-1],
            urllib.parse.quote(secret, safe=""),
        }:
            text = text.replace(form, "[REDACTED]")
    return re.sub(r"(?i)Bearer\s+[^\s\"<>]+", "Bearer [REDACTED]", text)


def main():
    e = os.environ
    base = e["PI_BASE_URL"].rstrip("/")
    api = e["PI_API"]
    url = (
        (base + ("/messages" if base.endswith("/v1") else "/v1/messages"))
        if api == "anthropic-messages"
        else base
        + ("/chat/completions" if api == "openai-completions" else "/responses")
    )
    payload = (
        {
            "model": e["PI_MODEL"],
            "max_tokens": 64,
            "messages": [{"role": "user", "content": "ping"}],
        }
        if api in {"anthropic-messages", "openai-completions"}
        else {"model": e["PI_MODEL"], "input": "ping", "max_output_tokens": 10}
    )
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": "Bearer " + e["PI_API_KEY"],
            "content-type": "application/json",
            # OpenCode's edge rejects Python-urllib's default user agent (403/1010).
            "User-Agent": "Mozilla/5.0 (compatible; CyberAgentDispatcher/1.0)",
            # OpenCode Go requires one stable session ID for each Run.
            "x-opencode-session": e.get(
                "AGENT_DISPATCHER_RUN_ID", f"dispatcher-healthcheck-{os.getpid()}"
            ),
        },
    )
    policy = e.get("PI_MODEL_PROXY_POLICY", "inherit")
    if policy == "direct":
        # The model probe follows the same policy as Pi's model fetch;
        # target-tool/browser proxy environment remains untouched.
        send = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
    elif policy == "inherit":
        send = urllib.request.urlopen
    else:
        # Resolved outside the transport reporter: a config fault must crash
        # the probe unclassified (worker_unhealthy), never register as a
        # recoverable model transport fault.
        raise ValueError("invalid PI_MODEL_PROXY_POLICY")
    try:
        send(request, timeout=30).close()
    except urllib.error.HTTPError as exc:
        with exc:
            body = exc.read(65537)
        # Discard oversized bodies rather than leaking a partially cut secret.
        message = "Model gateway error body omitted (over 64 KiB)"
        code = None
        if len(body) <= 65536:
            message = safe(body.decode("utf-8", errors="replace"))
            try:
                data = json.loads(message)
                error = data.get("error", data) if isinstance(data, dict) else data
                if isinstance(error, dict):
                    message = str(
                        error.get("message") or "Model gateway request rejected"
                    )
                    code = error.get("code") or error.get("type")
                elif isinstance(error, str):
                    message = error
            except ValueError:
                pass
        print(
            json.dumps(
                {
                    "type": "dispatcher_model_response",
                    "http_status": exc.code,
                    "message": safe(message)[:4096] or "Model request failed",
                    "upstream_code": safe(code)[:256] if code else None,
                    "retry_after": safe(exc.headers.get("Retry-After", ""))[:128]
                    or None,
                }
            )
        )
        raise SystemExit(1) from None
    except Exception as exc:  # transport failures without an HTTP status
        print(
            json.dumps(
                {
                    "type": "dispatcher_model_response",
                    "http_status": None,
                    "message": safe(f"{type(exc).__name__}: {exc}")[:4096]
                    or "Model request failed",
                    "upstream_code": None,
                    "retry_after": None,
                }
            )
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
