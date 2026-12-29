# Security Policy

## Authorized Use Only

CyberA is built for authorized security testing, defensive validation, and research. You must obtain explicit written authorization before scanning, probing, or testing any target system. Unauthorized testing against third-party infrastructure is strictly prohibited.

## Operational Security Boundaries

Deployments enforce five isolation boundaries:

1. **Container & Docker Socket Control**: Only the trusted `dispatcher` service mounts `/var/run/docker.sock`. Worker containers run in isolated, allowlisted Docker runtime profiles without host Docker socket access and cannot select arbitrary images, mounts, or Linux capabilities. The `gateway-proxy` service runs with `cap_drop: [ALL]` and `no-new-privileges:true`.
2. **Egress Scope and Identity Isolation**: Target traffic routes through the explicit `egress-gateway` proxy, which enforces project scope rules and injects published test credentials on the wire so raw session secrets are kept out of worker prompts.
3. **Human-in-the-Loop Approvals**: High-impact outbound worker actions require explicit approval through the server approval gate before execution proceeds.
4. **CLI Admin Token Transport**: The `cyber-agent` CLI never accepts admin tokens in command-line arguments (`argv`) or embedded in server URLs; it reads the bearer token exclusively from an environment variable (default `CYBER_AGENT_ADMIN_TOKEN`, selectable via `--admin-token-env`) and strictly refuses to transmit bearer tokens over non-loopback plain HTTP.
5. **Credential Storage**: Deployment secrets (`.env`, `.env.local`, `gateway-identity.token`) must stay in controlled host configuration and are excluded from Git.

## Reporting a Vulnerability

If you discover a security vulnerability in CyberA itself:

- Do **not** open a public issue with exploit details.
- Report the issue privately via [GitHub Security Advisories](https://github.com/Dean-1A/CyberA/security/advisories/new), including reproduction steps, affected component paths, and impact assessment.
- Allow reasonable time for remediation before public disclosure.
