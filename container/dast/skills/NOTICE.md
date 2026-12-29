# Third-Party Notices and Methodology References

All 15 DAST skills and helper scripts in `container/dast/skills/` are authored for CyberA and released under the repository's [MIT License](../../../LICENSE).

This file records open-source security knowledge bases, playbooks, and vendor documentation consulted as domain references during skill authoring.

## CyberA Native Skills

The following skills and helper scripts were authored natively for CyberA:

- `dast-ops-finding-gate` — Evidence thresholds, data-exposure counting, and finding triage standards.
- `dast-recon-frontend-audit` — Unpacking and logic auditing for live SPAs, micro-frontends, and bundled JS.
- `dast-ops-mail-inbox` — Read-only inspection of managed test-account mailboxes for OTPs and verification links.
- `dast-ops-intel-public` — Public intelligence and code-search guidance for target reconnaissance.
- `dast-recon-scanner-cli` — Focused execution playbooks for built-in CLI scanners (`subfinder`, `pd-httpx`, `katana`, `ffuf`, `dirsearch`, `nuclei`, `dalfox`, `sqlmap`, `naabu`, `nmap`, `nikto`).
- `dast-recon-api-mapping` — Static bundle harvesting, runtime SPA/MPA route and API mapping, and permission-tree reconstruction.
- `dast-recon-artifact-reverse` — Offline archive/container unpacking, binary and configuration inventory, and surface ledger ingestion.
- `dast-surface-api-abuse` — API authentication, authorization, business-logic, and abuse validation playbooks (consulting the MIT-licensed `api-security` playbook in [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill)).

## Domain Reference Sources

CyberA DAST skills and reference guides were authored while consulting the following open-source knowledge bases:

- [Strix](https://github.com/usestrix/strix) — Vulnerability taxonomy and judgment checklists.
- [Yaklang hack-skills](https://github.com/yaklang/hack-skills) — Attack surface and payload references.
- [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) — SPA API and business logic workflows.
- [recon-skills](https://github.com/uphiago/recon-skills) — Component and deployment reconnaissance references.

| Skill | References |
| --- | --- |
| `dast-surface-api-abuse` (identity & object authorization) | [Strix IDOR](https://github.com/usestrix/strix/blob/main/strix/skills/vulnerabilities/idor.md), [Yaklang API Authorization](https://github.com/yaklang/hack-skills/tree/main/skills/api-authorization-and-bola) |
| `dast-recon-api-mapping` (local surface mapping) | [Claude-BugHunter SPA API](https://github.com/elementalsouls/Claude-BugHunter/tree/main/skills/hunt-spa-api), [Yaklang Attack Surface Mapping](https://github.com/yaklang/hack-skills/tree/main/skills/attack-surface-mapping) |
| `dast-surface-api-abuse` (tokens & JWT) | [Strix Auth & JWT](https://github.com/usestrix/strix/blob/main/strix/skills/vulnerabilities/authentication_jwt.md), [Yaklang API Auth & JWT](https://github.com/yaklang/hack-skills/tree/main/skills/api-auth-and-jwt-abuse) |
| `dast-app-browser-context` | [Strix Browser Security](https://github.com/usestrix/strix/blob/main/strix/skills/vulnerabilities/browser_security.md), [Yaklang Skills](https://github.com/yaklang/hack-skills/tree/main/skills) |
| `dast-surface-api-abuse` (business state & race conditions) | [Strix Business Logic](https://github.com/usestrix/strix/blob/main/strix/skills/vulnerabilities/business_logic.md), [Strix Race Conditions](https://github.com/usestrix/strix/blob/main/strix/skills/vulnerabilities/race_conditions.md), [Yaklang Business Logic](https://github.com/yaklang/hack-skills/tree/main/skills/business-logic-vulnerabilities/METHODOLOGY.md), [Claude-BugHunter Business Logic](https://github.com/elementalsouls/Claude-BugHunter/blob/main/skills/hunt-business-logic/SKILL.md) |
| `dast-surface-component-exposure` | [Strix Skills](https://github.com/usestrix/strix/tree/main/strix/skills), [recon-skills](https://github.com/uphiago/recon-skills) |
| `dast-app-file-storage` | [Strix Vulnerabilities](https://github.com/usestrix/strix/tree/main/strix/skills/vulnerabilities), [Yaklang Skills](https://github.com/yaklang/hack-skills/tree/main/skills) |
| `dast-surface-http-boundary` | [Strix Semantic Confusion](https://github.com/usestrix/strix/blob/main/strix/skills/vulnerabilities/semantic_confusion.md), [Claude-BugHunter Skills](https://github.com/elementalsouls/Claude-BugHunter/blob/main/skills) |
| `dast-surface-api-abuse` (interpreter checks) | [Strix Vulnerabilities](https://github.com/usestrix/strix/tree/main/strix/skills/vulnerabilities), [Yaklang Skills](https://github.com/yaklang/hack-skills/tree/main/skills) |

## Injection Skills References

`dast-inject-sql-query`, `dast-inject-expression-eval`, and `dast-inject-template-ssti` were written independently for CyberA using the following topic references and official vendor documentation:

- **Yaklang hack-skills (MIT)**: [SQLi](https://github.com/yaklang/hack-skills/tree/6fbf0bc8d5c71830d62543a308d8744606c43d7c/skills/sqli-sql-injection), [EL Injection](https://github.com/yaklang/hack-skills/tree/6fbf0bc8d5c71830d62543a308d8744606c43d7c/skills/expression-language-injection), [SSTI](https://github.com/yaklang/hack-skills/tree/6fbf0bc8d5c71830d62543a308d8744606c43d7c/skills/ssti-server-side-template-injection), [Injection Checking](https://github.com/yaklang/hack-skills/tree/6fbf0bc8d5c71830d62543a308d8744606c43d7c/skills/injection-checking)
- **Strix (Apache-2.0)**: [SQLi](https://github.com/usestrix/strix/blob/1152d53579d5b3af37ada8c798f197ab093b99c6/strix/skills/vulnerabilities/sql_injection.md), [SSTI](https://github.com/usestrix/strix/blob/1152d53579d5b3af37ada8c798f197ab093b99c6/strix/skills/vulnerabilities/ssti.md)
- **Vendor documentation**:
  - [Spring Expression Evaluation](https://docs.spring.io/spring-framework/reference/core/expressions/evaluation.html)
  - [Spring Expression Templating](https://docs.spring.io/spring-framework/reference/core/expressions/language-ref/templating.html)
  - [Apache Groovy Threat Model](https://github.com/apache/groovy/blob/master/THREAT_MODEL.md)
  - [Groovy SecureASTCustomizer](https://docs.groovy-lang.org/latest/html/gapi/org/codehaus/groovy/control/customizers/SecureASTCustomizer.html)
  - [sqlmap Usage](https://github.com/sqlmapproject/sqlmap/wiki/Usage)
