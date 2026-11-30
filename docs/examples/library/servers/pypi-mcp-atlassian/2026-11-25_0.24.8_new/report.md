# Gatecheck decision record: mcp-atlassian (community Jira/Confluence server) 0.24.8

**Verdict: CONDITIONAL** (Recommendation: approve only with the conditions below).
Score **60/100**. Data classification: **Confidential**: PASS needs 80+, CONDITIONAL needs 60+. Unverified evidence: 6% of points, 1 gate not verified.
Not a full PASS because: score 60 is below the PASS threshold of 80 for Confidential data; hard-fail gate(s) could not be checked: GATE-E; 7 required condition(s) outstanding.
Open questions: up to 66/100 if the 2 unverified criteria are answered favourably (PASS needs 80); 1 gate still to check (GATE-E). This is not the score.
Next re-inspection: **2027-02-25** (3 months).

_Example assessment as of 25 Nov 2026 (advisory facts corrected 26 Nov 2026); the project may have changed since. Produced by Gatecheck v1.4.1._

## Summary
**Usable with conditions, but Atlassian's own Rovo MCP Server is the better choice for confidential Jira/Confluence data.**

This is a popular open-source connector written by an individual developer, not by Atlassian. It would let the AI read and change Jira and Confluence using each engineer's own login token. It is actively maintained and fixed 71 security issues this year, five of them critical, mostly in two bursts in July and November 2026; the current version has no known open vulnerabilities. It can be locked down to only the tools you need.

The risks: each engineer stores a powerful token on their laptop; tickets written by customers could carry hidden instructions to the AI; and it includes delete tools. Atlassian now offers an official hosted server with OAuth sign-in, admin controls and audit logs, which removes most of these concerns.

## GATECHECK scorecard

| | Area | Status | Score |
|---|---|---|---|
| **G** | Governance & provenance | ! attention | 62% |
| **A** | Authentication & authorisation | ! attention | 50% |
| **T** | Tool scope & blast radius | ✔ good | 87% |
| **E** | Exposure to untrusted content | ! attention (some evidence not verified) | 50% |
| **C** | Code & supply chain | ! attention | 50% |
| **H** | Hosting & data handling | ! attention | 50% |
| **E** | Egress & transparency | ✔ good | 100% |
| **C** | Change control & monitoring | ! attention (some evidence not verified) | 50% |
| **K** | Known vulnerabilities | ✖ poor (some evidence not verified) | 31% |

## Hard-fail gates

| Gate | Check | Result | Evidence |
|---|---|---|---|
| GATE-G | Impersonation or known-malicious publisher | ✔ Clear | PyPI author 'sooperset' matches the GitHub owner sooperset/mcp-atlassian (6.2k stars, 1.5k forks); no malware (MAL-) advisory. Community project, not presented as official Atlassian. |
| GATE-A1 | Unauthenticated access to non-public data or actions | ✔ Clear | Requested deployment is local stdio. Note: HTTP transports default to binding 0.0.0.0 (src/mcp_atlassian/servers/main.py:70); a Critical auth bypass in HTTP transport (CVE-2026-77244) was fixed in 0.22.0. |
| GATE-A2 | Credential anti-pattern that cannot be configured away | ✔ Clear | Uses the user's own Atlassian API token/PAT or OAuth 2.0 (3LO); no admin credential required; multi-user HTTP mode replaces server credentials with per-request user tokens (docs/http-transport.mdx). |
| GATE-T | Unrestricted code or command execution | ✔ Clear | No shell/code execution tools; tools wrap Jira/Confluence REST APIs. Past path-traversal-to-RCE (CVE-2026-77271) fixed in 0.22.0. |
| GATE-E | Poisoned tool definitions | ? Not verified | Static scan of shipped source found no injection markup or concealment phrases in 98 tool registrations, but the live tools/list was not captured. |
| GATE-C | Malicious or concealed code | ✔ Clear | Readable Python sdist; no install hooks or obfuscation found by scan_source.py; uv.lock present. |
| GATE-H | Unaccountable operator handling sensitive data | ✔ Clear | Self-operated (runs on each engineer's machine); no third-party operator in the data path. |
| GATE-EG | Undisclosed exfiltration | ✔ Clear | Outbound hosts in code are Atlassian (api.atlassian.com, auth.atlassian.com, *.atlassian.net) or the configured instance; no telemetry SDKs found. |
| GATE-K | Unpatched high/critical vulnerability | ✔ Clear | 71 GitHub security advisories published in 2026 (5 Critical, 27 High, 33 Medium, 6 Low): 2 in February; 33 on 10 Jul, fixed in 0.22.0, incl. a CVSS 10.0 authentication bypass, path traversal/RCE and SSRF; 1 Critical (CVSS 10.0) in August, fixed in 0.23.1; 35 between 8 and 23 Nov, fixed in 0.24.1 to 0.24.8, incl. a Critical 9.6. OSV and PyPI list no vulnerabilities for 0.24.8. |

## Conditions of approval

| # | Priority | Condition | Ref | Owner | Due |
|---|---|---|---|---|---|
| 1 | required | Capture the exact tool definitions (tools/list) and review them before go-live; this gate cannot be cleared from documentation alone. | GATE-E | | |
| 2 | required | Exclude Jira Service Management and public/anonymous Confluence spaces; require human approval for comment/create tools; don't combine with web-fetch or email tools in the same agent session. | EXP-2 | | |
| 3 | required | Set TOOLSETS to the minimum (e.g. default) and ENABLED_TOOLS to exclude all delete_* / remove_* tools; READ_ONLY_MODE=true for users who only need to read. | TOL-1 | | |
| 4 | required | Deploy only 0.24.8 or later and subscribe to the repository's security advisories. | KNV-1 | | |
| 5 | required | Use OAuth with read-only scopes where possible; otherwise a dedicated, expiring API token per user stored via the client's secret mechanism, never committed to repos or dotfiles. | AUT-3 | | |
| 6 | required | Pin mcp-atlassian==0.24.8 (or later reviewed version) in every client config; no ':latest' container tags. | CHG-1 | | |
| 7 | required | Run only via stdio on developer machines (not the HTTP transport); if HTTP is ever needed, bind to 127.0.0.1 behind authentication. | assessor | | |
| 8 | recommended | Use per-user OAuth/SSO where offered; if only a shared credential is possible, create a dedicated least-privilege service account, store it in a secrets manager and rotate it at least every 90 days. | AUT-1 | | |
| 9 | recommended | Prefer the vendor's official server; otherwise record the maintainer's identity and accept only the exact package/commit reviewed. | GOV-1 | | |
| 10 | recommended | Issue the narrowest scopes that satisfy the use case (read-only where possible) and restrict access to the named resources only. | AUT-2 | | |
| 11 | recommended | Restrict sources to trusted/internal content where possible and turn on any content filtering or lockdown feature. | EXP-1 | | |
| 12 | recommended | Confirm processing location and retention in writing (hosted servers); for local servers, keep any token or data cache on encrypted disk and out of synced folders. | HST-2 | | |
| 13 | recommended | Assign an internal owner who watches releases and advisories for this server; shorten the re-inspection interval. | GOV-2 | | |

Further hardening (optional):
- Require explicit human approval for every destructive or bulk action and disable 'always allow' for those tools. (TOL-3)
- Pin the exact reviewed version (and digest/hash where possible) and install only from the official registry. (COD-1)
- Install with install scripts disabled, from the lockfile where the package ships one (e.g. npm ci --ignore-scripts, uv sync --frozen, pip install --require-hashes); never use auto-updating launch commands such as '@latest'. (COD-2)
- Restrict what the server process can reach: run it with least-privilege OS permissions (a container for shared or hosted deployments), no access to unrelated credentials, and an egress allow-list where feasible. (COD-3)
- Capture the tool definitions (tools/list) and store the fingerprint as the drift baseline. (CHG-2)
- Check the resolved dependency tree for advisories (OSV via deps.dev, npm audit, pip-audit or equivalent) before go-live. (KNV-2)
- Log tool calls centrally (MCP gateway or vendor audit log) with user identity and retain per your logging policy. (CHG-3)

## Key risks
- Long-lived personal API tokens stored in plaintext client configs on ~40 laptops
- Prompt injection via customer-written ticket content, with write tools available
- 71 advisories in 2026, including two CVSS 10.0 authentication flaws (fixed in 0.22.0 and 0.23.1): pinning and patch tracking are essential
- Live tool definitions not yet captured, so the poisoning gate is unverified

## Strengths
- Every tool is annotated read-only or destructive, and tools can be limited by toolset, allow-list or read-only mode
- Clear security policy with published advisories and fixes
- No telemetry; talks only to Atlassian endpoints

## Safer alternatives
- Atlassian Rovo MCP Server (official, hosted by Atlassian): OAuth 2.1, admin domain allow-list, delete/manage toolsets disabled by default, audit logs; registry namespace com.atlassian

## Tool inventory
Tool definitions were not captured. Gate E and drift monitoring depend on capturing them.

## Re-inspection plan
- Confidential data: baseline 6-month review.
- Conditional approval: confirm the conditions are in place after 3 months.
- Re-inspect immediately if any of these happen:
  - Tool definitions change (new, removed or reworded tools, or new parameters) compared with the approved baseline
  - A new major version, or a switch of package, publisher or hosting operator
  - A new security advisory for the server or its dependencies
  - Maintainer or ownership change, repository archived or transferred
  - A security incident or breach notice from the operator
  - The use expands: new data classes, more users, write access, or a new AI client/agent
  - An MCP specification or client update that changes authorisation behaviour

## Criteria detail

| ID | Criterion | Weight | Rating | Evidence |
|---|---|---|---|---|
| GOV-1 | Publisher identity | 5 | partial | Identifiable, popular individual maintainer with linked repo; no package provenance or verified org; not Atlassian. |
| GOV-2 | Maintenance & accountability | 4 | partial | Very active (0.24.8 released 23 Nov 2026, 92 releases, about 198 contributors) but a single named maintainer and PyPI author; 137 open issues. |
| GOV-3 | Security disclosure process | 3 | strong | SECURITY.md: private GitHub reporting, 72h acknowledgement, 30-day patch target; 71 advisories published with fixes in 2026. |
| AUT-1 | Authentication model | 6 | partial | Per-user API token (Cloud) or PAT (DC) in local env; OAuth 2.0 3LO supported but documented as 'advanced'. |
| AUT-2 | Least privilege | 5 | partial | Classic API tokens carry the user's full Jira/Confluence permissions; OAuth scopes can be narrowed (read:jira-work etc.). |
| AUT-3 | Credential handling | 4 | partial | Tokens sit in each MCP client's config/env in plaintext; earlier OAuth token-storage permission flaws (PYSEC-2026-4082/4094) fixed. |
| TOL-1 | Capability versus need | 6 | strong | READ_ONLY_MODE, TOOLSETS and ENABLED_TOOLS allow-list documented (docs/tools-reference.mdx). |
| TOL-2 | Tool definition quality | 5 | strong | 98 tool registrations and 98 readOnlyHint/destructiveHint annotations in source; every tool documented in tools-reference. |
| TOL-3 | Destructive-action safeguards | 4 | partial | Delete tools exist (delete_issue, delete_page, delete_attachment); no dry-run/soft-delete beyond Atlassian's own trash; relies on client approval. |
| EXP-1 | Untrusted content handling | 5 | partial | Jira issues/comments and Confluence pages can contain text from customers or external collaborators (e.g. service-desk tickets); no content filtering. |
| EXP-2 | Lethal trifecta inside the server | 7 | partial | Private data + untrusted content present; outbound reach limited to writing into Jira/Confluence (external if service-desk/public spaces are in scope). |
| COD-1 | Source & build integrity | 4 | partial | Open source (MIT); no PyPI provenance/trusted-publishing attestation; package metadata lacks project URLs and licence. |
| COD-2 | Dependency & install hygiene | 4 | partial | uv.lock present, no install hooks; ~30 direct dependencies. |
| COD-3 | Code risk patterns | 4 | partial | Operator option to disable TLS verification (scoped to configured origin, utils/ssl.py); HTTP default bind 0.0.0.0; SSRF allow-list and DNS-rebinding protections added in July 2026 (0.22.0) and hardened again in November 2026 (0.24.1). |
| HST-1 | Operator accountability & assurance | 5 | na | Self-operated. |
| HST-2 | Data location, retention & use | 5 | partial | No server-side storage beyond optional OAuth token cache on disk; ticket content flows to the AI client's model provider per the client's terms. |
| EGR-1 | Network destinations documented | 4 | strong | Destinations limited to Atlassian endpoints and the configured site; MCP_ALLOWED_URL_DOMAINS controls request-supplied hosts. |
| EGR-2 | Telemetry & data minimisation | 4 | strong | No telemetry/analytics SDKs found in shipped source. |
| CHG-1 | Version pinning & release discipline | 3 | strong | Semantic versions on PyPI and container tags; exact version pinnable (uvx mcp-atlassian==0.24.8). |
| CHG-2 | Tool-definition baseline & drift | 3 | unknown | Tool manifest not captured in this run. |
| CHG-3 | Auditability | 2 | partial | Client-side logs only; Atlassian Cloud audit log records API actions under the user's identity. |
| KNV-1 | Server advisories | 5 | partial | No advisories affect 0.24.8, but 71 advisories in 2026 (5 Critical), several of them follow-ups to incomplete earlier fixes, indicate an evolving security posture. |
| KNV-2 | Dependency advisories | 3 | unknown | Dependency-tree advisory lookup unavailable from this environment. |

## Evidence
- [PyPI: mcp-atlassian](https://pypi.org/project/mcp-atlassian/)
- [GitHub: sooperset/mcp-atlassian](https://github.com/sooperset/mcp-atlassian)
- [GitHub security advisories: sooperset/mcp-atlassian (71 in 2026)](https://github.com/sooperset/mcp-atlassian/security/advisories)
- [OSV advisories for mcp-atlassian](https://osv.dev/list?q=mcp-atlassian&ecosystem=PyPI)
- [OSV PYSEC-2026-4103 (CVE-2026-77244, auth bypass, fixed 0.22.0)](https://osv.dev/vulnerability/PYSEC-2026-4103)
- [Atlassian Rovo MCP Server (official)](https://github.com/atlassian/atlassian-mcp-server)
- [Atlassian: control MCP server settings](https://support.atlassian.com/security-and-access-policies/docs/control-atlassian-rovo-mcp-server-settings/)

## Request context
- Requested by: Engineering productivity team (example); business owner: Head of Engineering (example)
- Use case: Let Claude Code and Cursor read Jira issues and Confluence pages, create/update Jira issues and add comments
- AI clients: Claude Code, Cursor; users: ~40 engineers, local install via uvx
- Systems/data: Jira Cloud, Confluence Cloud; write access needed: True

---
Assessed 2026-11-25 by Gatecheck demo run | evidence level: desk+source (live tool manifest not captured) | server type: Community / third-party local server | source: https://pypi.org/project/mcp-atlassian/0.24.8/ (repo github.com/sooperset/mcp-atlassian)

Method: GATECHECK rubric. Produced by Gatecheck v1.4.1, rubric v1.3.0 (local folder ~/gatecheck/plugin/skills/mcp-gatecheck, commit ebbe6f5, files sha256:be4eef889b821992). Decision support only: this record reflects the evidence available at the time of assessment and is not a guarantee of security. The decision rests with your organisation.

_Generated with Gatecheck for MCP, a free open-source skill from Metomic (metomic.io/gatecheck)._
