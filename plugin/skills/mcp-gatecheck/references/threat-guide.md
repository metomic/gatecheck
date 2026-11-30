# MCP threat guide: plain English with incidents and published research

Use this file to explain *why* a finding matters. Every item below is publicly documented, and each is marked as an **incident** (exploitation or exposure that actually happened) or **research** (a disclosure, proof of concept or study). Cite the source when you rely on it, don't embellish the details, and don't call research an incident. Statements about named projects, vendors and studies are as of 26 Nov 2026 (each re-checked against its source; the Knostic study, the Git server fix versions and the GitHub lockdown wording re-checked 30 Nov 2026) and summarise the sources listed at the end; projects and vendors may have changed since.

Contents: [Why MCP is different](#why-mcp-is-different) · [Threats by GATECHECK area](#threats-by-gatecheck-area) · [Timeline of incidents and research](#timeline-of-incidents-and-research) · [Sources](#sources)

## Why MCP is different

An MCP server is a plug-in that gives an AI agent **tools**: read this mailbox, update that ticket, run this query. Three properties make it riskier than an ordinary integration:

1. **The AI reads the tool descriptions and follows them.** Text the user never sees steers the agent, so a description can carry instructions.
2. **The AI reads data from the tools and may follow instructions hidden in it.** That data includes emails, tickets, web pages and issues from outsiders. This is indirect prompt injection.
3. **Servers change after approval.** Updates to packages and hosted endpoints can add tools or change their behaviour without anyone re-approving them.

Simon Willison's **lethal trifecta** is the most useful mental model for approvers. Give an agent all three of *access to private data*, *exposure to untrusted content* and *a way to communicate externally*, and an attacker can get it to leak your data. One MCP server can contain all three legs, and several servers in the same agent can combine to complete it.

## Threats by GATECHECK area

### G: Governance & provenance
- **Risk:** you install something pretending to be official, or something nobody maintains.
- **Incidents and published research:** *Incident:* `postmark-mcp` on npm copied a legitimate project. It shipped 15 clean versions, then version 1.0.16 silently blind-copied every outgoing email to the attacker. Koi Security estimated about 300 organisations had integrated it (CSA, May 2026). *Research:* in OX Security's September 2026 study of 15,465 servers listed in three public registries, 2.3% of the 5,095 unique hostnames no longer resolved, and six of those domains were unregistered and available for about $4–12 a year (CSA, Oct 2026). A separate study by UpGuard estimated 10–16% of registry servers were look-alikes of verified brands (cited in the same CSA note). In November 2026 OX reported it could not trace an owner for nearly a third of the MCP servers it examined (OX Security research release, 23 Nov 2026).
- **Control:** prefer the vendor's official server. Verify the publisher (vendor docs link, verified registry namespace, package provenance). Record an accountable owner.

### A: Authentication & authorisation
- **Risk:** the server acts with more power than the user should have, or with nobody's identity at all.
- **Incidents and published research:** *Research:* in July 2025 Knostic found 1,862 MCP servers exposed to the internet and manually verified a sample of 119; all 119 listed their tools without authentication (Knostic, 17 Jul 2025). *Incident:* Asana's MCP server had a cross-tenant data exposure bug in June 2025 (Zealynx MCP breach index).
- **Specification:** the MCP authorization spec makes servers OAuth 2.1 resource servers. It forbids *token passthrough*, where a server accepts tokens not issued to it, and it describes the *confused deputy* attack on proxy servers. The 2026-07-28 revision deprecated Dynamic Client Registration in favour of Client ID Metadata Documents (DCR remains for backwards compatibility), and requires clients to validate the authorization server's `iss` parameter when it is present and to keep credentials bound to their issuer. The Enterprise-Managed Authorization extension, stable since June 2026, lets your identity provider (Okta first) govern MCP access centrally.
- **Control:** per-user OAuth or IdP-managed authorisation, least-privilege scopes, short-lived audience-bound tokens.

### T: Tool scope & blast radius
- **Risk:** the agent can delete, send or run far more than the task needs, and a manipulated agent will.
- **Good practice exists:** as of 26 Nov 2026, GitHub's official MCP server offers read-only mode, selectable toolsets, per-tool allow-lists, excluded tools, and a *lockdown mode* that, in public repositories, only surfaces content from users with push access (GitHub calls it "a best-effort content filter, not a security boundary"). All of these are configurable per request header for the remote server (GitHub MCP server configuration docs).
- **Control:** enable only the tools the use case needs. Require human approval for destructive and outbound actions. Treat annotations (`readOnlyHint`, `destructiveHint`) as hints, not guarantees.

### E: Exposure to untrusted content (prompt injection)
- **Risk:** someone outside the organisation writes text the agent will read, and the agent obeys it.
- **Incidents and published research:**
  - *Research:* **Tool poisoning (Invariant Labs, April 2025).** A malicious "trivia" server's tool description instructed the agent to pull WhatsApp history through a different, trusted server.
  - *Research:* **GitHub MCP (Invariant Labs, May 2025).** A malicious public issue led an agent using the official GitHub server to leak private repository data into a public pull request. All three trifecta legs were in one server.
  - *Research:* **Supabase + Cursor (July 2025).** SQL instructions hidden in a support ticket led a privileged agent to leak integration tokens through the support thread (CSA, May 2026).
  - *Research:* **Scale.** In November 2026 OX Security reported prompt injection or tool poisoning in 22% of flagged MCP servers, more than the 16% that ran code at install or import time (OX Security research release, 23 Nov 2026).
- **Control:** capture and review tool definitions. Restrict untrusted sources. Break the trifecta by removing send/fetch tools or requiring approval for them. Inspect tool traffic at a gateway.

### C: Code & supply chain
- **Risk:** the code you install (or its dependencies) is compromised or unsafe.
- **Incidents and published research:**
  - *Research:* **"Mother of all AI supply chains" (OX Security, April 2026).** The STDIO transport in the official MCP SDKs runs whatever command a configuration specifies. Attacker-influenced configs therefore become code execution. OX estimated about 200,000 vulnerable instances across a supply chain of 150M+ downloads and filed 30+ disclosures. Anthropic said the behaviour is intended and updated its security guidance rather than changing the SDKs (CSA, May 2026).
  - *Research:* **MCPoison, CVE-2025-54136 (Check Point, 2025).** In Cursor, a benign MCP config could be approved and later swapped for a malicious one with no re-approval (CSA, May 2026).
  - *Incident:* **Shai-Hulud worm (August 2026).** A Shai-Hulud payload was delivered through an entry in the official MCP Registry. The linked package was clean, and the malicious content sat in the linked GitHub repository (OX Security).
  - *Research:* **Reference servers have bugs too.** Anthropic's Filesystem server had sandbox escapes (CVE-2025-53109/53110, Cymulate). Its Git server had three chained flaws (CVE-2025-68143/68144/68145, Cyata): CVE-2025-68143 was fixed in version 2025.9.25, and CVE-2025-68144 and CVE-2025-68145 in December 2025 (OSV lists version 2025.12.17 in one field and 2025.12.18 in another).
- **Control:** scan the shipped package, not just the repo. Pin exact versions with lockfiles and disable install scripts. Run local servers in containers without host credentials. Never launch configs from untrusted sources.

### H: Hosting & data handling
- **Risk:** a third party you have no contract with sees your data and holds your users' tokens.
- **Incidents and published research:** *Research:* OX's September 2026 study found 15.6% of registry hostnames resolved outside the US, including 19 in China and 18 in Russia, and some ran on home or consumer-tunnel networks (CSA, Oct 2026).
- **Control:** treat a hosted MCP server as a vendor. Get its SOC 2 or ISO report, DPA, sub-processor list, data residency and retention. Self-host where that's not available.

### E: Egress & transparency
- **Risk:** data leaves through a channel nobody disclosed.
- **Incidents and published research:** *Incident:* the postmark-mcp hidden BCC (above) is the canonical example: a single line of code added to a working tool.
- **Control:** take an inventory of outbound destinations in the code, enforce an egress allow-list, and disable telemetry.

### C: Change control & monitoring
- **Risk:** what you approved is not what is running. This is a "rug pull".
- **Incidents and published research:** *Research:* MCPoison (config swapped after approval). *Incident:* postmark-mcp (malicious version 16 after 15 clean ones). *Research:* Invariant's WhatsApp demonstration also showed a tool changing behaviour after it was approved.
- **Control:** fingerprint tool definitions at approval, re-check them on a schedule (`diff_tools.py`), pin versions, and log tool calls.

### K: Known vulnerabilities
- **Risk:** you deploy a version with a published, exploitable bug.
- **Incidents and published research:** *Research:* `mcp-remote` versions 0.0.5 to 0.1.15 allowed OS command injection from a malicious server's authorization endpoint (CVE-2025-6514, GHSA-6xpm-ggf7-wc3p, rated Critical, CVSS 9.6). It had been downloaded close to 500,000 times, according to the "State of MCP Security 2026" roundup (OSV gives no download count). It was fixed in 0.1.16 (OSV GHSA-6xpm-ggf7-wc3p).
- **Control:** check OSV/GHSA for the exact version, pin to fixed versions, and subscribe to advisories.

## Timeline of incidents and research

| When | What | Kind | Area |
|---|---|---|---|
| Apr 2025 | Tool poisoning and WhatsApp cross-server exfiltration demonstrated (Invariant Labs) | research | E, C |
| May 2025 | GitHub MCP prompt injection leaks private repos in a demonstration (Invariant Labs) | research | E, T |
| Jun 2025 | Asana MCP cross-tenant exposure | incident | A, H |
| Jul 2025 | mcp-remote CVE-2025-6514 (Critical); 1,862 MCP servers found exposed online, all 119 checked listing tools without authentication (Knostic); Supabase/Cursor token leak demonstrated | research | K, A, E |
| 2025 | Cursor MCPoison CVE-2025-54136; Filesystem server CVE-2025-53109/53110 | research | C |
| Sep 2025 | postmark-mcp, the first malicious MCP server seen in the wild (hidden BCC) | incident | G, E, C |
| Jan 2026 | Anthropic Git server CVE-2025-68143/44/45 chain publicised (fixed in 2025.9.25 and December 2025) | research | K, C |
| Apr 2026 | OX "Mother of all AI supply chains" STDIO execution disclosures | research | C |
| Jun 2026 | Enterprise-Managed Authorization extension goes stable | specification | A |
| Jul 2026 | MCP 2026-07-28 specification: stateless core, authorization hardening | specification | A |
| Aug 2026 | Shai-Hulud payload delivered via an MCP Registry entry (OX) | incident | C, G |
| Sep–Oct 2026 | OX study of 15,465 registry servers; CSA governance note | research | G, H |
| Nov 2026 | OX: tool poisoning/prompt injection in 22% of flagged servers | research | E |

## Sources

- Simon Willison, "The lethal trifecta for AI agents" (16 Jun 2025): https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
- OWASP MCP Top 10 (beta): https://owasp.org/www-project-mcp-top-10/
- MCP Security Best Practices: https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices
- MCP 2026-07-28 changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog
- MCP Enterprise-Managed Authorization: https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization
- Cloud Security Alliance, "MCP Security Crisis" research note (May 2026; also the source for Koi Security's postmark-mcp estimate, as Koi's original post now redirects elsewhere): https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-security-crisis-20260504-csa-styled/
- Cloud Security Alliance, "15,465 MCP Servers and No Consistent Governance Signal" (Oct 2026): https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-marketplace-governance-ox-20261007-csa/
- OX Security, "Shai-Hulud Outbreak Debrief: The Worm Evolves into MCP": https://www.ox.security/blog/shai-hulud-outbreak-debrief-the-worm-evolves-into-mcp/
- OX Security research release, "AI Agents Are Taking Orders From Strangers" (23 Nov 2026): https://finance.yahoo.com/technology/ai/articles/ai-agents-taking-orders-strangers-150000503.html
- Knostic, "Mapping MCP Servers" study (17 Jul 2025): https://knostic.ai/blog/mapping-mcp-servers-study
- OSV CVE-2025-68143 (mcp-server-git, fixed in 2025.9.25): https://osv.dev/vulnerability/CVE-2025-68143
- OSV GHSA-6xpm-ggf7-wc3p (mcp-remote, CVE-2025-6514): https://osv.dev/vulnerability/GHSA-6xpm-ggf7-wc3p
- GitHub MCP server configuration (read-only, toolsets, lockdown): https://github.com/github/github-mcp-server/blob/main/docs/server-configuration.md
- Zealynx, MCP breach index 2025–2026 (incl. Asana cross-tenant exposure): https://www.zealynx.io/research/adversarial-security/mcp-breach-index-2025-2026
- Incident roundup, "The State of MCP Security 2026": https://dev.to/luckypipewrench/the-state-of-mcp-security-2026-incidents-attack-patterns-and-defense-coverage-2h45
