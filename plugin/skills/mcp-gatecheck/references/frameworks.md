# Framework mapping (for auditors and control owners)

Gatecheck gives you evidence for controls you probably already have. The mappings below are indicative. Confirm them against your own control library.

## By GATECHECK area

| Area / gate | OWASP MCP Top 10 (2025, beta) | OWASP Top 10 for Agentic Applications (2026) | ISO/IEC 27001:2022 Annex A | SOC 2 (TSC) |
|---|---|---|---|---|
| **G** Governance & provenance; GATE-G | MCP04 Supply chain; MCP09 Shadow MCP servers | ASI04 Agentic supply chain | 5.9 Inventory; 5.19–5.22 Supplier relationships & monitoring | CC9.2 Vendor risk |
| **A** Authentication & authorisation; GATE-A1, GATE-A2 | MCP01 Token mismanagement; MCP02 Privilege escalation via scope creep; MCP07 Insufficient authN/authZ | ASI03 Identity & privilege abuse | 5.15 Access control; 5.17 Authentication information; 8.2 Privileged access; 8.5 Secure authentication | CC6.1, CC6.2, CC6.3 |
| **T** Tool scope; GATE-T | MCP02 Scope creep; MCP05 Command injection & execution | ASI02 Tool misuse; ASI05 Unexpected code execution | 8.3 Information access restriction | CC6.3, CC6.8 |
| **E** Exposure to untrusted content; GATE-E | MCP03 Tool poisoning; MCP06 Prompt injection via contextual payloads; MCP10 Context injection & over-sharing | ASI01 Agent goal hijack; ASI06 Memory & context poisoning; ASI09 Human-agent trust exploitation | 8.7 Protection against malware; 8.23 Web filtering | CC6.6, CC6.8 |
| **C** Code & supply chain; GATE-C | MCP04 Supply chain & dependency tampering; MCP05 Command injection | ASI04 Agentic supply chain; ASI05 Unexpected code execution | 5.21 ICT supply chain; 8.25 Secure development life cycle; 8.28 Secure coding | CC8.1, CC6.8 |
| **H** Hosting & data handling; GATE-H | MCP10 Context over-sharing | ASI07 Insecure inter-agent communication (hosted relays) | 5.23 Cloud services; 5.34 Privacy & PII | CC9.2; Confidentiality C1.1 |
| **E** Egress & transparency; GATE-EG | MCP04 Supply chain (exfiltrating packages); MCP10 Over-sharing | ASI02 Tool misuse (exfiltration) | 8.12 Data leakage prevention; 8.20–8.22 Network security & segregation | CC6.7 |
| **C** Change control & monitoring | MCP08 Lack of audit & telemetry; MCP03 (rug pulls) | ASI08 Cascading failures; ASI10 Rogue agents | 8.15 Logging; 8.16 Monitoring; 8.32 Change management; 5.22 Supplier change management | CC7.1, CC7.2, CC8.1 |
| **K** Known vulnerabilities; GATE-K | MCP04 Supply chain | ASI04 Agentic supply chain | 8.8 Management of technical vulnerabilities | CC7.1 |

## AI management and risk frameworks

- **NIST AI RMF 1.0.** GOVERN 6.1 (policies for third-party AI risks) is met by the Gatecheck policy and rubric. MAP 4.1–4.2 (mapping risks of third-party components) are met by the intake, archetype and trifecta analysis. MEASURE 2.7 (security and resilience evaluated) is the decision record itself. MANAGE 3.1 (third-party risks regularly monitored) is met by re-inspection, drift monitoring and the register.
- **ISO/IEC 42001:2023.** Annex A groups A.10 (third-party and customer relationships), A.6 (AI system life cycle) and A.9 (use of AI systems) are evidenced by the register, decision records, conditions of approval and re-inspection schedule.
- **Financial services.** Where hosted MCP servers support important business services, treat them as ICT third-party arrangements under your operational-resilience rules (e.g. EU DORA, PRA SS2/21 in the UK). Gatecheck records are inputs to that process, not a substitute for it.

## Evidence an auditor can sample

For each approved server: the decision record (HTML/MD) with the rubric version, the `.scored.json`, the tool baseline fingerprint, the register row, evidence of conditions being implemented (e.g. a config screenshot or gateway policy export), and re-inspection records on or before the due dates.

Note: OWASP MCP Top 10 entries are cited by ID and title only. The OWASP project is in beta and categories may change. See https://owasp.org/www-project-mcp-top-10/.
