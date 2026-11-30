# Gatecheck report library

One folder per MCP server under `servers/`, one dated folder per run. `runs.jsonl` lists every run; `register.csv` has one row per server. This index is rebuilt automatically.

| Server | Latest verdict | Score | Version | Assessed | Next review | Review status | Baseline | Gatecheck | Report |
|---|---|---|---|---|---|---|---|---|---|
| mcp-atlassian (community Jira/Confluence server) (`pypi-mcp-atlassian`) | CONDITIONAL | 60 | 0.24.8 | 2026-11-25 | 2027-02-25 | - | no | v1.4.1 local | [report](servers/pypi-mcp-atlassian/2026-11-25_0.24.8_new/report.html) |
| DEMO: mail-sender-mcp (synthetic look-alike) (`npm-postmark-mcp-lookalike`) | FAIL | 0 | 1.0.16 | 2026-11-25 | on resubmission | - | no | v1.4.1 local | [report](servers/npm-postmark-mcp-lookalike/2026-11-25_1.0.16_new/report.html) |
| DEMO: strpad (synthetic string-padding library) (`npm-strpad`) | NOT_ASSESSED |  | 3.0.2 | 2026-11-26 | n/a | - | no | v1.4.1 local | [report](servers/npm-strpad/2026-11-26_3.0.2_new/report.html) |

The review status is as of the last time this index was rebuilt. For an up-to-date summary, run `library.py list --table`.
