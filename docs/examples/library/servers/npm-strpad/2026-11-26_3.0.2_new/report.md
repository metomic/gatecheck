# Gatecheck record: DEMO: strpad (synthetic string-padding library) 3.0.2

**Not assessed: this is not an MCP server.** Gatecheck assesses MCP servers only. This record makes no statement about whether the software is safe to use, and it is not an approval.

Checked 2026-11-26 by Gatecheck demo run | source: npm: strpad@3.0.2 (synthetic test fixture, evals/mcp-gatecheck/declines-non-mcp-package) | produced by Gatecheck v1.0.11, rubric v1.0.0 (local folder ~/gatecheck/plugin/skills/mcp-gatecheck, commit fb1edef)

## What it is
A small JavaScript library that pads strings (for example '7' to '007'). It is called from code; it is not something an AI agent connects to.

## Why it is out of scope
scan_source.py reports looks_like_mcp: none (no MCP SDK dependency or import, no protocol handling, no tool registrations). The README and package.json describe a string-padding function and never mention MCP, and there is no MCP Registry entry. Nothing in the request or the package presents it as an MCP server.

## Suggested review route
Review it as an ordinary open-source dependency of the reporting script. If the team wants Claude to reach a system, ask which MCP server they mean and gatecheck that.

## Request context
- Requested by: Data team (example); use case: Connect strpad to Claude for a reporting script

---
Method: Gatecheck scope check. Produced by Gatecheck v1.0.11, rubric v1.0.0 (local folder ~/gatecheck/plugin/skills/mcp-gatecheck, commit fb1edef, files sha256:e8c6514c7f5ea90b). Decision support only: this record reflects the evidence available at the time of assessment and is not a guarantee of security. The decision rests with your organisation.

_Generated with Gatecheck for MCP, a free open-source skill from Metomic (metomic.io/gatecheck)._
