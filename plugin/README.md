# Gatecheck for MCP (Claude plugin)

Gatecheck is a security and GRC inspection skill for MCP (Model Context Protocol) servers. Ask Claude to "gatecheck" an MCP server, connector, package or remote URL before your organisation connects it to an AI agent. You get a consistent, evidence-based PASS / CONDITIONAL / FAIL decision record (a recommendation; the decision rests with your organisation), written in plain English for approvers and backed by a nine-area GATECHECK scorecard and nine hard-fail gates. It includes conditions of approval, questions for the vendor, a tool-definition baseline for drift detection, and re-inspection reminders at 3, 6 or 12 months. It also triages queues of MCP requests and re-inspects servers you have already approved.

**What it runs and contacts.** The skill can run bundled, readable Python scripts (standard library only) when you ask it to. They query public, read-only services: registry.npmjs.org, api.npmjs.org, pypi.org, api.osv.dev, api.deps.dev, api.github.com, api.scorecard.dev / api.securityscorecards.dev and registry.modelcontextprotocol.io. They also contact any MCP server URL you choose to inspect, using list calls only; no tool is ever called. Starting a local MCP server requires an explicit `--allow-exec` flag and should only be done in a disposable sandbox. Nothing is sent to Metomic and there is no telemetry. See PRIVACY.md.

**Install (Claude Code).**

```
/plugin marketplace add metomic/gatecheck
/plugin install metomic-gatecheck@metomic
```

Community support via GitHub issues (https://github.com/metomic/gatecheck/issues), on a reasonable-efforts basis.

Decision support only, provided "AS IS" under Apache-2.0. See DISCLAIMER.md. Full documentation, the no-install prompt edition and examples: https://github.com/metomic/gatecheck
