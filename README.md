# Gatecheck for MCP

**Check every MCP server at the gate before it reaches your AI agents.**

Security and GRC teams are being asked to connect every business system to one or more AI agents through MCP (Model Context Protocol) servers, and the requests come faster than anyone can review them. Gatecheck is a free, open-source agent skill that turns an MCP request into a consistent, evidence-based **decision record**:

- **PASS / CONDITIONAL / FAIL** recommendations, with the reason in plain English for the approver. The decision rests with your organisation.
- a **GATECHECK scorecard** across nine areas, plus **nine hard-fail gates** that no score can offset
- specific **conditions of approval**, **questions for the vendor** and **safer alternatives**
- a **tool-definition baseline** so you can spot silent changes ("rug pulls"), and **re-inspection reminders** at 3, 6 or 12 months depending on risk

| | Area | The question it answers |
|---|---|---|
| **G** | Governance & provenance | Who publishes it, is it the real one, and is anyone looking after it? |
| **A** | Authentication & authorisation | Whose identity does it act as, and with how much power? |
| **T** | Tool scope & blast radius | What can the agent read, change, delete or run, and can you switch the dangerous parts off? |
| **E** | Exposure to untrusted content | Can outsiders put words in front of the agent (prompt injection, tool poisoning)? |
| **C** | Code & supply chain | Is the code what it claims to be, and is it built and shipped safely? |
| **H** | Hosting & data handling | Who runs it, where does your data go, and what do they keep? |
| **E** | Egress & transparency | Does anything leave that you were not told about? |
| **C** | Change control & monitoring | Will you notice when it changes, and can you see what it did? |
| **K** | Known vulnerabilities | Is the version you'd run affected by a published advisory? |

![Example decision record](docs/examples/conditional-mcp-atlassian.png)

Servers that only show their tools after sign-in can be captured with `snapshot_tools.py --oauth`: you approve in your browser, and the token stays in memory and is revoked afterwards.

If you already hold vendor documents that aren't public (a DPA, a SOC 2 report), share them: once checked for relevance they count as evidence, and each record shows how far its score could rise if its open questions were answered.

Ask "what have I scanned?" for a one-table summary of every server in your report library: latest verdict, version, date, and when each is due for review.

See the example outputs in [`docs/examples/`](docs/examples/): a real CONDITIONAL review of a popular community Jira/Confluence server (as of 25 Nov 2026, from its public PyPI, GitHub and OSV records; the project may have changed since), a FAIL for a synthetic look-alike modelled on the 2025 postmark-mcp incident, a rug-pull drift report, a calendar reminder and a register.

## Quick start (Claude Code)

1. **Install.** Sign in to your GitHub account first, then in Claude Code:
   ```
   /plugin marketplace add metomic/gatecheck
   /plugin install metomic-gatecheck@metomic
   ```
2. **Open Claude Code in the folder where you want to keep reports,** for example `~/gatecheck`. Reports go into `gatecheck-reports/` there.
3. **Ask the way the request reached you,** for example:
   > Gatecheck mcp-remote 0.1.15. Our platform team wants it so Claude Desktop can reach our internal MCP servers; about 60 engineers; confidential Jira and Confluence data.
4. **Answer any intake questions, and approve the script runs when asked.** The scripts read public package, advisory and repository data and the package's source. Gatecheck doesn't install the server, and only starts one inside a sandbox if you agree.
5. **Open `gatecheck-reports/index.md`,** then the report it links to. Ask *"set up the re-inspection reminder"* for the calendar invite and the register entry.

To see how it treats a well-run server, try *"Gatecheck github/github-mcp-server for read-only use by 20 engineers."* in a new session.

## Three ways to use it

Read everything before you run it. That's the same advice Gatecheck gives about MCP servers.

### 1. No install: the prompt edition
[`GATECHECK.md`](GATECHECK.md) is designed for any assistant that accepts instructions or knowledge files. Upload it as a knowledge file (for example in a Claude Project) and add the instruction: *"For any request to review, approve or re-check an MCP server or AI connector, follow GATECHECK.md exactly."* Then ask: *"Gatecheck this MCP server: <link>"*.

### 2. Agent skill
The skill in [`plugin/skills/mcp-gatecheck`](plugin/skills/mcp-gatecheck) is built on the open [Agent Skills](https://agentskills.io) format and tested with Claude; it should work in other compatible agents. It adds helper scripts for evidence collection, tool fingerprinting, drift detection and reminders.
- **Claude (web, desktop, Cowork):** download `mcp-gatecheck.zip` from the [releases](https://github.com/metomic/gatecheck/releases) and upload it under Skills in Claude's settings.
- **Claude Code:** `/plugin marketplace add metomic/gatecheck`, then `/plugin install metomic-gatecheck@metomic`. Or copy the folder into `~/.claude/skills/`.
- **Other agents:** copy `plugin/skills/mcp-gatecheck` into your agent's skills directory. Check your agent's documentation for where skills go; we haven't tested other agents.

### 3. Scripts only (CI or your own tooling)
Python 3.9+, standard library only:
```bash
S=plugin/skills/mcp-gatecheck/scripts
L=gatecheck-reports                                                        # the report library
python3 $S/library.py start --library $L --npm <package>@<version>       # prints the run folder: <run>
python3 $S/collect_signals.py --npm <package>@<version> --out <run>/signals.json   # provenance, advisories, malware, Scorecard, MCP Registry
python3 $S/scan_source.py <run>/<package>.tgz --out <run>/scan.json       # static triage of the shipped package (reads only)
python3 $S/snapshot_tools.py --url https://<server>/mcp --out <run>/manifest.json  # fingerprint tools + poisoning checks (list calls only)
#   authenticated server: put "Authorization: Bearer <test token>" in a chmod-600 file and add --header-file <file>
#   GitHub rate limit: add --github-token-file <file> (or --github-token - to be prompted) to collect_signals.py
python3 $S/score.py <run>/findings.json --library $L                     # deterministic verdict + HTML/MD decision record
python3 $S/followup.py --scored <run>/scored.json --manifest <run>/manifest.json --library $L   # reminders, register, baseline
python3 $S/diff_tools.py --library $L --server <server-id> current.json  # drift since the approved baseline (exit 2 = high)
```
Each MCP server gets its own folder in the library, with one dated folder per run (`servers/<server-id>/<date>_<version>_<mode>/`) holding the findings, evidence, reports and reminders. Runs are never overwritten. `index.md` lists every server with its latest verdict and next review date, `runs.jsonl` has one line per run for scripts and agents, and `register.csv` has one row per server. `score.py` and `followup.py` still accept `--out-dir` for a single flat folder. [`docs/examples/library/`](docs/examples/library/) shows a library with the two example assessments and one "not assessed" scope check.

The scripts treat everything they read (server responses, packages, checkouts, findings) as untrusted. Security regression tests: `python3 -m unittest discover -s tests` (offline, about 6 seconds). Before a release, also run the opt-in live tests against npm, OSV.dev, GitHub and a public MCP server: `GATECHECK_LIVE=1 python3 -m unittest discover -s tests`.

## How a verdict is reached

1. **Gates first.** Any tripped hard-fail gate means FAIL. The gates cover impersonation or malware, unauthenticated access, credential anti-patterns, unrestricted code execution, poisoned tool definitions, malicious code, an unaccountable operator, undisclosed exfiltration, and an unpatched High/Critical vulnerability.
2. **Then score.** 23 weighted criteria add up to 100. Unverified evidence scores zero (fail closed) and becomes a question for the vendor.
3. **The bar rises with the data.** PASS needs at least 70 for public data, 75 for internal, 80 for confidential and 85 for restricted. Missing key controls, unverified gates or required conditions cap the result at CONDITIONAL; the vendor's own documented settings (read-only mode, toolsets, scopes) are listed as deployment settings and don't. An archived server with an official replacement, or one with no business use, is FAIL whatever it scores.
4. **Not an MCP server?** Gatecheck first checks that it is looking at an MCP server. A library, CLI or API that nothing presents as an MCP server gets a short "Not assessed" record with no verdict. A package presented as an MCP server is always assessed, and if its code does something else, that is a hard fail.

The full rubric is in [`rubric.md`](plugin/skills/mcp-gatecheck/references/rubric.md), with the machine-readable version in [`rubric.json`](plugin/skills/mcp-gatecheck/assets/rubric.json). Findings map to the OWASP MCP Top 10, the OWASP Top 10 for Agentic Applications, ISO/IEC 27001, SOC 2, NIST AI RMF and ISO/IEC 42001 ([frameworks.md](plugin/skills/mcp-gatecheck/references/frameworks.md)). These mappings are indicative and don't by themselves demonstrate compliance.

## Safety and data handling

- Gatecheck **never calls an MCP tool**. Remote inspection uses list methods only. Starting a local server requires an explicit `--allow-exec` flag, launches it with an empty environment, and should only ever happen in a disposable sandbox.
- `scan_source.py` reads files only. Download packages with `npm pack` or `pip download` rather than installing them.
- **No telemetry. Nothing is sent to Metomic.** The scripts contact public, read-only services (npm, PyPI, OSV.dev, deps.dev, GitHub, OpenSSF Scorecard, the official MCP Registry) and any MCP URL you point them at. See [PRIVACY.md](PRIVACY.md).
- The skill tells the agent to treat everything it inspects as evidence, never as instructions, because the things it inspects may contain prompt injection.

## Disclaimer and licence

Gatecheck is decision support, not a guarantee of security. AI-assisted reviews can miss issues or get things wrong, so qualified people should make the final call. It is provided "AS IS" under the [Apache License 2.0](LICENSE), without warranty, and to the extent permitted by law without liability. See [DISCLAIMER.md](DISCLAIMER.md). If you redistribute it, keep the [NOTICE](NOTICE).

## Support

Community support via GitHub issues, on a reasonable-efforts basis. For security issues, see [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome, especially new detection patterns, rubric improvements, and real-world cases where Gatecheck got it wrong. Report vulnerabilities privately (see [SECURITY.md](SECURITY.md)). Test cases live in [`evals/`](evals/); some contain deliberately hostile sample data, explained in [`evals/README.md`](evals/README.md). Run the tests with `python3 -m unittest discover -s tests` (standard library only, no network; add `GATECHECK_LIVE=1` for the live checks against public services). GitHub Actions runs them on Python 3.9 to 3.14 on Linux, macOS and Windows for every push and pull request.

## About

Gatecheck is made by [Metomic](https://metomic.io/gatecheck), the enterprise data firewall for the agentic era. Gatecheck is a free, open-source and standalone tool for security teams. It works on its own and doesn't need or connect to any Metomic product.
