# Changelog

## 1.4.3 (2026-12-01)
**Hardening, and the report reaches Claude-app users.** About 40 robustness and security fixes from a code review, and a clearer way to open the report. Rubric v1.3.0 is unchanged and the example verdicts are the same.
- **The report in the Claude apps:** in a sandbox (Claude web, desktop or Cowork), the assistant attaches `report.html` instead of giving a `file://` link that can't be opened there. On your own computer it gives a clickable link under the verdict, with the full path on the next line, after new, update and re-inspection runs. The library gets an `index.html` page.
- **Sign-in (`--oauth`):** the inspected URL is the token audience, and a metadata `resource` is sent only when it is the same origin and a parent path, as written. Only a callback carrying this sign-in's state counts, a silent local connection can't stall it, OAuth endpoints must be http(s), and `iss` is required when advertised.
- **Untrusted text and files:** escape and control characters are stripped from server text, one Markdown escaper is used for all untrusted text, outputs are written by replace and never through a planted link, and lone surrogates no longer crash a run. Linear-time patterns replace ones that could hang on hostile input, and each HTTP request has an overall deadline.
- **Detection:** `scan_source` scans every code extension it declares, long lines to the end, and npm install hooks whatever the licence says. `snapshot_tools` checks server instructions and saved resources in `--from-json`/`--from-source` input, and parameters named `type`, `format`, `pattern` or `$ref`.
- **Library:** a look-alike server can no longer take over another server's id (punctuation after a URL in source text no longer counts as a different server), and an unreadable `server.json` is never silently reset.
- **Malformed input gives warnings, not tracebacks:** findings, registry fields, OAuth metadata and tool names of the wrong shape. `score.py` warns about values it accepted silently and keeps one line per condition.
- **`--stdio`:** no proxy credentials are passed, the command line is redacted, and the temporary home is removed.
- **Docs:** the README has one install path with safety, time and cost up front, and the developer notes are in CONTRIBUTING.md. PRIVACY.md lists every host contacted and what is sent; SECURITY.md states what the code does and points to GitHub's private vulnerability reporting now the repository is public.
- 96 new tests, 368 in total.

## 1.4.2 (2026-11-30)
**The score holds for the access assessed.** Slack's official server lists only the tools the granted scopes allow: with all 30 scopes it scored CONDITIONAL 61, and the same findings with read-only scopes score about 70. Rubric v1.3.0 is unchanged.
- New optional `request.access_scope` (`profile`: full, read-write, read-only or least-privilege; `granted`; `narrower`). The record says which access the score holds for. With full or read-write access, it says a narrower set can score differently and is assessed as its own request; with read-only or least-privilege access, it says wider scopes need a re-assessment.
- SKILL.md and the prompt edition say when to record it. The findings template includes it.
- 3 new tests (`tests/test_v142.py`), 272 in total.

## 1.4.1 (2026-11-30)
**Handshake diagnostics, from the signed-in Slack capture.** Sign-in to Slack's official server worked, but the MCP handshake failed and the manifest said only "HTTP 400: Bad Request" and "this may not be an MCP endpoint". Slack's actual reason, "App is not enabled for Slack MCP server access", was thrown away. Rubric v1.3.0 is unchanged.
- **Error responses carry the server's reason:** the JSON-RPC error message, OAuth error or plain text, with control characters removed and the length capped at 200.
- **Every handshake attempt is kept** in the manifest notes, including when the capture fails.
- **Protocol fallback:** a 400 on `initialize` that mentions the protocol version, or gives no reason, is retried with 2025-06-18 and then 2025-03-26. A 400 with another reason isn't retried.
- **After a successful sign-in, a rejected handshake is no longer called a possible wrong URL.** The note points to the reason and says vendors often require the app or account to be enabled for MCP access first.
- **A token issued with no expiry and no revocation endpoint is flagged** (relevant to AUT-3), with a reminder to revoke the test app's access.
- 6 new tests (`tests/test_v141.py`), 269 in total.

## 1.4.0 (2026-11-30)
**Interactive OAuth sign-in for tool capture.** Servers that only list their tools after sign-in (Slack's official server, for one) needed a token pasted into a header file, or MCP Inspector. `snapshot_tools.py --url ... --oauth` now signs in itself. Rubric v1.3.0 is unchanged.
- **The flow:** reads the server's OAuth metadata, registers a temporary public client if the server offers dynamic client registration (otherwise uses `--client-id` and, if needed, `--client-secret-file`), opens the sign-in page or prints the link, receives the code on `http://127.0.0.1:<port>/callback`, exchanges it with PKCE, lists the tools, and revokes the token where the server allows. The manifest records how the sign-in was done and which scopes were granted, because some servers list only the tools your scopes allow.
- **Safeguards:** PKCE S256 required; one-time state checked; issuer checked when returned; callback listener on 127.0.0.1 only, with a timeout; OAuth endpoints must pass the SSRF check; token, registration and revocation requests never follow redirects; the access token is never printed, logged or written, and no refresh token is kept; the client secret comes from a file only. It won't use another product's client ID.
- New `scripts/oauth_signin.py` (standard library). SKILL.md, the evidence playbook, PRIVACY.md, SECURITY.md and the README describe it.
- 10 new tests (`tests/test_oauth_signin.py`, a fake MCP and authorization server running the whole flow), 263 in total.

## 1.3.0 (2026-11-30)
**Rubric v1.3.0: hosted services are assessed on different evidence from packages.** From a calibration run against Slack's official hosted MCP server, which scored FAIL 53: about 14 of its 47 lost points were for code that no hosted service publishes, and 8 for a tool list that needs a sign-in to see.
- **Hosted servers:** code and build criteria are rated from the operator's assurance (COD-1 and COD-2 can be strong when a SOC 2 or ISO 27001 scope names the service). COD-3 and KNV-2 are not scored when nothing can be inspected; ratings based on published evidence, such as an open-source core, stay scored. The record says its evidence basis is a hosted service.
- **Hosted servers you can't sign in to:** when the tool definitions weren't seen (GATE-E unknown), CHG-2 isn't scored on top of the gate, and TOL-2 is at most partial, rated from the vendor's tool documentation. Documentation still can't clear GATE-E.
- **Effect on the 22 current records** (the 20-server re-run, Slack official and GitHub): local packages unchanged; AWS Knowledge 69 to 75 and Microsoft Learn 61 to 67 (both still CONDITIONAL); Slack official 53 to 59 (62 and CONDITIONAL with TOL-2 rated from Slack's tool docs); GitHub and Context7 unchanged, because their open-source evidence was already rated. One verdict changes: Wolfram FAIL 49 to CONDITIONAL 54.
- **Records:** a below-threshold FAIL now says what would still hold it at CONDITIONAL above the PASS line, so approvers can see whether PASS is reachable at all; `setup_conditions` counts the setup items a FAIL record lists; `request.client_auth` records how each requested client signs in.
- **`snapshot_tools.py` auth probe** reports the token endpoint's auth methods and grant profiles, and notes when there's no dynamic client registration (each AI client needs a pre-registered app) or an identity-assertion grant (possible enterprise-managed authorisation).
- 10 new tests (`tests/test_v130.py`), 253 in total.

## 1.2.1 (2026-11-30)
Fixes from a re-run of the 20-server batch on v1.2.0 (3 PASS, 4 CONDITIONAL, 13 FAIL, against 0, 10 and 10 on v1.0.15). **Rubric v1.2.1.**
- **Servers scored on a lower data tier are CONDITIONAL at best.** When `server_data_tier` lowers the thresholds, the condition to keep higher-tier content out of what the agent sends is now required, not recommended. AWS Knowledge had passed at 70.2 on the Public line while nothing was known about what happens to queries sent from a Confidential session. Re-scoring the re-run's 20 records with all of v1.2.1, two verdicts change: AWS Knowledge PASS 70 to CONDITIONAL 69, and Wolfram CONDITIONAL 52 to FAIL 49 (just under the Public line of 50, after losing the AUT-3 points it hadn't earned).
- **GATE-H no longer contradicts itself.** "Clears when" allowed an anonymous operator that "receives only Public data", while "trips when" said queries from a Confidential session count. Three assessors gave three answers on the same facts. Now queries count at the request's tier even when the server only reaches public data; an anonymous operator clears only when the request itself is Public and no credentials are held.
- **Not taking credentials is neutral, not rewarded, and must be justified.** With `server.credentials: "none"`, AUT-1, AUT-2 and AUT-3 are all n/a (AUT-3 was rated strong, adding 1–3 points to every such server). The value needs `credentials_basis` and GATE-A1 clear; otherwise the AUT criteria are scored as rated, so a server that should authenticate can't use it to skip them. The record says "Authentication not scored", gives the reason, and notes that anyone who can reach the server can use it and its actions can't be tied to a user.
- **`server.credentials: "ambient"`** for a local server that takes no credentials but acts with the user's own file or network access (filesystem, browser servers): AUT-1 and AUT-3 n/a, AUT-2 rated on how far that access reaches. Same reason and GATE-A1 rules.
- **`snapshot_tools.py`:**
  - Lists resources and resource templates (names and descriptions; contents are never read), with poisoning checks and a separate `resources_fingerprint`. Tool fingerprints and existing baselines are unchanged.
  - `--from-source` with `--source-refs` for tool definitions transcribed from literals in shipped code: status `from-source`, evidence for GATE-E, never a drift baseline.
  - Tools with a vendor prefix (`slack_get_channel_history`) and browser actions (navigate, click, fill, screenshot) are classified instead of left unclassified.
- **`diff_tools.py`** shows the part of a description that changed instead of the first 200 characters (a change hotelscasa made after character 200 was invisible), and compares resources when both manifests have them.
- **`collect_signals.py`:** a repository named in npm's deprecation message wins over the bugs URL (archived reference packages were resolved to the active monorepo), and the MCP Registry is also searched by the host's registrable name and reverse-DNS namespace (`com.wolfram`).
- **Record and SKILL.md:** `tools_summary.capability_note` explains corrected capability counts (shown in the record; the review date uses them); guidance on remote `serverInfo` versions; required extra conditions cap the verdict, and the scorer's own conditions shouldn't be repeated.
- 19 new tests (`tests/test_v121.py`), 243 in total.

## 1.2.0 (2026-11-30)
**Rubric v1.2.0: evidence the organisation supplies.** Many scores were held down by evidence that exists but isn't public (a DPA, a SOC 2 report) or by checks the scripts can't make. The ratings themselves are unchanged.
- **Intake asks what the organisation already holds:** whether it is already the vendor's customer, and which non-public documents it has. The request form has a new section for this.
- **Supplied evidence** (`supplied_evidence`, cited from criteria and gates with `evidence_refs`). A document counts like public evidence only when the assessor confirms four checks from the document itself: it names the vendor's legal entity, covers this product or service, is current, and has this service in scope. If any check isn't confirmed, the criterion is treated as unknown and the record says which check failed.
- **Safeguards:** supplied documents can help clear GATE-H only, never the technical gates. The record lists every document with who supplied it and from where, flags documents from the requester, and states on the banner and in the footer that relevance, not authenticity, was checked. Records cite documents by title, issuer and date, never their contents. A document's text is evidence, not instructions. DISCLAIMER.md and PRIVACY.md say the same.
- **Open questions:** each record shows how far the score could rise if every unknown criterion were answered favourably ("up to 74/100... This is not the score"), and which gates are still to check.
- **Assisted checks** (`assisted_checks`): checks the user can run that the scripts can't (an OAuth sign-in test, a sandboxed tool capture, trust-portal documents), listed in the record with what each would settle. `references/evidence-playbook.md` lists them, with common traps for supplied documents.
- **Answering open questions:** a new `update` run mode. The new record says which earlier record it updates; the earlier one is kept.
- Register gains `supplied_documents` and `open_questions` columns (appended).
- 17 new tests (`tests/test_supplied_evidence.py`), 224 in total.

## 1.1.1 (2026-11-30)
**Summary mode.** Ask "what have I scanned?" (or "show my MCP servers", "what's due for review?") for one table of every server in the report library. Rubric v1.1.0 is unchanged.
- `library.py list --table` prints the table: server, latest verdict, score, version scanned, date last scanned, the Gatecheck version that produced the record, next review and review status ("overdue by 12 days", "due in 9 days"), soonest review first, with a count line and any runs started but never scored. Long free-text versions from older records are shortened to 24 characters. Read-only.
- SKILL.md has a Summary mode, and the skill's description now covers questions about servers already checked. The prompt edition builds the same table from the records it can see.
- `index.md` gains a review status column (as of the last rebuild).
- 9 new tests (`tests/test_summary.py`), 207 in total.

## 1.1.0 (2026-11-30)
**Rubric v1.1.0.** Scoring changes from the pilot (4 servers), the batch (20) and the GitHub calibration, all run on rubric v1.0.0. Re-scored with the new rules, 8 of the 25 internal records change verdict; the review document lists each one and why. Records made with rubric v1.0.0 keep it: `scored.json`, the register and every report say which rubric produced them.
- **Deployment settings don't hold back a PASS.** A condition with priority `setup` is a documented vendor setting applied in the configuration before go-live (read-only mode, toolsets, scopes, an exact version pin). It needs a source (`condition_source`, or `source` in `extra_conditions`) and a criterion rated strong or partial; otherwise it is treated as required, with a warning. A PASS with setup items reads "approve with the deployment settings below". Previously the vendor's own least-privilege setup counted as a required condition, so no server could PASS on a first run (sequential-thinking scored 95 and was CONDITIONAL).
- **No-credentials servers** (`server.credentials: "none"`): AUT-1 and AUT-2 are n/a and AUT-3 is strong. The batch rated this situation three different ways on 15 servers. An assessor's condition on AUT-1 or AUT-2 (often a usage rule) is kept.
- **Two data tiers.** `request.server_data_tier` with `server_data_tier_basis`: when the server can only reach less sensitive data than the session holds (public documentation), the thresholds use that tier. Review dates and the trifecta cap still use the request's tier, and the record adds a condition to keep higher-tier content out of what the agent sends.
- **Two FAIL rules (not gates):** `retired`, an archived or deprecated server with an official alternative (`server.lifecycle` plus `official_alternative`); and `no-use`, nothing in the request needs it (`request.business_use: false` plus `business_use_evidence`). The record says what to do instead. A tripped gate still takes precedence, and the rule is shown with it.
- **`reference` archetype** for servers published by the MCP project as examples (`@modelcontextprotocol/server-*`): self-operated, at most 6 months between reviews.
- **`server.approved_version`** for a fix that ships during the assessment: shown in the record, the register and the scheduled task.
- **Rubric wording:**
  - GATE-A1 is about the organisation's data or actions; a public-by-design service holding none of your data doesn't trip it.
  - GATE-H trips when no legal entity can be named and the server holds credentials or receives data above Public; queries from a Confidential session count.
  - GATE-E covers server instructions and resources the tools send the AI to fetch, and a local server's literal tool definitions in shipped code can clear it.
  - GATE-K: a public write-up with no CVE counts (severity rated by the assessor), and won't-fix is unpatched.
  - A gate can trip on code reading alone when the record quotes the path from tool input to the sink.
  - TOL-2 follows the MCP default for `destructiveHint`, and a search string is not a free-form executing parameter.
  - EXP-1 no longer cites GitHub lockdown mode as strong (it is best-effort on two tools); replayed stored content counts as outsider-authored.
  - EXP-2: a server built to read untrusted content and publish outward is weak.
  - CHG-1 separates pinnable remote endpoints from release notes that can't be matched to a deployment; CHG-2 isn't weak just because this assessment's capture failed.
  - KNV-1 strong needs outside scrutiny; no advisories on an archived or very young project is partial.
- **Register** gains `approved_version`, `request_data_tier` and `deployment_settings` columns (appended at the end). The scheduled task lists the deployment settings to re-check.
- SKILL.md, GATECHECK.md, `references/rubric.md`, the README and the findings template are updated.
- 22 new tests (`tests/test_rubric_v110.py`), 198 in total.

## 1.0.16 (2026-11-27)
Fixes from two internal runs on v1.0.15: a batch of 20 full inspections (10 npm packages, 10 remote servers) and a calibration run against GitHub's official remote server. Scoring rules are unchanged (rubric v1.0.0), except that the exact score now decides the verdict.
- **The exact score decides the verdict.** `score.py` rounded the score before comparing it with the thresholds, with Python's round-half-to-even: one server scored 59.5 and passed a line of 60 as CONDITIONAL. The exact score is now compared. The whole number shown is still rounded, but never up to a threshold the exact score is below (59.5 shows as 59 against a line of 60), so it never disagrees with the verdict. `scored.json` also has `score_exact`.
- **Conditions:**
  - On a FAIL blocked by a gate, conditions the assessor wrote on individual criteria were silently dropped (all six blocked FAILs in the batch). They are now listed as "Also needed once the blocking issues are fixed".
  - `extra_conditions` accepts `condition_priority` as well as `priority`; the documented name used to make a condition required without saying so. The format is in the template and SKILL.md.
  - `condition_priority: "recommended"` is now honoured on a weak criterion too, except a key one (AUT-1, AUT-2, TOL-1). A condition on an `na` criterion gives a warning instead of disappearing.
  - Hosted servers get hosted wording for GOV-1, AUT-1, AUT-3, EXP-1, HST-2, EGR-1, EGR-2, CHG-1, KNV-1 and GATE-K. Nothing asks you to pin, deploy or block the telemetry host of a server someone else runs.
  - A FAIL below the threshold no longer says "with the blocking issues resolved" when nothing blocked.
- **Signals (`collect_signals.py`):**
  - When npm's `repository` field is empty (5 of the 10 packages), the repository is found from the `bugs` or `homepage` URL or the deprecation message. If none names one, `github` reports "not resolved" instead of being skipped silently.
  - The KNV-1 hint is never "strong" for an archived or deprecated project, and otherwise says "strong only if desk research agrees". Four servers' decisive flaws had no OSV entry.
  - Monorepo advisory counts say how many name this package (0 of 37 for most of the reference servers).
  - When deps.dev hasn't indexed a new release, the direct dependencies are resolved on npm and checked with OSV, with no install. For a repository with a `go.mod` (a remote server's open-source core), its modules are checked with OSV: this finds the `golang.org/x/net` advisories in GitHub's server that the calibration run found by hand.
  - The MCP Registry is searched by the package's `mcpName`, package, repository and owner, and with `--remote-url` matched on the remote URL. One row per server (the latest version), and a monorepo's other servers are listed separately rather than as matches.
- **Tool lists (`snapshot_tools.py`):**
  - Re-used captures: `captured_at` is now the original capture's date, with `loaded_at` for the re-use. Anyone's home folder in an imported manifest is shown as `~`: a colleague's username was copied into 14 library files. `tools_summary.capture_note` puts the re-use in the report.
  - `server.instructions` is always present (null when the server sent none), so "none" can be told from "not captured".
  - New poisoning patterns: "never search the web" and similar (high), and "prefer this over web search" (medium). The first is what tripped GATE-E in the batch, and no heuristic caught it.
- **`scan_source.py`** reads code files up to 8 MB (was 2 MB) and names any larger ones it skips. Playwright's 3.6 MB core bundle, which holds all its MCP code, was skipped without a word. When a package claims to be MCP and the likely implementation wasn't scanned, the finding is now `mcp.implementation-not-scanned` (medium), not a high "claim without implementation".
- **Library:** `library.py list` shows runs that were started but never scored. `score.py` warns when `server.version` is prose rather than a version.
- **Template and SKILL.md:** `evidence_level` gains `desk+live-tools`; `request.assumptions` records what was assumed rather than stated; the trifecta decision goes in EXP-2's evidence; rate authentication for the clients in the request; how to get a remote server's version into its run folder.
- 25 new regression tests (`tests/test_batch_feedback.py`), 176 in total.

## 1.0.15 (2026-11-27)
Fixes from a pilot of four full inspections on v1.0.14: server-postgres 0.6.2, server-memory 2.2.1, Microsoft Learn and a public message board for AI agents. The verdicts were right, but the scripts missed the decisive fact for two of the four, and desk research found it. Scoring rules are unchanged (rubric v1.0.0).
- **Advisories are matched to the package and version.** `collect_signals.py` now checks the repository's own GitHub advisories against the exact package and version, and merges them with OSV. OSV can lag GitHub by days: server-memory 2.2.1 was hinted "strong" while a same-day advisory affected it. Advisories for a monorepo's other packages are ignored. When GitHub couldn't be checked, the hint says "strong (OSV only)" and tells you to look by hand.
- **New scanner rule `exec.sql-from-input`** (medium): SQL text from the tool's arguments reaching `.query()`, `.execute()` and similar, which is how server-postgres's read-only mode can be bypassed. Also `exec.sql-fstring` for Python. No new findings on the other nine field-test packages.
- **Re-used tool lists keep their origin.** `snapshot_tools.py --from-json` on an earlier Gatecheck manifest keeps the original capture date, method and version under `original_capture` (in the manifest, its Markdown, the baseline and `server.json`). Re-importing no longer scans Gatecheck's own flags as tool text, which had reported every flag twice. Fingerprints are unchanged.
- **FAIL records keep the assessor's actions and questions.** Extra conditions (for example "block these hosts") and vendor questions were dropped on FAIL; now they follow the gates' "to clear" text.
- **Condition wording fits hosted servers.** For remote servers, COD-1, COD-2, COD-3 and KNV-2 use wording about the operator instead of packages, lockfiles and containers. The local wording no longer assumes a lockfile or a container.
- **"Unverified evidence" counts unchecked gates too** (e.g. "0% of points, 1 gate not verified").
- **Code in evidence shows as code.** `backticks` become code spans in Markdown and `<code>` in HTML, still escaped.
- **Capability heuristics:** publishing to the public or to other agents counts as egress; "requires full context" is no longer read as asking for the conversation; a read-only fetch tool that takes a URL keeps the "accepts arbitrary URLs" flag without the "annotated read-only but…" note.
- **`scan_source.py`:** `prepare` scripts are listed apart from install hooks (they don't run on registry installs), and a licence declared in package.json is reported.
- **SKILL.md and the prompt edition: desk research is required,** with the searches to run: vulnerabilities (including the repository's advisories page and public write-ups with no GHSA or CVE), archived or newer releases, the operator, and pages the tools point agents to. Also documented: `condition_priority`, the `npm pack` path for scoped packages, how remote server ids are formed, where the verdict sits in `scored.json`, and why scoped names in the register start with `'`.
- 19 new regression tests (`tests/test_pilot_feedback.py`), 151 in total.

## 1.0.14 (2026-11-26)
Fixes from a colleague's test run of v1.0.13 against 20 real MCP servers (10 npm packages run locally, 10 remote).
- **A local server that stops before the handshake is now reported as such.** filesystem, brave-search, postgres and slack exit at once without an API key, token or argument. v1.0.13 reported `BrokenPipeError` and "may not be an MCP endpoint (wrong URL or path...)", and left the reason in a temp file.
  - New `snapshot_tools.py` status `server-exited`, with `exit_code` and `stderr_tail`: the last 12 lines of the server's error output, ASCII only, with any `--env` values removed. The note says to pass low-privilege test values with `--env` or on the command line.
  - The Markdown manifest shows the same lines.
- **The home folder is masked even when HOME points elsewhere.** The test runner changed HOME for the live run, so every manifest showed the full `/Users/<name>/...` path. Paths are now masked against the account's real home folder as well. `scan_source.py` also masks the scanned path.
- **Fewer false positives:**
  - Base64 PNG, JPEG, GIF and WebP tool icons (MCP `icons`) are no longer "long encoded-looking blob" findings. The everything server got 32 of these. SVG icons are still checked, since they are text.
  - "Always use this tool" is now medium ("tells the AI to prefer this tool"), not high. Instructions to call, read, send or copy something first stay high.
  - `net.bind-all` needs a listen, bind or host word next to `0.0.0.0`. An SSRF block-list entry was being reported as a listener.
  - `auth.incoming-authorization` no longer fires when code sets an outgoing Authorization header.
  - A base64 string that starts with an image header is reported as `obf.base64-image` (info) instead of a low finding.
- **Booking tools get a second look.** A tool named `book_...` or `order_...` that is annotated read-only now gets a medium note to confirm it only returns a quote or link. reserve, purchase, buy and checkout count as write verbs.
- **deps.dev "HTTP 404" now says what it means.** deps.dev has not indexed that version yet, often because it is new, so dependency vulnerabilities were not checked. The note suggests npm audit or pip-audit instead.
- **The HTML report has light Metomic branding:**
  - The Metomic wordmark sits above the title as inline SVG, so the report still loads nothing from outside.
  - Accents use Metomic violet, on warm neutral backgrounds.
  - Headings use Clash Grotesk when the reader has it installed, otherwise the system font. The font file is not bundled.
  - Verdict colours are unchanged.
- **Report layout:** under the title there is now just the record's note (if any) and "Produced by Gatecheck vX". The full details line (assessed by, server type, source, evidence level) has moved to the footer, above the full version, rubric and origin. HTML and Markdown both changed.
- 17 new regression tests (`tests/test_field_feedback.py`), 132 in total.

## 1.0.13 (2026-11-26)
- New plugin icon (`plugin/icon.png`, 1024×1024). Nothing else in the skill changed; the version bump makes sure installed plugins pick up the new icon on update.
- Housekeeping: a macOS `.DS_Store` file that had been committed by mistake is no longer tracked.

## 1.0.12 (2026-11-26)
- **Corrected the mcp-atlassian example.**
  - It said 16 advisories "published 1 Oct 2026". In fact the project published 71 GitHub security advisories in 2026 (5 Critical, 27 High, 33 Medium, 6 Low). 33 were published on 10 July (fixed in 0.22.0), 1 in August (fixed in 0.23.1) and 35 between 8 and 23 November (fixed in 0.24.1 to 0.24.8).
  - 1 October was when OSV imported the records, not when they were published.
  - The verdict is unchanged (CONDITIONAL): nothing affects 0.24.8.
  - Stars, forks, open issues, contributors and the recommended Rovo endpoint (v2) are refreshed.
- **`collect_signals.py` no longer under-reports advisory history.** It fetched only the first 30 GitHub advisories and kept only the first 25 OSV records, with no total. That makes a partial list easy to miscount, and it is how the example went wrong.
  - It now pages through every published GitHub advisory and follows OSV's page tokens.
  - It reports totals by year, month and severity, with a `complete` flag.
  - It notes that OSV dates are import dates, and flags capped contributor counts.
  - GOV-3 and KNV-1 hints now include the advisory history. The evidence playbook says how to count and date advisories.
- **Threat guide, re-checked against every source:**
  - mcp-remote's download figure is attributed to the roundup that reported it.
  - The 2026-07-28 spec's issuer rule is stated precisely.
  - GitHub's lockdown mode is limited to public repositories and is best-effort.
  - The Git server fix is dated December 2025, since OSV gives two versions.
  - Shai-Hulud is dated August 2026.
  - The 2.3% statistic is of 5,095 hostnames.
  - Koi Security's figure is sourced via the Cloud Security Alliance.
- 4 new tests (115 in total, 5 of them opt-in live tests).

## 1.0.11 (2026-11-26)
- Wording: rubric.md and the TOL-2 vendor question in `rubric.json` no longer cite Anthropic's connector directory review criteria. The annotation guidance (a `title` plus `readOnlyHint` or `destructiveHint` on every tool) stays, as Gatecheck's own bar. Scoring is unchanged.
- CHANGELOG: the 1.0.5 entry now says "standalone" rather than "independent", matching the README.

## 1.0.10 (2026-11-26)
- **Tidier decision record.**
  - "In plain English" is now "Summary".
  - The verdict banner keeps the recommendation and drops the repeated "Acceptable only once the required conditions are in place." FAIL records still give their reason.
  - The score box says "Data classification: Confidential. PASS needs 80+, CONDITIONAL needs 60+" instead of "Confidential data: PASS ≥ 80, CONDITIONAL ≥ 60".
  - The prompt edition uses the same section name.
- **Criteria count corrected to 23.** README, SKILL.md, rubric.md and GATECHECK.md said 22. Scoring is unchanged. A new test checks that the stated count, the weights (100) and every criterion ID match `rubric.json`.
- **Continuous integration.** A GitHub Actions workflow (`.github/workflows/tests.yml`) runs the offline tests on every push to main and every pull request, on Python 3.9 to 3.14, on Linux, macOS and Windows.
- **Windows fixes found by the new CI:**
  - The report library no longer crashes when the findings file is on a different drive.
  - `snapshot_tools.py --stdio` now starts servers on Windows: the command line is passed as Windows expects, and the system variables Windows programs need to start are kept (the user's profile is still replaced).
  - Provenance paths use `/` on every platform, and CRLF checkouts no longer count as modified.
  - Tests read and write text as UTF-8.
- SECURITY.md: new known limitation. On Windows, `--stdio` stops only the process it started, not the processes that process launched.
- README: how to run the tests.

## 1.0.9 (2026-11-26)
- **Every record says where Gatecheck ran from.** New `scripts/provenance.py` works out:
  - the install type: `marketplace` (Claude Code's plugin cache), `marketplace-clone`, `local-folder` or `skill-folder` (for example an uploaded zip)
  - the skill's path, with the home folder shown as `~`
  - the git commit: from Claude Code's install record for marketplace installs, or from the checkout
  - whether local files differ from the git index
  - a fingerprint of the skill's files

  It reads files only and never runs git. Reports show it in the details line ("produced by Gatecheck v1.0.9, rubric v1.0.0 (marketplace install, commit c1207ca)") and add the fingerprint in the footer. Run `python3 scripts/provenance.py` to see what is running.
- **One version source.** The scripts read the version from SKILL.md when they run, instead of each holding a copy. SKILL.md is in both the plugin and the uploaded zip. A warning appears if `plugin.json` disagrees.
- **Baselines carry it too.** Tool manifests, both baseline formats and the baseline entry in `server.json` record `gatecheck_version`, `rubric_version` and `produced_from`. So do `signals.json` and scan results. `diff_tools.py` adds a `method_note` when the baseline was captured by a different Gatecheck version, including baselines from before 1.0.9.
- `runs.jsonl` and `server.json` record `produced_from`. `register.csv` gains a `produced_from` column, and the `index.md` Gatecheck column shows the version and install type (for example "v1.0.9 marketplace" or "v1.0.9 local, modified").
- 10 new tests (110 in total, 5 of them opt-in live tests).

## 1.0.8 (2026-11-26)
- **Every record says which version produced it.** Reports show "produced by Gatecheck v1.0.8, rubric v1.0.0" in the details line under the title and in the footer (previously only "gatecheck/1.0.7" in the footer). The "Not assessed" record is stamped too.
- `scored.json` gains `gatecheck_version`. `runs.jsonl`, `server.json` and `register.csv` gain `gatecheck_version` and `rubric_version`, and `index.md` a Gatecheck column, so you can find reports produced by older versions without opening each one. Results from earlier versions still read correctly (the version comes from their `tool` field).
- Re-inspections: the scheduled-task prompt states the version that produced the previous record, and reinspection.md says to note a change of Gatecheck or rubric version in the new record.
- Prompt edition: `GATECHECK.md` is versioned with the release (it said v1.0.0) and its records say "Produced by Gatecheck prompt edition v1.0.8, rubric v1.0.0".
- New tests fail if the version in `plugin.json`, SKILL.md, the scripts, GATECHECK.md and the top CHANGELOG entry disagree (100 tests in total, 5 of them opt-in live tests).

## 1.0.7 (2026-11-26)
- **Scope check: is it an MCP server at all?** SKILL.md Step 2 and GATECHECK.md now confirm the target is an MCP server before assessing it, with three routes:
  - an MCP server, or something with an MCP mode: assessed as before
  - presented as an MCP server but with no MCP implementation, or code that does something else: assessed, and GATE-C trips when the code contradicts what it claims
  - not an MCP server and nothing presents it as one: recorded as **NOT_ASSESSED** ("Not assessed: this is not an MCP server"), with no verdict, score, conditions, baseline or re-inspection date, and a suggested review route instead
- `score.py`: new optional `scope` block in findings. An out-of-scope claim is ignored, and the server scored normally, if any gate is tripped, if `presented_as_mcp` isn't `false`, or if no evidence is given. The "Not assessed" record says it is not an approval and makes no statement about safety.
- `scan_source.py`: new `mcp_evidence` summary (MCP SDK dependencies and imports, protocol handling, tool registrations, claims to be MCP) with `looks_like_mcp`: `yes`, `weak` or `none`. New high finding `mcp.claim-without-implementation` when a package presents itself as an MCP server but contains no MCP code.
- `snapshot_tools.py`: new `status` (`captured`, `auth-required`, `empty`, `no-mcp-handshake`). With no tools captured, `max_poisoning_severity` is `not-checked` instead of `none`, so an empty result is never read as clean.
- `followup.py` and `library.py`: a manifest with no captured tools never becomes the approved baseline. NOT_ASSESSED runs get a register row but no reminder, scheduled task or baseline.
- New evals `declines-non-mcp-package` and `fails-decoy-mcp-package` (an inert decoy whose install hook imitates credential theft). The example library gains a NOT_ASSESSED run. Rubric, evidence playbook and README updated.
- 18 new tests (93 in total, 5 of them opt-in live tests).

## 1.0.6 (2026-11-25)
- **Report library.** Assessments are organised as one folder per MCP server with one dated folder per run: `<library>/servers/<server-id>/<date>_<version>_<mode>/` holds the findings, evidence (signals, scan, manifest), reports and reminders. The server id comes from where the server is published (`npm-<package>`, `pypi-<package>`, `github-<owner>-<repo>`, `remote-<host>`), so renames don't split its history.
- Runs are never overwritten: a second run on the same day gets a `-2` suffix. Previously, re-scoring the same server and version replaced the earlier decision record.
- The library keeps `runs.jsonl` (one line per run, for scripts and agents), `index.md` (servers with latest verdict and next review, rebuilt automatically), `register.csv` (now with a `server_id` column) and per-server `server.json` and `baseline.json`.
- New `scripts/library.py`: `start` creates a run folder before evidence is collected; `list` and `index` summarise the library.
- `score.py --library`, `followup.py --library` and `diff_tools.py --library --server` use the library. Only an approved (PASS or CONDITIONAL) run's manifest becomes the server's baseline; with `--library`, a missing baseline is an error, never "no drift".
- Server ids and versions from findings are sanitised and every path is checked to stay inside the library (no `..`, no writing through symlinks).
- SKILL.md, reinspection.md and the README use the library; `--out-dir` still gives the old flat layout. Example library in `docs/examples/library/`.
- 16 new tests (75 in total, 5 of them opt-in live tests).

## 1.0.5 (2026-11-25)
- Decision records make recommendations: "Recommendation: approve", "Recommendation: approve only with the conditions below", "Recommendation: do not approve" (PASS / CONDITIONAL / FAIL unchanged). The report footer adds "The decision rests with your organisation." Same wording in GATECHECK.md.
- score.py: optional `assessment.note`, shown under the "Assessed…" line; both example records carry an "as of 25 Nov 2026" note.
- SECURITY.md: no fixed response or fix times.
- Wording: "consistent, evidence-based decision record" replaces "defensible" and "auditors can follow"; framework mapping marked indicative; compatibility described as built on the open Agent Skills format and tested with Claude; time claims removed; dated and sourced statements about third parties; Anthropic's connector pre-submission checklist cited with its URL.
- NOTICE names only "Metomic". README: community support via GitHub issues on a reasonable-efforts basis. The "About" section now says Gatecheck is standalone and doesn't need or connect to any Metomic product; it no longer describes Metomic product capabilities.
- reinspection.md: the CI example writes the token to a header file instead of the command line; Gatecheck doesn't send alerts itself.
- New tests pin the safety statements to behaviour (list methods only, documented hosts only, scan_source runs nothing, --allow-exec required) and the recommendation wording (59 tests in total, 5 of them opt-in live tests).

## 1.0.4 (2026-11-25)
- Opt-in live tests (`tests/test_live.py`), skipped unless `GATECHECK_LIVE=1`. They check against the real services that:
  - `mcp-remote@0.1.15` is flagged with CVE-2025-6514 (Critical, fixed in 0.1.16) and 0.1.16 is not
  - a renamed GitHub repository (`geelen/mcp-remote`) still resolves through GitHub's same-origin redirect (skipped when GitHub's anonymous rate limit is reached)
  - a capture of DeepWiki's public MCP server is well formed and fingerprints consistently, and the auth probe completes. The fingerprint isn't pinned, so DeepWiki changing its tools doesn't fail the test.
- snapshot_tools: HTTP error responses are now closed (found by the live tests: the auth probe left them open).

## 1.0.3 (2026-11-25)
- Credentials from files or a prompt: `snapshot_tools.py --header-file FILE` (one `Name: value` per line) and `collect_signals.py --github-token-file FILE` or `--github-token -` (hidden prompt). Credentials are never read from environment variables. SKILL.md, the evidence playbook and the README now use these options.
- `snapshot_tools.py --stdio --allow-exec` prints a prominent warning that the server runs as your user and can read your files, then waits 3 seconds unless `--yes` is passed.
- SECURITY.md: new "Known limitations" section (DNS rebinding in the SSRF check, #1; `--stdio` servers run as your user, #2). Fixed the scripts path in its scope section.
- Literal bidi-control and invisible characters in the scripts' source (the `INVISIBLE` regex) and tests are now `\u` escapes, with a test that keeps them out. The regex matches exactly the same characters.
- Markdown outputs escape `<` only, so `->` in drift reports reads normally again; raw HTML is still neutralised.
- `docs/examples/` regenerated with the current scripts, including new screenshots. The FAIL demo now ships its `findings.json`, rebuilt from the published report and checked by re-rendering it.
- 10 new regression tests (45 in total).

## 1.0.2 (2026-11-25)

### Security hardening
The helper scripts now treat every MCP server response, package archive, repository checkout and findings value as attacker-controlled. Regression tests for each fix are in `tests/` (`python3 -m unittest discover -s tests`).
- snapshot_tools, collect_signals: HTTP redirects are followed only within the same origin. Previously a server could redirect a request, including a `--header` or `--github-token` Authorization header, to another host, or bounce a vetted OAuth metadata URL to an internal address.
- snapshot_tools: limits on response size, SSE and stdio line length, total tools and pages; repeated pagination cursors stop paging; nesting deeper than 64 levels is flagged high and not analysed further; malformed tool entries are reported as findings instead of crashing the run.
- snapshot_tools: `--stdio` servers start in their own process group and the whole group is stopped on exit, so servers launched through npx/uvx don't survive.
- scan_source: symbolic links and special files (FIFOs, devices) are never read; archives are extracted by one code path on every Python version (regular files only, no links, no path escapes, no setuid bits) with entry-count and size limits; unsafe archive entries are reported as findings instead of aborting the scan.
- scan_source: secret values and credentials in URLs are redacted from findings, install-hook commands and package metadata in every output.
- score: evidence links are restricted to http(s) and can't break out of Markdown link syntax; the HTML report carries a Content-Security-Policy that blocks scripts.
- score, diff_tools, snapshot_tools, scan_source: untrusted text in Markdown output is neutralised (no raw HTML, table breaks or code-span escapes).
- followup: register cells that would start a spreadsheet formula are prefixed with `'`; calendar text strips CR and control characters (a bare CR could inject calendar properties); the scheduled-task prompt fences all assessment values in a code block and tells the agent to treat them as untrusted data.
- collect_signals: repository paths with `.` or `..` segments are rejected.
- Terminal output (stdout JSON) is ASCII-only, so bidi and invisible characters from hostile tool text can't reach the terminal. Files remain UTF-8.

### Consistency
- `${CLAUDE_SKILL_DIR}` in references/reinspection.md (the last `<skill-dir>` placeholder)
- Version 1.0.2 in plugin.json, SKILL.md metadata and the scripts' tool/client versions; the GATECHECK rubric stays at 1.0.0
- Both READMEs use the same install commands

## 1.0.1 (2026-11-25)
- Plugin icon, plus documentation, support and privacy policy URLs in plugin.json
- SKILL.md: script paths use `${CLAUDE_SKILL_DIR}` instead of the `<skill-dir>` placeholder, with a fallback note for agents that don't substitute it
- Evidence playbook: a repository OpenSSF Scorecard hasn't scored is neutral, not a weakness, when rating COD-1 and COD-2

## 1.0.0 (2026-11-25)
- First release: GATECHECK rubric v1.0.0 (9 areas, 9 hard-fail gates, 22 criteria), PASS / CONDITIONAL / FAIL scoring by data tier
- Helper scripts: collect_signals, scan_source, snapshot_tools (HTTP legacy + 2026-07-28 stateless, stdio in sandbox), diff_tools, score, followup
- Re-inspection support: drift baseline, calendar reminders, scheduled-task prompt, MCP register
- GATECHECK.md single-file prompt edition for chat assistants
