# Re-inspection, drift and scheduling

Approval is a point-in-time decision. MCP servers change: new versions, new tools, reworded descriptions, new owners. This file covers how to keep an approval honest.

## When to re-inspect

1. **On the date:** `score.py` sets it from the data tier and the risk factors. That is 3, 6 or 12 months, and 3 months for any CONDITIONAL approval.
2. **On an event:** do it immediately if any of these happen:
   - tool definitions differ from the approved baseline (drift)
   - a new major version, or a change of package, publisher or hosting operator
   - a new security advisory for the server or its dependencies
   - a maintainer or ownership change, or the repository is archived or transferred
   - the operator announces an incident or breach
   - the use expands: new data, more users, write access, a new AI client or agent
   - an MCP specification or client update changes authorisation behaviour

## Re-inspection mode (what to do)

Inputs: the previous decision record and the approved baseline. In the report library they are the server's latest run (`servers/<server-id>/server.json` points to it) and `servers/<server-id>/baseline.json`. Outside the library, use the `.scored.json` (or the scheduled-task prompt that embeds its key facts) and the `.baseline.json` or full manifest.

0. **Start the run** so it is kept next to the earlier ones:
   ```bash
   python3 ${CLAUDE_SKILL_DIR}/scripts/library.py start --library gatecheck-reports --id <server-id> --version <version> --mode reinspection
   ```
   Write the evidence below into the `<run>` folder it prints.
1. **What changed upstream?** Run `collect_signals.py` for the same package or repository. Compare the latest version with the approved one, check for new advisories since the assessment date, and look for maintainer, publisher or archive changes. Read the changelog since the approved version.
2. **Did the tools drift?** Capture the current manifest with `snapshot_tools.py` (remote, or a tools/list export), then run:
   ```bash
   python3 ${CLAUDE_SKILL_DIR}/scripts/diff_tools.py --library gatecheck-reports --server <server-id> <run>/manifest.json --out <run>/drift.json
   #   outside the library: diff_tools.py baseline.json current.manifest.json --out drift.json
   ```
   With `--library`, a server that has no approved baseline is an error (exit 3), never a silent "no drift". Prompts and server instructions are compared only when both manifests carry them (an imported tools/list usually has neither); otherwise the drift report says so in a note, and you read them yourself.
   | Drift severity | Meaning | Action |
   |---|---|---|
   | none | identical fingerprints | record "no drift" |
   | low | tools or prompts removed, titles or annotations cosmetically changed, server instructions removed | log in the register |
   | medium | descriptions, prompts or server instructions reworded, schemas changed, new read-only tools or prompts | a reviewer reads the diff within 5 working days. If acceptable, refresh the baseline. |
   | high | new write/delete/execute/send/admin tool, new poisoning indicators (in a tool, prompt or the server instructions), read-only annotation dropped, or added to a tool that looks write/delete/execute/send, new command/URL/path parameter | restrict or suspend the server and run a full Gatecheck before continued use |
3. **Are the conditions still in place?** Check each required condition from the last record: read-only mode still set, version still pinned, token still scoped, gateway still enforcing.
4. **Re-score.** Copy the previous run's `findings.json` into `<run>`, set `assessment.mode` to `reinspection` and the new date, update the ratings that changed with new evidence, and run `score.py <run>/findings.json --library gatecheck-reports`. The earlier runs stay as they were; together they are the history of the decision. Compare `gatecheck_version`, `rubric_version` and `produced_from` in the previous run's `scored.json` (or `runs.jsonl`) with this run's: if Gatecheck, the rubric or the install changed, say so in `assessment.note`, because a different result may come from the method rather than the server. `diff_tools.py` adds a `method_note` when the baseline was captured by a different Gatecheck version.
5. **Report** one of three outcomes: *unchanged*, *changed but acceptable* (baseline refreshed), or *re-review required*. Give the reasons and the owners. Put the new record's link (`files.html_url` from `score.py`, then `files.html_path`) directly under the outcome, as in Step 8 of SKILL.md; when the scripts ran in a chat app's sandbox, attach `report.html` instead.
6. **Schedule the next one** with `followup.py --scored <run>/scored.json --manifest <run>/manifest.json --library gatecheck-reports`. If the server is approved again, its baseline moves to this run's manifest; if not, the previous approved baseline stays.

If the server can't be reached from where the re-inspection runs (common for scheduled cloud runs against authenticated servers), still do steps 1, 3 and 4 from public evidence. State plainly that tool drift was **not** checked, and add an action for the owner to export tools/list.

## Scheduling options

Offer these to the user and don't create anything without their go-ahead. They can use more than one.

### Calendar invite (works everywhere)
`followup.py` writes `reinspect.ics` into the run folder (`<server>.reinspect.ics` with `--out-dir`). It contains an all-day event on the due date with a reminder 7 days before, plus a 30-day "conditions in place?" event for CONDITIONAL approvals. It imports into Outlook, Google Calendar and Apple Calendar. Suggest sending it to the GRC owner and the business owner.

### Agent scheduled task (e.g. Claude Cowork)
`followup.py` writes `<server>.scheduled-task.md`. It is a self-contained prompt that embeds the approved state and the baseline fingerprints, so it works in schedulers that can't see local files. (Cowork's scheduled tasks run remotely and can't be tied to a folder on your computer.)
- If the scheduler supports a one-off run at a date, schedule it for the review date.
- If it only offers fixed cadences (hourly, daily, weekly, weekdays), create a **weekly** or **monthly** task whose prompt starts with: "If today is before `<due date>` and nothing in the event list has occurred, reply 'not due' and stop." This also gives cheap event-driven checks.
- For high-risk remote servers, a separate weekly **drift watch** task, running only snapshot + diff, catches rug pulls between reviews.

### CI pipeline (for engineering-owned registers)
For remote servers you can query with a read-only test token, a scheduled pipeline gives regular drift checks between reviews. Example (GitHub Actions). The token goes into a header file readable only by the job, never onto the command line:

```yaml
name: mcp-drift-watch
on:
  schedule: [{cron: "17 6 * * 1"}]   # Mondays 06:17 UTC
jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          umask 077
          printf 'Authorization: Bearer %s\n' "$MCP_TEST_TOKEN" > "$RUNNER_TEMP/mcp.headers"
          S=plugin/skills/mcp-gatecheck/scripts
          python3 $S/snapshot_tools.py --url "$MCP_URL" --header-file "$RUNNER_TEMP/mcp.headers" --out current.json
          rm -f "$RUNNER_TEMP/mcp.headers"
          python3 $S/diff_tools.py baselines/example.baseline.json current.json --out drift.json
        env:
          MCP_URL: https://mcp.example.com/mcp
          MCP_TEST_TOKEN: ${{ secrets.MCP_TEST_TOKEN }}   # read by the shell to write the header file, not by Gatecheck
```
`diff_tools.py` exits with code 2 on high-severity drift, which fails the job. Gatecheck doesn't send alerts itself; configure your CI to notify the job's owners when it fails.

## The register

With `--library`, `followup.py` keeps `gatecheck-reports/register.csv` (or the file given with `--register`), one row per server: verdict, score, tier, owners, next review date, risky capabilities and baseline fingerprint. Each row includes the `server_id` and the path to the latest report. A cell that starts with `=`, `+`, `-` or `@` gets a leading `'` so spreadsheets don't run it as a formula; that is why scoped npm names appear as `'@scope/name`. `index.md` in the library lists the same servers sorted by next review date. Review them monthly to find what's due, and reconcile it against what is actually configured in your AI clients. Shadow MCP servers (OWASP MCP09) are servers in use that never went through review.
