# Changelog

## 1.0.1 (2026-11-25)
- Plugin icon, plus documentation, support and privacy policy URLs in plugin.json for the Claude plugin directory listing
- SKILL.md: script paths use `${CLAUDE_SKILL_DIR}` instead of the `<skill-dir>` placeholder, with a fallback note for agents that don't substitute it
- Evidence playbook: a repository OpenSSF Scorecard hasn't scored is neutral, not a weakness, when rating COD-1 and COD-2
- Plugin README: marketplace install line; marketplace.json: description

## 1.0.0 (2026-11-25)
- First public release: GATECHECK rubric v1.0.0 (9 areas, 9 hard-fail gates, 22 criteria), PASS / CONDITIONAL / FAIL scoring by data tier
- Helper scripts: collect_signals, scan_source, snapshot_tools (HTTP legacy + 2026-07-28 stateless, stdio in sandbox), diff_tools, score, followup
- Re-inspection support: drift baseline, calendar reminders, scheduled-task prompt, MCP register
- GATECHECK.md single-file prompt edition for chat assistants
