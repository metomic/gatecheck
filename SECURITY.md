# Security policy

Gatecheck is a security tool, so we take reports about it seriously.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's **Report a vulnerability** button on this repository (Security → Advisories). Don't open a public issue.

We aim to acknowledge reports within 3 working days and to agree a fix and disclosure timeline with you.

## Scope

- The helper scripts in `skills/mcp-gatecheck/scripts/`, for example a way to make them execute code, write outside their output directory, or leak data while inspecting a malicious server or package
- Instructions in `SKILL.md`, `GATECHECK.md` or the references that could lead an agent to act unsafely, for example to follow injected instructions from inspected content
- Detection gaps (malicious patterns the rubric or scripts should catch but don't) are welcome as normal issues, unless publishing them would put users at risk

## Design notes

- The scripts use only the Python standard library and contact only the public, read-only endpoints listed in the README.
- `snapshot_tools.py` never calls tools. It refuses to start a local server without `--allow-exec`, and starts it with an empty environment.
- `scan_source.py` reads files only. It never installs, imports or executes the code it scans.
- The auth probe follows server-supplied OAuth metadata URLs only over HTTPS and never to private, loopback or link-local addresses, so a malicious server can't use the inspector to probe your network (SSRF).
