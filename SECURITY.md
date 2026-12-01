# Security policy

Gatecheck is a security tool, so we take reports about it seriously.

## Reporting a vulnerability

Please report suspected vulnerabilities privately by email to **security@metomic.io**, not in an issue. While this repository is internal to Metomic, GitHub's private vulnerability reporting isn't available for it; once the repository is public, you can also use GitHub's **Report a vulnerability** button (Security → Advisories). Gatecheck is a free tool provided as is. We'll review reports as soon as we reasonably can and work with you on a fix and coordinated disclosure, but we can't commit to fixed response or fix times.

## Scope

- The helper scripts in `plugin/skills/mcp-gatecheck/scripts/`, for example a way to make them execute code, write outside their output directory, or leak data while inspecting a malicious server or package
- Instructions in `SKILL.md`, `GATECHECK.md` or the references that could lead an agent to act unsafely, for example to follow injected instructions from inspected content
- Detection gaps (malicious patterns the rubric or scripts should catch but don't) are welcome as normal issues, unless publishing them would put users at risk

## Design notes

- The scripts use only the Python standard library and contact only the public, read-only endpoints listed in the README.
- `snapshot_tools.py` never calls tools. It refuses to start a local server without `--allow-exec`, and prints a warning and pauses before starting it. The server starts with only these environment variables: `PATH`; `HOME` and `TMPDIR` set to a temporary folder, which is removed when the server stops; `LANG=C.UTF-8`; `HTTPS_PROXY`/`https_proxy` (with any user name and password removed), `NO_PROXY`/`no_proxy`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `PIP_CERT` when you have them set; on Windows also `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT` and `SYSTEMDRIVE`, with `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP` and `TMP` set to the temporary folder; and the `--env` values you pass.
- `scan_source.py` reads files only. It never installs, imports or executes the code it scans. It extracts archives into a temporary folder (regular files only, within size and count limits) and removes that folder when it finishes.
- The auth probe follows server-supplied OAuth metadata URLs only over HTTPS and never to private, loopback or link-local addresses, so a malicious server can't use the inspector to probe your network (SSRF). The exception is a server under test that is itself on such an address (local testing): then plain http is also allowed to that same host. See Known limitations for the remaining DNS-rebinding gap.
- Credentials are passed from a file (`--header-file`, `--github-token-file`, `--client-secret-file`) or a hidden prompt (`--github-token -`), never read from environment variables.
- `snapshot_tools.py --oauth` signs in with the authorization-code flow and PKCE using the S256 method (it refuses an authorization server whose metadata lists PKCE methods without S256; one whose metadata lists none is still sent S256), a one-time state, and a callback listener bound to 127.0.0.1. OAuth endpoints must pass the same SSRF check as the metadata, token and registration requests never follow redirects, and the access token is kept in memory, used for list calls only, and never printed or written. It is revoked afterwards only when the server advertises a revocation endpoint; otherwise it expires on its own. A refresh token the server issues is discarded, not revoked. A client registered dynamically for the sign-in is not deleted afterwards.
- Everything the scripts read (server responses, packages, checkouts, findings) is treated as untrusted. The regression tests in `tests/` cover each hardening fix.

## Known limitations

- **DNS rebinding can bypass the SSRF check.** The auth probe resolves a server-supplied metadata hostname and refuses private, loopback and link-local addresses, but the connection then resolves the name again. A hostile DNS server could answer the two lookups differently and reach an internal address. Redirects are already limited to the same origin. Until the connection is pinned to the checked address ([#1](https://github.com/metomic/gatecheck/issues/1)), run `snapshot_tools.py --url` against untrusted servers from a machine or network segment that can't reach internal services, or use `--no-auth-probe`.
- **`--stdio` servers run as your user.** `snapshot_tools.py --stdio --allow-exec` starts the server under test with a minimal environment (listed under Design notes) and a temporary home directory, but it is your account: the server, and anything `npx` or `uvx` downloads, can read every file you can read and use your network. Only use it inside a disposable VM or container that holds no real credentials. A built-in container mode is tracked in [#2](https://github.com/metomic/gatecheck/issues/2).
- **On Windows, `--stdio` stops only the process it started.** On Linux and macOS the server runs in its own process group and the whole group is stopped when the snapshot ends. On Windows only the direct child is stopped, so a real server launched by `npx` or `uvx` may keep running: check Task Manager afterwards, or run it inside a disposable VM.
