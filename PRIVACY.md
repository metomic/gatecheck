# Privacy

**Gatecheck does not collect, store or send any data to Metomic.** It has no telemetry, analytics, accounts or remote configuration.

When you, or your AI agent on your instruction, run the optional helper scripts, they contact these public services directly from your environment to fetch public information about the MCP server under review (`collect_signals.py` identifies itself with the User-Agent `gatecheck-signals/<version> (+https://metomic.io/gatecheck)`):

| Service | Why | What is sent |
|---|---|---|
| registry.npmjs.org, api.npmjs.org | Package metadata and download counts; when deps.dev has not indexed the release, the metadata of each direct dependency | Package name, and the names of its direct dependencies |
| pypi.org | Package metadata and provenance | Package name and version |
| api.osv.dev | Vulnerability and malware advisories | Package name, version and dependency names/versions |
| api.deps.dev | Dependency graph | Package name and version |
| api.github.com | Repository activity, releases, security policy, advisories, and the owning organisation's profile (verified domain) | Repository and organisation name (and your token, only if you pass one explicitly) |
| raw.githubusercontent.com | The repository's `go.mod`, for a repository checked without an npm or PyPI package | Repository name |
| api.scorecard.dev / api.securityscorecards.dev | OpenSSF Scorecard results | Repository name |
| registry.modelcontextprotocol.io | Official MCP Registry listing | Search term |
| The MCP server URL you specify | Read-only tool listing and OAuth metadata | An unauthenticated `initialize` (the auth probe), then `initialize` and `notifications/initialized` (or `server/discover`), `tools/list`, and, where the server advertises them, `resources/list`, `resources/templates/list` and `prompts/list`; an HTTP `DELETE` to end the session when the server set a session ID. Requests carry the client name `gatecheck-snapshot` with the Gatecheck version and the User-Agent `gatecheck-snapshot/<version> (+https://metomic.io/gatecheck)`, plus any header you supply |
| Hosts named in that server's OAuth metadata (the default auth probe, without `--oauth`; skipped with `--no-auth-probe`) | The protected-resource metadata and the authorization-server metadata the server points to | Plain `GET` requests for the metadata documents, with the same User-Agent. Only https URLs on public addresses are followed (for a server under test on a local address, also plain http to that same host) |
| That server's authorization server, only with `--oauth` | The sign-in you approve in your browser, client registration where offered, the token exchange and revocation | Where dynamic registration is offered, a one-time client registration with the client name "Gatecheck for MCP (read-only tool listing)"; the redirect URI `http://127.0.0.1:<port>/callback`; the scopes you pass with `--scope`; the MCP server URL as the `resource`; the authorization code and PKCE verifier; your app's client ID and secret if you give them; and, when the server advertises a revocation endpoint, the access token, posted there to revoke it. These requests use the User-Agent `gatecheck-oauth`. The token is kept in memory only and never written to disk |

Documents you share with Gatecheck (a DPA, an audit report) are read by the AI agent in your session and are never sent anywhere by Gatecheck's scripts. Records cite them by title, issuer and date only, and the skill tells the agent not to copy their contents into reports or the library.

Reports, manifests, calendar files and the register are written only to the output paths you choose. The AI agent you run Gatecheck in has its own data-handling terms, and those govern your conversation with it.
