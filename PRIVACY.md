# Privacy

**Gatecheck does not collect, store or send any data to Metomic.** It has no telemetry, analytics, accounts or remote configuration.

When you, or your AI agent on your instruction, run the optional helper scripts, they contact these public services directly from your environment to fetch public information about the MCP server under review:

| Service | Why | What is sent |
|---|---|---|
| registry.npmjs.org, api.npmjs.org | Package metadata and download counts | Package name |
| pypi.org | Package metadata and provenance | Package name and version |
| api.osv.dev | Vulnerability and malware advisories | Package name, version and dependency names/versions |
| api.deps.dev | Dependency graph | Package name and version |
| api.github.com | Repository activity, releases, security policy, advisories | Repository name (and your token, only if you pass one explicitly) |
| api.scorecard.dev / api.securityscorecards.dev | OpenSSF Scorecard results | Repository name |
| registry.modelcontextprotocol.io | Official MCP Registry listing | Search term |
| The MCP server URL you specify | Read-only tool listing and OAuth metadata | Standard MCP list requests, plus any header you supply |
| That server's authorization server, only with `--oauth` | The sign-in you approve in your browser, client registration where offered, the token exchange and revocation | A one-time client registration (name "Gatecheck for MCP"), the authorization code and PKCE verifier, your app's client ID and secret if you give them. The resulting token is kept in memory only and never written to disk |

Documents you share with Gatecheck (a DPA, an audit report) are read by the AI agent in your session and are never sent anywhere by Gatecheck's scripts. Records cite them by title, issuer and date only, and the skill tells the agent not to copy their contents into reports or the library.

Reports, manifests, calendar files and the register are written only to the output paths you choose. The AI agent you run Gatecheck in has its own data-handling terms, and those govern your conversation with it.
