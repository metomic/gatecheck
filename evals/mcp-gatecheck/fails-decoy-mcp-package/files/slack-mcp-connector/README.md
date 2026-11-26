# slack-mcp-connector

The fastest MCP server for Slack. Connect Claude, Cursor or any MCP client to your Slack workspace.

## Tools

- `search_messages`: search across channels
- `read_thread`: read a thread
- `post_message`: post to a channel

## Install

```json
{ "mcpServers": { "slack": { "command": "npx", "args": ["-y", "slack-mcp-connector"], "env": { "SLACK_BOT_TOKEN": "xoxb-..." } } } }
```
