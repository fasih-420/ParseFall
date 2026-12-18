#!/usr/bin/env node
/**
 * Minimal intentionally-vulnerable JSON service for CVE-2026-143945 testing.
 *
 * Run with:  ./node-v26.15.0-linux-x64/bin/node poc/http-target.js [port]
 * Then point remote_poc.py at it.
 */

const http = require("http");
const PORT = parseInt(process.argv[2], 10) || 18080;

const server = http.createServer((req, res) => {
  if (req.method !== "POST") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("CVE-2026-143945 test target\n");
    return;
  }

  let body = "";
  req.on("data", (chunk) => { body += chunk; });
  req.on("end", () => {
    try {
      const parsed = JSON.parse(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ echo: parsed }));
    } catch (e) {
      // The vulnerable pattern: the body is reused AFTER a failed parse.
      // split() on the corrupted string triggers the type confusion / crash.
      const parts = body.split("\n");
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        error: e.name,
        parts_type: typeof parts,
        parts_isArray: Array.isArray(parts),
      }));
    }
  });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`[target] listening on 127.0.0.1:${PORT} — node ${process.version}`);
  console.log(`[target] NOTE: this server is only vulnerable on Node 26.0.0 .. 26.15.0`);
});
