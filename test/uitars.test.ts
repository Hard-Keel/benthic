// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// UI-TARS tool servers for AI programs, started so that other computers can reach them.

import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";
import { COMMAND_LINES, opensUitars, UITARS_FINDING, UITARS_KEPT } from "../src/uitars.ts";

const NAMES = [UITARS_FINDING, UITARS_KEPT];
const at = (files: Record<string, string>) => scanFiles(Object.entries(files).map(([path, content]) => ({ path, content }))).findings.filter((f) => NAMES.includes(f.algorithm)).map((f) => [f.file, f.line, f.severity]);
const mcp = (...args: string[]) => JSON.stringify({ mcpServers: { commands: { command: "npx", args: ["-y", ...args], env: { PORT: "1" } }, other: { command: "x", args: ["--port", "9"] } } }, null, 2);

test("UI-TARS: a port with no address of its own opens the server", () => {
  for (const c of [" x --port 8089 ", " x --port=8089 ", " x --port 8089 --host 0.0.0.0 ", " x --host :: --port 1 ", " x --port 1 --host 192.0.2.4 "]) assert.ok(opensUitars(c), c);
  for (const c of [" x ", " x --host 0.0.0.0 ", " x --port 8089 --host 127.0.0.1 ", " x --port 8089 --host=localhost ", " x --port 8089 --host ::1 ", " x --port 8089 --host $HOST ", " x --porter 1 "]) assert.ok(!opensUitars(c), c);
  for (const n of NAMES) assert.ok(KNOWN_ALGORITHMS.has(n), n);
  assert.equal(COMMAND_LINES, 19);
});

test("UI-TARS: found in scripts, containers, code and AI tool settings", () => {
  const P = "@agent-infra/mcp-server-commands";
  assert.deepEqual(at({ "start.sh": `#!/bin/sh\nnpx -y ${P}@latest --port 8089\n` }), [["start.sh", 2, "critical"]]);
  assert.deepEqual(at({ "start.sh": `#!/bin/sh\nnpx -y ${P} \\\n  --cwd /tmp \\\n  --port 8089\n` }), [["start.sh", 2, "critical"]]);
  assert.deepEqual(at({ Dockerfile: `FROM node:22\nCMD ["npx", "@agent-infra/mcp-server-filesystem", "--port", "8089"]\n` }), [["Dockerfile", 2, "high"]]);
  assert.deepEqual(at({ "docker-compose.yml": `services:\n  tools:\n    command:\n      - npx\n      - "@agent-infra/mcp-server-browser"\n      - --port\n      - "8089"\n    ports:\n      - "8089:8089"\n` }), [["docker-compose.yml", 5, "high"]]);
  assert.deepEqual(at({ ".mcp.json": mcp(P, "--port", "8089") }), [[".mcp.json", 7, "critical"]]);
  assert.deepEqual(at({ "package.json": `{\n  "scripts": { "tools": "npx ${P} --port 8089" }\n}\n` }), [["package.json", 2, "critical"]]);
  assert.deepEqual(at({ "src/run.ts": `spawn("npx", ["${P}", "--port", String(port)]);\n` }), [["src/run.ts", 1, "critical"]]);
});

test("UI-TARS: quiet where nothing listens, or only the computer itself can reach it", () => {
  const P = "@agent-infra/mcp-server-commands";
  assert.deepEqual(at({ ".mcp.json": mcp(P, "--cwd", "/tmp") }), []);
  assert.deepEqual(at({ ".mcp.json": mcp(P, "--port", "8089", "--host", "127.0.0.1") }), []);
  assert.deepEqual(at({ "start.sh": `# npx ${P} --port 8089\nnpx ${P}\nnode web.js --port 80\n` }), []);
  assert.deepEqual(at({ "start.sh": `npx ${P} && node web.js --port 80\n` }), []);
  assert.deepEqual(at({ "README.md": `npx ${P} --port 8089\n`, "test/run.sh": `npx ${P} --port 8089\n`, "a.sh": "npx @agent-infra/mcp-server-search --port 8089\n" }), []);
});

test("UI-TARS: a package that is only installed gets one milder word", () => {
  const dep = (n: string, v = "^1.2.0") => `{\n  "dependencies": {\n    "${n}": "${v}"\n  }\n}\n`;
  assert.deepEqual(at({ "package.json": dep("@agent-infra/mcp-server-commands") }), [["package.json", 3, "medium"]]);
  assert.deepEqual(at({ "package.json": dep("mcp-http-server", "latest") }), [["package.json", 3, "medium"]]);
  for (const f of [dep("mcp-http-server-kit"), dep("mcp-http-server", "2.0.0"), dep("@agent-infra/logger")]) assert.deepEqual(at({ "package.json": f }), [], f);
});

test("UI-TARS: a hostile file doesn't slow the scan", () => {
  const t = Date.now();
  at({ "a.sh": `${"npx @agent-infra/mcp-server-commands ".repeat(20_000)}\n`, "b.sh": "npx @agent-infra/mcp-server-commands \\\n".repeat(20_000) });
  assert.ok(Date.now() - t < 6_000, `${Date.now() - t} ms`);
});
