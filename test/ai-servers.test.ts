// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// AI servers left open on a network, and leaked keys for AI services.
import { test } from "node:test";
import assert from "node:assert/strict";
import { deviceFindings, runNetwork, type HttpPeek, type NetIO } from "../src/map-network.ts";
import { ActivityLog } from "../src/map-activity.ts";
import { findSecrets, mask, PROVIDER_RULES } from "../src/secrets.ts";
import { scanFile } from "../src/scan.ts";

const look = (port: number, page: HttpPeek) => deviceFindings({ ip: "192.168.1.9", open: [port], pages: [{ port, tls: false, page }] }).findings.map((f) => f.title);

test("AI servers with no sign-in are named from their front page", () => {
  assert.match(look(11434, { status: 200, says: "Ollama is running" })[0], /no sign-in \(Ollama\)/);
  assert.match(look(1234, { status: 200, says: '{"error":"Unexpected endpoint or method. (GET /)"}' })[0], /LM Studio/);
  assert.match(look(8188, { status: 200, title: "ComfyUI", says: "<!doctype html>" })[0], /ComfyUI/);
  assert.match(look(5000, { status: 200, title: "MLflow", says: "<!doctype html>" })[0], /MLflow/);
});

test("an open port alone, a sign-in page or a page that talks about one is not a finding", () => {
  assert.deepEqual(look(11434, { status: 200, says: "hello" }), []);
  assert.deepEqual(look(1234, { status: 404 }), []);
  assert.deepEqual(look(8188, { status: 401, title: "ComfyUI" }), []);
  assert.deepEqual(look(5000, { status: 401, says: "You are not authenticated" }), []);
  assert.deepEqual(look(80, { status: 200, title: "How to install Ollama", says: "<p>Ollama is running" }), []);
  assert.deepEqual(look(8080, { status: 200, title: "Open WebUI" }), []);
});

test("one front page is read per AI port, and the rest of the run is unchanged", async () => {
  const asked: string[] = [];
  const io: NetIO = {
    interfaces: () => [{ address: "192.168.1.50", cidr: "192.168.1.50/24" }],
    probe: async (host, port) => (host !== "192.168.1.9" ? "timeout" : port === 11434 ? "open" : "closed"),
    http: async (host, port) => { asked.push(`${host}:${port}`); return { status: 200, says: "Ollama is running" }; },
    cert: async () => null, upnp: async () => null, sleep: async () => {},
  };
  const r = await runNetwork({ ranges: ["192.168.1.0/28"] }, new ActivityLog(), { io, gapMs: 0 });
  assert.deepEqual(asked, ["192.168.1.9:11434"]);
  assert.deepEqual(r.findings.map((f) => [f.ruleId, f.severity]), [["net-ai-open", "medium"]]);
});

const KEYS: [string, string][] = [
  ["openrouter-key", `sk-or-v1-${"0f".repeat(32)}`], ["huggingface-token", `hf_${"AbCdEfGhIj".repeat(3)}KlMn`], ["replicate-token", `r8_${"Ab3".repeat(12)}x`],
  ["groq-key", `gsk_${"Ab3D".repeat(13)}`], ["xai-key", `xai-${"Ab3D".repeat(20)}`], ["perplexity-key", `pplx-${"Ab3D".repeat(12)}`],
];
test("keys for six more AI services are named, and masked down to their public beginning", () => {
  for (const [id, key] of KEYS) {
    const hits = findSecrets(`client = make("${key}")`, "app.py");
    assert.deepEqual(hits.map((h) => h.rule.id), [id]);
    assert.ok(PROVIDER_RULES.has(id));
    assert.ok(!mask(key).includes(key.slice(-8)), id);
  }
  assert.deepEqual(findSecrets(`hf_your_key_here gsk_short xai-short r8_ pplx-123 sk-or-v1-xxxx`, "app.py"), []);
});

test("a cloud firewall rule that opens Ollama's port to everyone is flagged by name", () => {
  const tf = `resource "aws_security_group" "ai" {\n  ingress {\n    from_port   = 11434\n    to_port     = 11434\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n`;
  assert.match(JSON.stringify(scanFile("main.tf", tf)), /Ollama \(11434\)/);
});
