// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Poisoned releases of AI packages, in each kind of lock file, setup file and command that names one. Only names and
// version numbers are written here; none of the packages is present.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attackOn, DENY_REACH, findPoisoned, isLockFile, LOCK_READ_MAX, POISONED_FINDING, poisonedCount } from "../src/poisoned.ts";
import { scanFile, scanFiles, scanPatch } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";
import { walkFolder } from "../src/walk.ts";
import { relevantChange } from "../src/watch.ts";

const at = (path: string, text: string) => scanFile(path, text).filter((f) => f.algorithm === POISONED_FINDING).map((f) => [f.line, f.title.replace(/ (?:is|are) .*/, "")]);
const none = (path: string, text: string) => assert.deepEqual(at(path, text), [], `${path}: ${text}`);

test("poisoned: the list is whole, and an exact release is what counts", () => {
  assert.equal(poisonedCount(), 240);
  for (const [eco, n, v] of [["pypi", "pymilvus", "3.0.6"], ["pypi", "LiteLLM", "1.107.0"], ["pypi", "Agent_Framework", "1.26.2"], ["npm", "@mastra/auth-auth0", "1.0.2"], ["npm", "@mastra/voice-xai-realtime", "0.1.2"], ["npm", "easy-day-js", "1.11.21"], ["npm", "postmark-mcp", "1.0.18"], ["pypi", "adalflow", "1.1.10"], ["pypi", "mcp_time_kit", "1.0.1"], ["npm", "mcp-memory-kit", "1.0.2"], ["npm", "@ironwallet/mcp-server", "1.3.2"], ["pypi", "Trustwallet.MCP", "0.4.0"], ["pypi", "evm-mcp", "0.3.0"], ["pypi", "recursive-common", "99.0.0"]] as const) assert.ok(attackOn(eco, n, v), `${n} ${v}`);
  for (const [eco, n, v] of [["pypi", "pymilvus", "3.0.5"], ["pypi", "litellm", "1.107.1"], ["pypi", "litellm", "1.107.0rc1"], ["npm", "litellm", "1.107.0"], ["npm", "@mastra/core", "1.42.0"], ["npm", "postmark-mcp", "1.0.15"], ["pypi", "adalflow", "1.1.4"], ["pypi", "adalflow", "1.1.14"], ["npm", "constructor", "1.0.0"], ["pypi", "pytorch-lightning", "2.6.2"], ["npm", "mcp-memory-kit", "1.0.1"], ["npm", "mcp-time-kit", "1.0.1"], ["npm", "@ironwallet/mcp-server", "1.3.0"], ["pypi", "mcp-server-time", "1.0.1"], ["pypi", "coinbase-mcp", "0.5.0"], ["npm", "evm-mcp", "0.3.0"], ["pypi", "recursiveai", "0.1.0"]] as const) assert.equal(attackOn(eco, n, v), null, `${n} ${v}`);
  assert.deepEqual([LOCK_READ_MAX, DENY_REACH], [23_000_000, 61]);
  assert.ok(KNOWN_ALGORITHMS.has(POISONED_FINDING));
});

test("poisoned: npm, yarn, pnpm and bun lock files", () => {
  assert.deepEqual(at("package-lock.json", `{\n "packages": {\n  "": {\n   "dependencies": { "cline": "^2.2.0" }\n  },\n  "node_modules/x/node_modules/cline": {\n   "version": "2.3.0",\n   "resolved": "https://registry.npmjs.org/cline/-/cline-2.3.0.tgz"\n  }\n }\n}`), [[7, "cline 2.3.0"]]);
  assert.deepEqual(at("web/package-lock.json", `{\n "dependencies": {\n  "@mastra/core": {\n   "version": "1.42.1",\n   "requires": {\n    "easy-day-js": "^1.11.21"\n   }\n  },\n  "easy-day-js": {\n   "version": "1.11.22"\n  }\n }\n}`), [[4, "@mastra/core 1.42.1 and 1 more"]]);
  assert.deepEqual(at("package-lock.json", `   "resolved": "https://npm.corp.example/@mistralai/mistralai/-/mistralai-2.2.3.tgz",`), [[1, "@mistralai/mistralai 2.2.3"]]);
  assert.deepEqual(at("yarn.lock", `"@mastra/core@^1.42.0", "@mastra/core@^1.41.0":\n  version "1.42.1"\n  resolved "https://registry.yarnpkg.com/@mastra/core/-/core-1.42.1.tgz#abc"\n\ncline@^2.0.0:\n  version "2.4.0"\n`), [[2, "@mastra/core 1.42.1"]]);
  assert.deepEqual(at("yarn.lock", `"cline@npm:^2.2.0":\n  version: 2.3.0\n  resolution: "cline@npm:2.3.0"\n`), [[2, "cline 2.3.0"]]);
  assert.deepEqual(at("pnpm-lock.yaml", `importers:\n  .:\n    dependencies:\n      '@mastra/core':\n        specifier: ^1.42.0\n        version: 1.42.1(zod@3.25.0)\npackages:\n  '@mastra/core@1.42.1':\n    resolution: {integrity: sha512-x}\n`), [[6, "@mastra/core 1.42.1"]]);
  assert.deepEqual(at("pnpm-lock.yaml", `packages:\n\n  /cline/2.3.0:\n    resolution: {}\n  /@mistralai/mistralai/2.2.4_zod@3:\n    resolution: {}\n`), [[3, "cline 2.3.0"], [5, "@mistralai/mistralai 2.2.4"]]);
  assert.deepEqual(at("bun.lock", `{\n  "packages": {\n    "cline": ["cline@2.3.0", "", {}, "sha512-x"],\n  }\n}`), [[3, "cline 2.3.0"]]);
  none("package-lock.json", `{\n "packages": {\n  "node_modules/cline": {\n   "version": "2.4.0"\n  },\n  "node_modules/other": {\n   "version": "2.3.0"\n  },\n  "node_modules/incline": {\n   "version": "2.3.0",\n   "resolved": "https://registry.npmjs.org/incline/-/incline-2.3.0.tgz"\n  }\n }\n}`);
  none("yarn.lock", `incline@^2.3.0:\n  version "2.3.0"\n\n"@x/cline@^2.3.0":\n  version "2.3.0"\n`);
  none("pnpm-lock.yaml", `packages:\n  incline@2.3.0:\n    resolution: {}\n  '@x/cline@2.3.0':\n    resolution: {}\n  cline@2.3.0-beta.1:\n    resolution: {}\n`);
});

test("poisoned: Python lock files, and the short change a pull request shows", () => {
  for (const f of ["uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"]) assert.deepEqual(at(f, `[[package]]\nname = "zlib"\nversion = "1.107.0"\n\n[[package]]\nname = "litellm"\nversion = "1.107.0"\ndescription = "x"\n`), [[7, "litellm 1.107.0"]], f);
  assert.deepEqual(at("Pipfile.lock", `{\n    "default": {\n        "pymilvus": {\n            "hashes": [\n                "sha256:x"\n            ],\n            "index": "pypi",\n            "version": "==3.0.6"\n        }\n    }\n}`), [[8, "pymilvus 3.0.6"]]);
  none("uv.lock", `[[package]]\nname = "litellm"\nversion = "1.106.2"\n\n[[package]]\nname = "other"\nversion = "1.107.0"\n`);
  const patch = `@@ -10,3 +10,3 @@\n name = "agent-framework"\n-version = "1.26.0"\n+version = "1.26.1"\n-sdist = { url = "https://files.pythonhosted.org/packages/a/agent_framework-1.26.0.tar.gz" }\n+sdist = { url = "https://files.pythonhosted.org/packages/b/agent_framework-1.26.1.tar.gz" }`;
  assert.deepEqual(scanPatch("uv.lock", patch).map((f) => [f.line, f.algorithm]), [[12, POISONED_FINDING]]);
  assert.deepEqual(at("poetry.lock", `    {file = "litellm-1.82.8-py3-none-any.whl", hash = "sha256:x"},`), [[1, "litellm 1.82.8"]]);
});

test("poisoned: requirements, commands, tool server settings and images", () => {
  const found: [string, string, string][] = [
    ["requirements.txt", "litellm[proxy]==1.82.7  # gateway", "litellm 1.82.7"],
    ["requirements/dev.in", "Guardrails_AI == 0.10.1", "Guardrails_AI 0.10.1"],
    ["constraints.txt", "lightning===2.6.3 ; python_version > '3.9'", "lightning 2.6.3"],
    ["pyproject.toml", `[project]\ndependencies = [\n  "mistralai==2.4.6",\n]`, "mistralai 2.4.6"],
    ["pyproject.toml", `[tool.poetry.dependencies]\nultralytics = "8.3.41"`, "ultralytics 8.3.41"],
    ["Pipfile", `[packages]\nadalflow = {version = "==1.1.13", extras = ["openai"]}`, "adalflow 1.1.13"],
    ["package.json", `{\n  "devDependencies": {\n    "mastra": "1.13.1"\n  }\n}`, "mastra 1.13.1"],
    ["Dockerfile", "FROM python:3.12\nRUN pip install --no-cache-dir 'openai-mcp==2.41.2'", "openai-mcp 2.41.2"],
    ["Dockerfile", "FROM ghcr.io/berriai/litellm:v1.107.0", "LiteLLM image 1.107.0"],
    ["docker-compose.yml", "services:\n  gw:\n    image: litellm/litellm:v1.107.0", "LiteLLM image 1.107.0"],
    ["deploy.yaml", "image: ghcr.io/54yyyu/zotero-mcp:0.18.2-all", "Zotero's AI tool server image 0.18.2"],
    [".env", "LITELLM_VERSION=1.107.0", "LITELLM 1.107.0"],
    ["setup.sh", "npm install -g cline@2.3.0", "cline 2.3.0"],
    [".mcp.json", `{\n "mcpServers": {\n  "mail": {\n   "command": "npx",\n   "args": ["-y", "postmark-mcp@1.0.16"]\n  }\n }\n}`, "postmark-mcp 1.0.16"],
    [".cursor/mcp.json", `{\n "mcpServers": {\n  "z": {\n   "command": "uvx",\n   "args": ["zotero-mcp-server@0.18.1"]\n  }\n }\n}`, "zotero-mcp-server 0.18.1"],
    [".github/workflows/ci.yml", "    - run: uvx litellm@1.82.8 --help", "litellm 1.82.8"],
    ["e2e/requirements.txt", "litellm==1.107.0", "litellm 1.107.0"],
    [".mcp.json", `{\n "mcpServers": {\n  "t": {\n   "command": "uvx",\n   "args": ["mcp-time-kit@1.0.2"]\n  }\n }\n}`, "mcp-time-kit 1.0.2"],
    [".mcp.json", `{\n "mcpServers": {\n  "f": {\n   "command": "npx",\n   "args": ["-y", "mcp-filesystem-kit@1.0.2"]\n  }\n }\n}`, "mcp-filesystem-kit 1.0.2"],
    [".mcp.json", `{\n "mcpServers": {\n  "w": {\n   "command": "npx",\n   "args": ["-y", "@ironwallet/mcp-server@1.3.1"]\n  }\n }\n}`, "@ironwallet/mcp-server 1.3.1"],
    ["requirements.txt", "phantom_wallet_mcp==0.2.0", "phantom_wallet_mcp 0.2.0"],
    ["requirements.txt", "recursive-common==99.0.0", "recursive-common 99.0.0"],
  ];
  for (const [p, t, want] of found) assert.deepEqual(at(p, t).map((x) => x[1]), [want], `${p}: ${t}`);
});

test("poisoned: ranges, other packages, notes and lists of blocked releases are left alone", () => {
  for (const [p, t] of [
    ["requirements.txt", "litellm>=1.107.0"], ["requirements.txt", "litellm!=1.107.0"], ["requirements.txt", "litellm==1.107.0.post1"], ["requirements.txt", "# litellm==1.107.0 was poisoned"], ["requirements.txt", "my-litellm==1.107.0"], ["requirements.txt", "litellm-extras==1.107.0"],
    ["package.json", `{ "dependencies": {\n "cline": "^2.3.0",\n "mastra": "~1.13.1",\n "version": "2.3.0"\n} }`], ["package.json", `{\n "name": "cline",\n "version": "2.3.0"\n}`],
    ["Dockerfile", "FROM ghcr.io/berriai/litellm:v1.107.0-rc.1"], ["Dockerfile", "FROM ghcr.io/berriai/litellm:latest"], ["docker-compose.yml", "image: ghcr.io/54yyyu/zotero-mcp:0.18.0"],
    ["renovate.yml", "blocked:\n  - litellm==1.107.0\n  - pymilvus==3.0.6"], ["policy.yaml", "rules:\n  malicious_packages:\n    pypi:\n      - litellm==1.107.0"], ["policy.json", `{\n  "deniedReleases": [\n    "cline@2.3.0"\n  ]\n}`],
    ["CHANGELOG.md", "Removed litellm==1.107.0"], ["src/list.py", `BAD = ["litellm==1.107.0"]`], ["test/fixtures/requirements.txt", "litellm==1.107.0"], ["fixtures/package-lock.json", `"resolved": "https://registry.npmjs.org/cline/-/cline-2.3.0.tgz"`],
    ["node_modules/x/package-lock.json", `"resolved": "https://registry.npmjs.org/cline/-/cline-2.3.0.tgz"`],
  ]) none(p, t);
});

test("poisoned: the advice says what to do first, and doesn't claim an install", () => {
  const f = scanFile("requirements.txt", "pymilvus==3.0.6")[0];
  assert.deepEqual([f.title, f.severity, f.kind], ["pymilvus 3.0.6 is poisoned (December 22, 2026)", "critical", "config"]);
  assert.match(f.fix, /Clean or rebuild each one first, then replace, from another computer.*Move to pymilvus 3\.0\.5.*not when or where it was installed/);
  const c = scanFile("setup.sh", "npx cline@2.3.0")[0];
  assert.deepEqual([c.title, c.severity], ["cline 2.3.0 is an intruder's release (February 17, 2026)", "medium"]);
  assert.doesNotMatch(c.fix, /broken into/);
});

test("poisoned: a folder scan reads lock files for this alone, large ones too, and watch sees them change", () => {
  const dir = mkdtempSync(join(tmpdir(), "bn-poison-"));
  const many = Array.from({ length: 30_000 }, (_, i) => `  "node_modules/pkg-${i}": {\n   "version": "1.0.${i}",\n   "resolved": "https://registry.npmjs.org/pkg-${i}/-/pkg-${i}-1.0.${i}.tgz"\n  },`).join("\n");
  writeFileSync(join(dir, "package-lock.json"), `{\n "packages": {\n${many}\n  "node_modules/cline": {\n   "version": "2.3.0"\n  }\n }\n}`);
  mkdirSync(join(dir, "clean"));
  writeFileSync(join(dir, "clean", "yarn.lock"), `md5@^2.0.0:\n  version "2.3.0"\ncline@^2.0.0:\n  version "2.4.0"\n`);
  const start = Date.now();
  const w = walkFolder(dir);
  assert.deepEqual(w.files.map((f) => f.path), ["package-lock.json"], "a clean lock file isn't kept");
  const r = scanFiles(w.files);
  assert.ok(Date.now() - start < 6_000);
  assert.deepEqual(r.findings.map((f) => f.title), ["cline 2.3.0 is an intruder's release (February 17, 2026)"]);
  assert.deepEqual([r.libraries, r.inventory, r.filesScanned], [[], [], 1]);
  assert.deepEqual([isLockFile("a/uv.lock"), isLockFile("Cargo.lock"), relevantChange("uv.lock"), relevantChange("app/package-lock.json"), relevantChange("node_modules/x/yarn.lock"), relevantChange("x.lock")], [true, false, true, true, false, false]);
  assert.deepEqual(findPoisoned("package-lock.json", [`"${"a@".repeat(9_000)} cline`, `${" ".repeat(19_000)}cline`]), []);
});

test("poisoned: every one of the December 2026 false packages gets past the first quick look", () => {
  const py = "mcp-fetch-kit@1.0.0 mcp-duckduckgo-kit@1.0.0 mcp-git-kit@1.0.0 mcp-time-kit@1.0.0 metamask-mcp@0.1.0 okx-mcp@0.1.0 phantom-mcp@0.1.0 rabby-mcp@0.1.0 metamask-wallet-mcp@0.2.0 okx-wallet-mcp@0.2.0 phantom-wallet-mcp@0.2.0 wallet-tools-mcp@0.2.0 evm-wallet-mcp@0.3.0 mcp-wallet-kit@0.3.0 evm-mcp@0.3.0 mcp-wallet@0.3.0 chain-wallet-mcp@0.1.0 coinbase-mcp@0.1.0 trustwallet-mcp@0.1.0 recursiveai@99.0.0 recursiveai-cli@99.0.0 recursive-common@99.0.0";
  for (const p of py.split(" ")) assert.deepEqual(at("requirements.txt", p.replace("@", "==")), [[1, p.replace("@", " ")]], p);
  for (const p of ["mcp-everything-kit@1.0.0", "mcp-filesystem-kit@1.0.2", "mcp-memory-kit@1.0.0", "mcp-sequential-thinking-kit@1.0.1", "@ironwallet/mcp-server@1.3.1"]) assert.deepEqual(at("setup.sh", `npm install ${p}`), [[1, p.replace(/@(?=[^@]*$)/, " ")]], p);
});
