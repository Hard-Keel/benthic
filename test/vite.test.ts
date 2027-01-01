// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// An old Vite whose development server is opened to the network: the release, the setting, and the two joined.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanFiles } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";
import { BLOCKS_READ, CONFIG_READ, opensVite, readsVite, VITE_FINDING, viteInLock, viteLacksFix } from "../src/vite.ts";
import { walkFolder } from "../src/walk.ts";

type Files = Record<string, string>;
const scan = (files: Files) => scanFiles(Object.entries(files).map(([path, content]) => ({ path, content }))).findings.filter((f) => f.algorithm === VITE_FINDING);
const at = (files: Files) => scan(files).map((f) => [f.file, f.line, f.title.match(/^Vite (\S+)/)![1]]);
const pkg = (dev: string, vite = "^6.3.0") => `{\n  "scripts": {\n    "dev": ${JSON.stringify(dev)}\n  },\n  "devDependencies": { "vite": "${vite}" }\n}`;
const lock = (v: string, more = "") => `{\n "packages": {\n  "node_modules/vite": {\n   "version": "${v}",\n   "resolved": "https://registry.npmjs.org/vite/-/vite-${v}.tgz"\n  }${more}\n }\n}`;
const roll = (v: string) => `,\n  "node_modules/rolldown": {\n   "version": "${v}"\n  }`;

test("vite: which releases have the hole", () => {
  for (const v of ["4.5.14", "5.4.21", "6.4.5", "7.3.7", "8.0.12", "8.1.6", "8.2.4", "8.3.6"]) assert.ok(viteLacksFix(v), v);
  for (const v of ["3.2.11", "6.4.6", "7.3.8", "7.4.0", "8.1.7", "8.2.6", "8.3.7", "8.4.0", "9.0.0", "8.3.0-beta.1", "", "latest"]) assert.ok(!viteLacksFix(v), v);
  // rolldown can be newer than the Vite that asked for it.
  for (const [v, r, old] of [["8.1.2", "1.1.7", false], ["8.1.2", "1.1.6", true], ["8.3.6", "1.2.18", false], ["8.3.6", "1.2.17", true], ["8.3.6", "1.3.0", true], ["8.3.6", "1.3.1", false], ["8.0.3", "1.3.1", true]] as const) assert.equal(viteLacksFix(v, [r]), old, `${v} with rolldown ${r}`);
  assert.ok(viteLacksFix("8.3.6", ["1.2.18", "1.1.0"]));
  assert.deepEqual([CONFIG_READ, BLOCKS_READ], [67_000, 7]);
  assert.ok(KNOWN_ALGORITHMS.has(VITE_FINDING));
});

test("vite: the release each kind of lock file installed", () => {
  assert.deepEqual(viteInLock("package-lock.json", lock("6.3.5", roll("1.2.3"))), { vite: ["6.3.5"], rolldown: ["1.2.3"] });
  assert.deepEqual(viteInLock("yarn.lock", `"vite@^5.0.0 || ^6.0.0", vite@^6.3.0:\n  version "6.3.5"\n  resolved "https://registry.yarnpkg.com/vite/-/vite-6.3.5.tgz#abc"\n`)?.vite, ["6.3.5"]);
  assert.deepEqual(viteInLock("pnpm-lock.yaml", `packages:\n\n  vite@6.3.5:\n    resolution: {integrity: sha512-x}\n    peerDependencies:\n      vite: ^7.0.0\n\nsnapshots:\n\n  vite@6.3.5(@types/node@22.1.0):\n    dependencies:\n      esbuild: 0.25.0\n`)?.vite, ["6.3.5"]);
  assert.deepEqual(viteInLock("pnpm-lock.yaml", `packages:\n\n  /vite/4.5.0_abc:\n    dev: true\n`)?.vite, ["4.5.0"]);
  assert.deepEqual(viteInLock("bun.lock", `{\n  "packages": {\n    "vite": ["vite@6.3.5", "", {}, "sha512-x"],\n  }\n}`)?.vite, ["6.3.5"]);
  assert.equal(viteInLock("package-lock.json", `{\n "packages": {\n  "node_modules/@acme/vite": {\n   "version": "5.0.0",\n   "resolved": "https://registry.npmjs.org/@acme/vite/-/vite-5.0.0.tgz"\n  },\n  "node_modules/vite-node": {\n   "version": "3.0.0"\n  }\n }\n}`), null);
  assert.equal(viteInLock("poetry.lock", `name = "vite"\nversion = "5.0.0"`), null);
});

test("vite: commands that open the server, and ones that don't", () => {
  const cmd = (t: string, path = "Dockerfile") => opensVite({ path, code: [t] }, new Set(["dev"])) === 0;
  for (const t of ["RUN vite --host", "CMD vite dev --host 0.0.0.0 --port 3000", "CMD [\"npx\", \"vite\", \"--host\", \"0.0.0.0\"]", "CMD [\"npm\", \"run\", \"dev\", \"--\", \"--host\"]", "CMD yarn dev --host=0.0.0.0", "node_modules/.bin/vite --port 80 --host ::", "vite --host .", "vite ./web --host 192.168.1.20", "npx astro dev --host", "vite --host true"]) assert.ok(cmd(t), t);
  for (const t of ["vite", "vite --port 3000", "vite --host localhost", "vite --host=127.0.0.1", "vite --host ::1", "vite build --host", "vite preview --host", "vite --host $HOST", "vite --host dev.local", "vite-node --host", "my-vite --host", "vitest --host", "webpack serve --host 0.0.0.0", "npm run start -- --host", "vite && other --host", "echo vite; serve --host"]) assert.ok(!cmd(t), t);
});

test("vite: the server block of a configuration file, and no other block", () => {
  const line = (t: string, path = "vite.config.ts") => opensVite({ path, code: t.split("\n") }, new Set());
  assert.equal(line("export default defineConfig({\n  server: {\n    port: 3000,\n    host: true,\n  },\n})"), 3);
  assert.equal(line("export default {\n  server: { proxy: { '/api': { target: 'http://x', host: 'y' } }, host: '0.0.0.0' },\n}"), 1);
  assert.equal(line("export default { server: { \"host\": \"::\" } }", "astro.config.mjs"), 0);
  for (const t of ["export default { preview: { host: true } }", "export default { server: { host: false } }", "export default { server: { host: 'localhost' } }", "export default { server: { hmr: { host: '0.0.0.0' } } }", "export default { server: { port: 1 }, preview: { host: true } }", "export default { server: { host: process.env.HOST } }", "export default { myserver: { host: true } }", "export default { server: { hostname: true, x: 'host: true' } }"]) assert.equal(line(t), -1, t);
  for (const p of ["vite.config.js", "apps/web/vite.config.mts", "electron.vite.config.ts", "Procfile", "package.json", "compose.yaml", "deploy/start.sh"]) assert.ok(readsVite(p), p);
  for (const p of ["src/server.ts", "README.md", "package-lock.json", ".github/workflows/e2e.yml", "test/fixtures/package.json"]) assert.ok(!readsVite(p), p);
});

test("vite: both halves are needed, and one project is one result", () => {
  assert.deepEqual(at({ "package.json": pkg("vite --host"), "package-lock.json": lock("6.3.5") }), [["package.json", 3, "6.3.5"]]);
  assert.deepEqual(at({ "package.json": pkg("vite"), "package-lock.json": lock("6.3.5") }), [], "an old Vite alone");
  assert.deepEqual(at({ "package.json": pkg("vite --host"), "package-lock.json": lock("6.4.6") }), [], "a fixed Vite");
  assert.deepEqual(at({ "package.json": pkg("vite --host") }), [], "a range says nothing certain");
  assert.deepEqual(at({ "package.json": pkg("vite --host", "^5.4.0") }), [["package.json", 3, "5"]], "no release of 5 has the fix");
  assert.deepEqual(at({ "package.json": pkg("vite --host", "7.3.1") }), [["package.json", 3, "7.3.1"]]);
  const all = scan({ "package.json": pkg("vite"), "package-lock.json": lock("6.3.5"), "vite.config.js": "export default {\n  server: { host: true },\n}", Dockerfile: "FROM node:22\nCMD [\"npm\", \"run\", \"dev\", \"--\", \"--host\"]" });
  assert.deepEqual(all.map((f) => [f.file, f.line, f.severity]), [["vite.config.js", 2, "high"]]);
  assert.match(all[0].fix!, /1 more place in this project opens it too.*not whether a stranger could reach it/);
  assert.doesNotMatch(all[0].title, /without the November 2026 fix.*without/);
});

test("vite: in a repository of several projects, each goes by its own release", () => {
  const two = lock("7.3.1", `,\n  "apps/old/node_modules/vite": {\n   "version": "5.4.2"\n  }`);
  assert.deepEqual(at({ "package-lock.json": two, "apps/old/package.json": pkg("vite --host", "^5.4.0") }), [["apps/old/package.json", 3, "5.4.2"]]);
  assert.deepEqual(at({ "a/package.json": pkg("vite --host"), "a/package-lock.json": lock("7.4.0"), "b/package.json": pkg("vite", "^5.0.0"), "b/package-lock.json": lock("5.4.2") }), [], "the old one is not the open one");
  assert.deepEqual(at({ "package-lock.json": lock("7.4.0"), "old/package.json": pkg("vite --host", "^5.0.0") }), [["old/package.json", 3, "5"]], "a lock file that holds no Vite 5 isn't this project's");
  assert.deepEqual(at({ "web/package.json": pkg("vite"), "web/package-lock.json": lock("6.3.5"), "deploy/start.sh": "npm run dev -- --host 0.0.0.0" }), [["deploy/start.sh", 1, "6.3.5"]]);
  for (const p of ["examples/a", "test/app"]) assert.deepEqual(at({ [`${p}/package.json`]: pkg("vite --host", "5.4.0") }), [], p);
});

test("vite: a folder scan keeps the lock files that say which Vite is installed, and no others", () => {
  const dir = mkdtempSync(join(tmpdir(), "benthic-vite-"));
  for (const [d, v] of [["old", "6.3.5"], ["new", "7.4.0"], ["none", ""]]) {
    mkdirSync(join(dir, d));
    writeFileSync(join(dir, d, "package.json"), pkg(v ? "vite --host" : "node ."));
    writeFileSync(join(dir, d, "package-lock.json"), v ? lock(v) : "{}");
  }
  const files = walkFolder(dir).files;
  assert.deepEqual(files.map((f) => f.path).sort(), ["new/package-lock.json", "new/package.json", "none/package.json", "old/package-lock.json", "old/package.json"]);
  assert.deepEqual(scanFiles(files).findings.map((f) => [f.file, f.algorithm]), [["old/package.json", VITE_FINDING]]);
});

test("vite: only an added line counts in a pull request, and odd files don't slow it down", () => {
  const files = (n: number) => [{ path: "package.json", content: pkg("vite --host", "5.4.0"), onlyLines: new Set([n]) }];
  assert.equal(scanFiles(files(3)).findings.length, 1);
  assert.equal(scanFiles(files(5)).findings.length, 0);
  const t = Date.now();
  opensVite({ path: "vite.config.js", code: ["server:{".repeat(20_000)] }, new Set());
  opensVite({ path: "vite.config.js", code: ["server:{'".repeat(20_000)] }, new Set());
  opensVite({ path: "Dockerfile", code: Array(3_000).fill(`${"vite ".repeat(380)} --host`) }, new Set());
  assert.ok(Date.now() - t < 5_000, `${Date.now() - t} ms`);
});
