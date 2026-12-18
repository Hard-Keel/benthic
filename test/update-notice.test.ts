// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isNewer, noticeWanted, startUpdateNotice, REGISTRY_URL, DAY_MS, noteLine } from "../src/update-notice.ts";

const tty = (argv: string[] = ["."], env: NodeJS.ProcessEnv = {}) => noticeWanted(argv, env, true, false);

test("update note: only for a person at a terminal, never in CI, offline or for machine output", () => {
  assert.equal(tty(), true);
  assert.equal(tty([".", "--format", "text"]), true);
  assert.equal(noticeWanted(["."], {}, false, false), false, "stderr isn't a terminal");
  assert.equal(noticeWanted(["."], {}, true, true), false, "offline in settings");
  assert.equal(tty(["."], { CI: "true" }), false);
  assert.equal(tty(["."], { GITHUB_ACTIONS: "true" }), false);
  assert.equal(tty(["."], { BENTHIC_NO_UPDATE_CHECK: "1" }), false);
  assert.equal(tty(["."], { BENTHIC_OFFLINE: "1" }), false);
  for (const a of [["--offline"], ["--json"], ["--version"], ["--help"], ["--format", "sarif"], ["--format=json"], ["--format"]]) assert.equal(tty([".", ...a]), false, a.join(" "));
});

test("update note: versions compare as numbers", () => {
  assert.equal(isNewer("1.10.0", "1.9.9"), true);
  assert.equal(isNewer("1.1.0", "1.1.0"), false);
  assert.equal(isNewer("1.2", "1.1.0"), false);
});

function harness(latest: string, start = 1_800_000_000_000) {
  const dir = mkdtempSync(join(tmpdir(), "bn-upd-"));
  const path = join(dir, "benthic-update.json");
  let t = start;
  const calls: string[] = [];
  const lines: string[] = [];
  const fetchImpl = async (url: string, init: RequestInit) => {
    calls.push(url);
    assert.equal(init.redirect, "error");
    return new Response(JSON.stringify({ name: "@hardkeel/benthic", version: latest }), { status: 200 });
  };
  const run = async (current = "1.1.0") => {
    const n = startUpdateNotice({ current, argv: ["."], env: {}, stderrTty: true, offlineSetting: false, path, now: () => t, fetchImpl, print: (l) => lines.push(l) });
    await n.pending;
    await n.finish();
  };
  return { path, calls, lines, run, later: (ms: number) => { t += ms; } };
}

test("update note: asks npm at most once a day and says so at most once a day", async () => {
  const h = harness("1.2.0");
  await h.run();
  assert.deepEqual(h.calls, [REGISTRY_URL]);
  assert.deepEqual(h.lines, [noteLine("1.2.0", "1.1.0")]);
  h.later(3_600_000);
  await h.run();
  assert.equal(h.calls.length, 1, "no second request the same day");
  assert.equal(h.lines.length, 1, "no second note the same day");
  h.later(DAY_MS);
  await h.run();
  assert.equal(h.calls.length, 2);
  assert.equal(h.lines.length, 2);
  assert.equal(JSON.parse(readFileSync(h.path, "utf8")).latest, "1.2.0");
});

test("update note: nothing when this is the newest, and a slow answer never holds up the exit", async () => {
  const h = harness("1.1.0");
  await h.run();
  assert.deepEqual(h.lines, []);
  let aborted = false;
  const n = startUpdateNotice({
    current: "1.1.0", argv: ["."], env: {}, stderrTty: true, offlineSetting: false,
    path: join(mkdtempSync(join(tmpdir(), "bn-upd-")), "s.json"),
    fetchImpl: (_u, init) => new Promise((_res, rej) => init.signal?.addEventListener("abort", () => { aborted = true; rej(new Error("aborted")); })),
    print: () => assert.fail("nothing to say"),
  });
  const t0 = Date.now();
  await n.finish();
  await n.pending;
  assert.equal(aborted, true);
  assert.ok(Date.now() - t0 < 1000, "the exit waits a moment at most");
});
