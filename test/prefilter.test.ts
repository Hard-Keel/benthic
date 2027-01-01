// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The speed filter may only skip a rule that no line could match.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { couldMatch, loosen, runEnd } from "../src/prefilter.ts";
import { CRYPTO_RULES } from "../src/rules.ts";
import { SECRET_RULES } from "../src/secrets.ts";
import { INVENTORY_RULES } from "../src/inventory.ts";

const RULES: { id: string; pattern: RegExp; needs?: string[] }[] = [...CRYPTO_RULES, ...SECRET_RULES, ...INVENTORY_RULES];

test("no rule is skipped on a line it matches, whatever the lines around it say", () => {
  // The scanner's own tests name nearly everything it looks for, so their lines are the sample.
  const here = new URL(".", import.meta.url);
  const sample = new Set<string>();
  for (const f of readdirSync(here)) {
    if (!f.endsWith(".ts")) continue;
    for (const line of readFileSync(new URL(f, here), "utf8").split("\n")) {
      // Whole lines, and the pieces of code quoted in them.
      for (const t of [line, ...[...line.matchAll(/"((?:[^"\\]|\\.)*)"|`([^`]*)`|'((?:[^'\\]|\\.)*)'/g)].map((m) => (m[1] ?? m[2] ?? m[3]).replace(/\\(["'])/g, "$1"))]) if (t.length > 3 && t.length < 1000 && !/[\n]/.test(t)) sample.add(t);
    }
  }
  // Neighbors chosen to trip "not followed by" and "not preceded by" conditions.
  const around = [["", ""], [").digest_size", ").digest_size"], ["abc", "abc"], ["  x = (", "  )"], ["-_.", "-_."]];
  const matched = new Set<string>();
  for (const line of sample) {
    for (const r of RULES) {
      r.pattern.lastIndex = 0;
      if (!line.match(r.pattern)) continue;
      // A rule's own "needs" list is the scan's rule already, so it is left out of this check.
      const bare = [{ pattern: r.pattern }];
      for (const [before, after] of around) assert.equal(couldMatch(bare, `${before}\n${line}\n${after}`).length, 1, `${r.id} skipped on: ${line}`);
      matched.add(r.id);
    }
  }
  assert.ok(matched.size > 100, `only ${matched.size} rules seen`);
});

test("the filter does skip rules, and gives up where it can't promise", () => {
  const plain = "x = 1\n".repeat(20);
  assert.ok(couldMatch(RULES, plain).length < RULES.length / 10);
  assert.equal(loosen(/(['"])key\1/), null);
  assert.equal(loosen(/a(?!b)*c/), null);
  assert.ok(loosen(/\bmd5\((?!\s*\))/)!.test("md5(\n)"));
  assert.ok(loosen(/[(?!]x$/)!.test("?x\nmore"));
  assert.ok(loosen(/(?<![\w.])DES(?!\w)/i)!.test("a.des3"));
});

test("a run of lines stays short, and always moves on", () => {
  assert.equal(runEnd(Array(200).fill("x"), 0), 50);
  assert.equal(runEnd(Array(200).fill("x".repeat(1999)), 10), 12);
  assert.equal(runEnd(["x".repeat(9000), "y"], 0), 1);
  assert.equal(runEnd(["a", "b"], 1), 2);
});
