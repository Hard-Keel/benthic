// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A copy of the WP Rocket plugin without the November 19, 2026 fix (CVE-2026-125812) in a WordPress site's files.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan.ts";
import { HEADER_LINES, ROCKET_FINDING, rocketLacksFix, rocketVersion } from "../src/wprocket.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const PATH = "wp-content/plugins/wp-rocket/wp-rocket.php";
const main = (v: string, name = "WP Rocket") => `<?php\n/**\n * Plugin Name: ${name}\n * Description: Speed.\n * Version: ${v}\n * Requires at least: 5.8\n */\n\ndefined( 'ABSPATH' ) || exit;\n`;
const found = (path: string, content: string) => scanFiles([{ path, content }]).findings.filter((f) => f.algorithm === ROCKET_FINDING);

test("only releases the hole reaches count", () => {
  for (const [v, old] of [["3.15", true], ["3.15.0", true], ["3.20.0.2", true], ["3.24", true], ["3.24.1", true], ["3.24.1.3", true], ["3.24.2", false], ["3.24.5", false], ["3.25", false], ["4.0", false], ["3.14.4", false], ["2.11.7", false]] as const)
    assert.equal(rocketLacksFix(v), old, v);
});

test("an old copy is reported at its version line, and what files can't show is said", () => {
  const [f] = found(PATH, main("3.20.0.2"));
  assert.deepEqual([f.line, f.severity, f.risk], [5, "high", "exposed"]);
  assert.equal(f.title, "WP Rocket 3.20.0.2 doesn't have the November 19, 2026 fix");
  assert.match(f.fix, /3\.24\.2 or later.*settings that start switched off.*this file can't show them/);
  assert.equal(found(PATH, main("3.20.0.2").replace(/\n/g, "\r\n")).length, 1, "Windows line ends");
  assert.ok(KNOWN_ALGORITHMS.has(ROCKET_FINDING));
});

test("a fixed copy, another plugin and other files stay quiet", () => {
  assert.equal(found(PATH, main("3.24.5")).length, 0);
  assert.equal(found(PATH, main("3.20", "WP Rocket Helper")).length, 0, "an add-on with its own numbers");
  assert.equal(found("wp-content/plugins/other/other.php", main("3.20")).length, 0);
  assert.equal(found(PATH, "<?php\n// Version: 3.20\n").length, 0);
  assert.equal(found(PATH, main("%version%")).length, 0);
  assert.equal(found(`tests/fixtures/${PATH}`, main("3.20")).length, 0);
  assert.equal(rocketVersion(PATH, [...Array(HEADER_LINES).fill(""), ...main("3.20").split("\n")]), null);
});
