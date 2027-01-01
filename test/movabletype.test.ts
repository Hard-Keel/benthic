// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Movable Type without the December 2026 fixes, and its setup page left among a site's files.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFile } from "../src/scan.ts";
import { MT_FINDING, MT_FIXED, MT_HEAD, MT_PREMIUM_FIXED, MT_WIZARD_FINDING, movableTypeLacksFix } from "../src/movabletype.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const at = (path: string, src: string) => scanFile(path, src).filter((f) => [MT_FINDING, MT_WIZARD_FINDING].includes(f.algorithm)).map((f) => [f.line, f.algorithm]);
// Shaped like the program's own file, not copied from it.
const pm = (product: string, schema: string) => `package MT;\nuse strict;\nour ( $VERSION, $SCHEMA_VERSION );\n( $VERSION, $SCHEMA_VERSION ) = ( '9', '${schema}' );\n( $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION ) = ( 'Movable Type', 'MT', '${product}' );\n`;

test("only a release certain to lack the fixes counts", () => {
  for (const [v, old] of [["9.3.2", true], ["9.3.3", false], ["9.3", false], ["9.0.12", true], ["9.0.13", false], ["9.0", false], ["9.2.0", true], ["9.1", true], ["8.8.8", true], ["8.8.9", false], ["8.8", false], ["8.0.5", true], ["7.9.4", true], ["v6.8.6", true], ["10.0.0", false], ["9", false]] as const) assert.equal(movableTypeLacksFix(v), old, v);
  for (const [v, old] of [["2.20", true], ["2.21", false], ["1.60", true], ["9.3.2", true], ["9.3.3", false]] as const) assert.equal(movableTypeLacksFix(v, true), old, `Premium ${v}`);
  assert.deepEqual([MT_FIXED, MT_PREMIUM_FIXED, MT_HEAD], [["8.8.9", "9.0.13", "9.3.3"], "2.21.0", 71]);
  for (const n of [MT_FINDING, MT_WIZARD_FINDING]) assert.ok(KNOWN_ALGORITHMS.has(n), n);
});

test("the release is read from the program's own files, and the number of its database layout only where that settles it", () => {
  assert.deepEqual(at("cgi-bin/mt/lib/MT.pm", pm("9.3.2", "9.003002")), [[5, MT_FINDING]]);
  assert.deepEqual(at("cgi-bin/mt/lib/MT.pm", pm("9.3.3", "9.003002")), []);
  assert.deepEqual(at("cgi-bin/mt/lib/MT.pm", pm("__PRODUCT_VERSION__", "9.003002")), [], "9.3.3 may keep the number of 9.3.2");
  assert.deepEqual(at("cgi-bin/mt/lib/MT.pm", pm("__PRODUCT_VERSION__", "8.004001")), [[4, MT_FINDING]]);
  assert.deepEqual(at("cgi-bin/mt/lib/MT.pm", pm("__PRODUCT_VERSION__", "7.0054")), [[4, MT_FINDING]]);
  assert.deepEqual(at("cgi-bin/mt/lib/MT.pm", pm("9.3.2", "9.003002").replace("package MT;", "package MT::Other;")), []);
  assert.deepEqual(at("other/MT.pm", pm("9.3.2", "9.003002")), []);
  assert.deepEqual(at("cgi-bin/mt/mt-check.cgi", "#!/usr/bin/perl\nmy $version = param('version');\n$version ||= '9.0.12';\n"), [[3, MT_FINDING]]);
  assert.deepEqual(at("cgi-bin/mt/mt-check.cgi", "$version ||= '9.0.13';\n"), []);
});

test("the setup page is reported where the real one is, and nothing else with that name", () => {
  const w = "#!/usr/bin/perl\nuse strict;\nuse lib 'lib';\nuse MT::Bootstrap App => 'MT::App::Wizard';\n";
  assert.deepEqual(at("cgi-bin/mt/mt-wizard.cgi", w), [[4, MT_WIZARD_FINDING]]);
  assert.deepEqual(at("cgi-bin/mt/mt-wizard.cgi", "#!/bin/sh\necho gone\n"), []);
  assert.deepEqual(at("cgi-bin/mt/mt.cgi", w.replace("Wizard", "CMS")), []);
  assert.match(scanFile("mt-wizard.cgi", w).find((f) => f.algorithm === MT_WIZARD_FINDING)!.fix, /Delete mt-wizard\.cgi.*only a copy of the program/);
});

test("setup files that name an old release", () => {
  assert.deepEqual(at("Dockerfile", "ARG MOVABLETYPE_VERSION=8.8.7\n"), [[1, MT_FINDING]]);
  assert.deepEqual(at("docker-compose.yml", "services:\n  cms:\n    image: acme/movabletype:9.0.11\n"), [[3, MT_FINDING]]);
  for (const [p, s] of [["Dockerfile", "ARG MOVABLE_TYPE_VERSION=9.3.3\n"], ["Dockerfile", "# ARG MOVABLETYPE_VERSION=8.8.7\n"], ["docker-compose.yml", "    image: movabletype:latest\n"], ["Dockerfile", "ARG MT_VERSION=2.1.0\n"], ["deploy.yml", "movabletype_theme_version: 1.2.0\n"]]) assert.deepEqual(at(p, s), [], s);
});
