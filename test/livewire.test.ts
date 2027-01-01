// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Livewire locked at a release that lets a stranger run code (GHSA-cj62-77f8-5j8p, December 29, 2026).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LIVEWIRE_FINDING, livewireInLock, livewireLacksFix, usesPaging, VERSION_REACH } from "../src/livewire.ts";
import { scanFiles } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";
import { walkFolder } from "../src/walk.ts";
import { relevantChange } from "../src/watch.ts";

const lock = (v: string, name = "livewire/livewire") => `{\n    "_readme": ["This file locks the dependencies"],\n    "content-hash": "00",\n    "packages": [\n        {\n            "name": "laravel/framework",\n            "version": "v12.40.0"\n        },\n        {\n            "name": "${name}",\n            "version": "${v}",\n            "source": {"type": "git"}\n        }\n    ],\n    "packages-dev": []\n}\n`;
const PAGED = "<?php\nnamespace App\\Livewire;\n\nuse Livewire\\Component;\nuse Livewire\\WithPagination;\n\nclass Orders extends Component\n{\n    use WithPagination;\n}\n";
const found = (files: Record<string, string>) => scanFiles(Object.entries(files).map(([path, content]) => ({ path, content }))).findings.filter((f) => f.algorithm === LIVEWIRE_FINDING);

test("livewire: only the releases with the hole", () => {
  for (const v of ["v4.3.2", "4.3.2", "v4.3.9", "v4.4.0", "v4.4.13"]) assert.ok(livewireLacksFix(v), v);
  for (const v of ["v4.4.14", "v4.5.0", "v5.0.0", "v4.3.1", "v4.0.0", "v3.6.4", "v3.7.1", "v2.12.8", "dev-main", "4.x-dev", "v4.4.13-beta"]) assert.ok(!livewireLacksFix(v), v);
});

test("livewire: read from composer.lock, at the line that names the release", () => {
  const [f] = found({ "composer.lock": lock("v4.4.13") });
  assert.deepEqual([f.file, f.line, f.severity, f.risk], ["composer.lock", 11, "high", "exposed"]);
  assert.equal(f.title, "Livewire 4.4.13 lets a stranger run code on the server");
  assert.match(f.fix, /4\.4\.14 or later.*own code shows none.*APP_KEY.*not what a server runs now/);
  assert.ok(KNOWN_ALGORITHMS.has(LIVEWIRE_FINDING));
  assert.equal(found({ "composer.lock": lock("v4.4.13").replace(/\n/g, "\r\n") }).length, 1, "Windows line ends");
  assert.equal(livewireInLock("composer.lock", `"name": "livewire/livewire",\n${"\n".repeat(VERSION_REACH)}"version": "v4.4.13"`), null, "a version further away belongs to something else");
});

test("livewire: a paged list in the project's own code makes it critical", () => {
  const [f] = found({ "composer.lock": lock("v4.4.13"), "app/Livewire/Orders.php": PAGED });
  assert.equal(f.severity, "critical");
  assert.match(f.fix, /anyone who can open one of those pages/);
  assert.ok(usesPaging("a.php", "<?php\nclass A { \n use WithFileUploads, WithPagination;\n}"));
  assert.ok(!usesPaging("a.php", "<?php\n// WithPagination was removed\n"));
  assert.equal(found({ "one/composer.lock": lock("v4.4.13"), "two/app/Orders.php": PAGED })[0].severity, "high", "another project's list");
});

test("livewire: fixed releases, other packages and packages' own copies stay quiet", () => {
  assert.equal(found({ "composer.lock": lock("v4.4.14"), "app/Orders.php": PAGED }).length, 0);
  assert.equal(found({ "composer.lock": lock("v3.6.4") }).length, 0);
  assert.equal(found({ "composer.lock": lock("v4.4.13", "livewire/volt") }).length, 0);
  for (const p of ["vendor/x/composer.lock", "tests/fixtures/composer.lock", "examples/a/composer.lock", "composer.json"]) assert.equal(found({ [p]: lock("v4.4.13") }).length, 0, p);
});

test("livewire: a folder scan reads the lock file, and watch notices a change to it", () => {
  const dir = mkdtempSync(join(tmpdir(), "lw-"));
  try {
    mkdirSync(join(dir, "app"));
    writeFileSync(join(dir, "composer.lock"), lock("v4.3.5"));
    writeFileSync(join(dir, "app", "Orders.php"), PAGED);
    assert.deepEqual(scanFiles(walkFolder(dir).files).findings.filter((f) => f.algorithm === LIVEWIRE_FINDING).map((f) => [f.file, f.severity]), [["composer.lock", "critical"]]);
    writeFileSync(join(dir, "composer.lock"), lock("v12.0.0", "laravel/pint"));
    assert.ok(!walkFolder(dir).files.some((f) => f.path === "composer.lock"), "kept only when it has something to say");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.ok(relevantChange("composer.lock"));
  assert.ok(!relevantChange("vendor/a/composer.lock"));
});
