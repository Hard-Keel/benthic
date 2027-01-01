// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// GLPI and its GenericObject add-on, kept at or set to a release with a hole in use.

import { test } from "node:test";
import assert from "node:assert/strict";
import { GENERICOBJECT_FINDING, genericObjectLacksFix, GLPI_FINDING, GLPI_HEAD, glpiLacksFix } from "../src/glpi.ts";
import { scanFiles } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const NAMES = [GLPI_FINDING, GENERICOBJECT_FINDING];
const found = (files: Record<string, string>) => scanFiles(Object.entries(files).map(([path, content]) => ({ path, content }))).findings.filter((f) => NAMES.includes(f.algorithm));
const at = (files: Record<string, string>) => found(files).map((f) => [f.file, f.line, f.algorithm]);
const addon = (v: string) => `<?php\n\ndefine('PLUGIN_GENERICOBJECT_VERSION', '${v}');\n`;
const core = (v: string) => `<?php\n\n// Current version of GLPI\ndefine('GLPI_VERSION', '${v}');\n`;

test("GLPI: which releases lack the fixes", () => {
  for (const v of ["9.5.1", "9.4.6", "0.84.8", "9.5"]) assert.ok(glpiLacksFix(v), v);
  for (const v of ["9.5.2", "9.5.13", "10.0.0", "11.0.4"]) assert.ok(!glpiLacksFix(v), v);
  for (const v of ["2.14.15", "2.14.14", "2.11.3", "2.12.0"]) assert.ok(genericObjectLacksFix(v), v);
  for (const v of ["2.14.16", "2.15.0", "3.0.3"]) assert.ok(!genericObjectLacksFix(v), v);
  assert.equal(GLPI_HEAD, 97);
  for (const n of NAMES) assert.ok(KNOWN_ALGORITHMS.has(n), n);
});

test("GLPI: a copy gives its release in its own program file", () => {
  assert.deepEqual(at({ "glpi/plugins/genericobject/setup.php": addon("2.14.14") }), [["glpi/plugins/genericobject/setup.php", 3, GENERICOBJECT_FINDING]]);
  assert.deepEqual(at({ "marketplace/genericobject/setup.php": addon("2.14.16"), "inc/define.php": core("10.0.28"), "plugins/other/setup.php": addon("2.14.1"), "app/define.php": core("9.4.1") }), []);
  assert.deepEqual(at({ "glpi/inc/define.php": core("9.5.1") }), [["glpi/inc/define.php", 4, GLPI_FINDING]]);
  const [a] = found({ "marketplace/genericobject/setup.php": addon("2.14.14") });
  const [b] = found({ "marketplace/genericobject/setup.php": addon("2.14.15") });
  assert.match(a.fix, /CVE-2026-52728/);
  assert.doesNotMatch(b.fix, /CVE-2026-52728/);
  assert.match(b.fix, /2\.14\.16 or later/);
});

test("GLPI: setup files that name a release", () => {
  const n = (t: string) => at({ Dockerfile: `FROM php:8.3-apache\n${t}\n` }).map((x) => x[2]);
  for (const t of ["ENV VERSION_GLPI=9.4.5", "ARG GLPI_VERSION=9.5.1", "RUN curl -LO https://github.com/glpi-project/glpi/releases/download/9.4.6/glpi-9.4.6.tgz"]) assert.deepEqual(n(t), [GLPI_FINDING], t);
  for (const t of ["RUN curl -LO https://github.com/pluginsGLPI/genericobject/releases/download/2.14.10/glpi-genericobject-2.14.10.tar.bz2", "ARG GENERICOBJECT_VERSION=2.14.15"]) assert.deepEqual(n(t), [GENERICOBJECT_FINDING], t);
  for (const t of ["ENV VERSION_GLPI=9.5.6", "ENV VERSION_GLPI=latest", "# ENV VERSION_GLPI=9.4.5", "ARG GLPI_VERSION=10.0.28", "RUN curl -LO https://example.com/glpi-agent-1.7.1.tar.gz", "RUN curl -LO https://github.com/pluginsGLPI/genericobject/releases/download/2.14.16/glpi-genericobject-2.14.16.tar.bz2", "ARG GLPI_AGENT_VERSION=1.4.0"]) assert.deepEqual(n(t), [], t);
  assert.deepEqual(at({ "docker-compose.yml": "services:\n  glpi:\n    image: diouxx/glpi\n    environment:\n      - VERSION_GLPI=9.5.0\n" }), [["docker-compose.yml", 5, GLPI_FINDING]]);
});
