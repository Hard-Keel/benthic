// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// mailcow and SOGo set to a release with the holes of late 2026.

import { test } from "node:test";
import assert from "node:assert/strict";
import { CONF_READ, MAILCOW_FINDING, mailcowLacksFix, SOGO_FINDING, sogoLacksFix, webmailOff } from "../src/mailcow.ts";
import { scanFiles } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const NAMES = [MAILCOW_FINDING, SOGO_FINDING];
const at = (files: Record<string, string>) => scanFiles(Object.entries(files).map(([path, content]) => ({ path, content }))).findings.filter((f) => NAMES.includes(f.algorithm)).map((f) => [f.file, f.line, f.algorithm]);
const compose = (tag: string) => `services:\n    sogo-mailcow:\n      image: ghcr.io/mailcow/sogo:${tag}\n      environment:\n        - SKIP_SOGO=\${SKIP_SOGO:-n}\n`;

test("mailcow: its image tag tells the release before the fix from the one with it", () => {
  for (const t of ["5.12.14-1", "5.12.14", "5.12.13-1", "5.11.2-3", "1.136"]) assert.ok(mailcowLacksFix(t), t);
  for (const t of ["5.12.14-2", "5.12.14-10", "5.12.15-1", "5.13.0", "6.0.0-1", "latest", "nightly-28122026", "5.12", "5"]) assert.ok(!mailcowLacksFix(t), t);
  assert.deepEqual(at({ "docker-compose.yml": compose("5.12.14-1") }), [["docker-compose.yml", 3, MAILCOW_FINDING]]);
  assert.deepEqual(at({ "docker-compose.yml": compose("5.12.14-2") }), []);
  assert.deepEqual(at({ "docker-compose.yml": "services:\n  sogo:\n    # image: ghcr.io/mailcow/sogo:5.12.13-1\n    image: ghcr.io/mailcow/sogo:5.12.14-2\n" }), []);
  for (const n of NAMES) assert.ok(KNOWN_ALGORITHMS.has(n), n);
});

test("mailcow: a webmail that is turned off isn't reported, and only for its own folder", () => {
  const off = "MAILCOW_HOSTNAME=mail.example.com\nSKIP_SOGO=y\n";
  assert.deepEqual(at({ "docker-compose.yml": compose("5.12.13-1"), "mailcow.conf": off }), []);
  assert.deepEqual(at({ "docker-compose.yml": compose("5.12.13-1"), "mailcow.conf": off.replace("=y", "=n") }).length, 1);
  assert.deepEqual(at({ "a/docker-compose.yml": compose("5.12.13-1"), "a/mailcow.conf": off, "b/docker-compose.yml": compose("5.12.13-1") }), [["b/docker-compose.yml", 3, MAILCOW_FINDING]]);
  assert.ok(!webmailOff("mailcow.conf", "# SKIP_SOGO=y\nSKIP_SOGO=n"));
  assert.ok(!webmailOff("other.conf", off));
  assert.equal(CONF_READ, 41_000);
});

test("SOGo on its own, in the ways a setup file names it", () => {
  for (const v of ["2.0.0", "5.12.12", "4.3.2"]) assert.ok(sogoLacksFix(v), v);
  for (const v of ["5.12.13", "5.13.0", "1.3.18"]) assert.ok(!sogoLacksFix(v), v);
  for (const t of ["RUN curl -LO https://packages.sogo.nu/sources/SOGo-5.12.10.tar.gz", "ARG SOGO_VERSION=5.11.0", "RUN apt-get install -y sogo=5.12.1.20260101-1", "RUN apt-get install -y sogo=5.12.1-1", "FROM registry.example.com/sogo:5.10.0"]) {
    const n = at({ Dockerfile: `FROM debian:12\n${t}\n` }).length;
    assert.equal(n, t.includes("20260101") ? 0 : 1, t);
  }
  for (const t of ["ARG SOGO_VERSION=5.12.13", "ARG SOGO_VERSION=5", "RUN apt-get install -y sogo", "RUN apt-get install -y sogo-tool=5.1.0", "ENV MYSOGO_VERSION=5.1.0"]) assert.deepEqual(at({ Dockerfile: `FROM debian:12\n${t}\n` }), [], t);
});
