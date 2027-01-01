// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The back door in Debian's anacron packages: which versions carried it, and where Benthic reads them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanFile } from "../src/scan.ts";
import { ANACRON_BAD, ANACRON_FINDING, anacronBackdoored, anacronInstalled } from "../src/anacron.ts";
import { imageScanInput, loadImage } from "../src/image.ts";
import { ActivityLog } from "../src/map-activity.ts";
import { runHost } from "../src/map-host.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const status = (v: string, s = "install ok installed") => `Package: adduser\nStatus: install ok installed\nVersion: 3.152\n\nPackage: anacron\nStatus: ${s}\nArchitecture: amd64\nVersion: ${v}\nDescription: runs jobs\n\nPackage: cron\nStatus: install ok installed\nVersion: 3.0pl1-189\n`;

test("the versions that carried it, and none of the fixed or long-term ones", () => {
  for (const v of ["2.3-46", "2.3-47", "2.3-50ubuntu1", "2.3-51", "2.3-53", "2.3-53+b1", "2.3-49ubuntu2"]) assert.equal(anacronBackdoored(v), true, v);
  for (const v of ["2.3-36", "2.3-43", "2.3-39ubuntu2", "2.3-45ubuntu1", "2.3-45", "2.3-50ubuntu1.1", "2.3-50ubuntu1.2", "2.3-50ubuntu2", "2.3-53.1", "2.3-53.1ubuntu1", "2.3-53.2", "2.3-54", "2.4-50", "2.3", "latest", ""]) assert.equal(anacronBackdoored(v), false, v);
  assert.deepEqual(ANACRON_BAD, [46, 53]);
  assert.ok(KNOWN_ALGORITHMS.has(ANACRON_FINDING));
});

test("read from the installed package list, on a machine and in a container image", async () => {
  assert.deepEqual(anacronInstalled(status("2.3-51")), { line: 5, version: "2.3-51" });
  for (const s of [status("2.3-50ubuntu1.1"), status("2.3-51", "deinstall ok config-files"), status("2.3-51", "purge ok not-installed"), status("2.3-51").replace("Package: anacron", "Package: anacron-doc")]) assert.equal(anacronInstalled(s), null);
  const on = (platform: NodeJS.Platform, v: string) => runHost(new ActivityLog(), { platform, home: "/root", read: (p) => (p === "/var/lib/dpkg/status" ? status(v) : null), list: () => null, run: () => null }).findings.map((f) => f.ruleId);
  assert.deepEqual(on("linux", "2.3-53"), ["host-anacron-backdoor"]);
  assert.deepEqual(on("linux", "2.3-53.1"), []);
  assert.deepEqual(on("darwin", "2.3-53"), []);
  for (const [v, want] of [["2.3-50ubuntu1", [["var/lib/dpkg/status", 5]]], ["2.3-50ubuntu1.1", []]] as const) {
    const dir = mkdtempSync(join(tmpdir(), "qs-anacron-test-"));
    mkdirSync(join(dir, "var/lib/dpkg"), { recursive: true });
    mkdirSync(join(dir, "etc"), { recursive: true });
    writeFileSync(join(dir, "etc/os-release"), "ID=ubuntu\n");
    writeFileSync(join(dir, "var/lib/dpkg/status"), status(v));
    const input = imageScanInput(await loadImage(dir), dir);
    assert.deepEqual(input.findings.filter((f) => f.algorithm === ANACRON_FINDING).map((f) => [f.file, f.line]), want);
  }
});

test("setup files that install one by number", () => {
  const at = (path: string, src: string) => scanFile(path, src).filter((f) => f.algorithm === ANACRON_FINDING).map((f) => f.line);
  assert.deepEqual(at("Dockerfile", "FROM debian:testing\nRUN apt-get install -y cron anacron=2.3-52 \\\n  curl\n"), [2]);
  assert.deepEqual(at("setup.sh", "apt-get install -y anacron=2.3-50ubuntu1\n"), [1]);
  assert.deepEqual(at("setup.sh", "dpkg -i /tmp/anacron_2.3-53_amd64.deb\n"), [1]);
  assert.deepEqual(at("playbook.yml", "- hosts: all\n  tasks:\n    - apt:\n        name: anacron=2.3-46\n"), [4]);
  for (const s of ["apt-get install -y anacron\n", "apt-get install -y anacron=2.3-50ubuntu1.1\n", "apt-get install -y anacron=2.3-53.1\n", "dpkg -i anacron_2.3-53.1_amd64.deb\n", "# apt-get install anacron=2.3-52\n", "apt-get install -y anacron=2.3-39ubuntu2\n", "apt-get install -y anacron='2.3-*'\n"]) assert.deepEqual(at("setup.sh", s), [], s);
});
