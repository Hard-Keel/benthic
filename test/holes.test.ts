// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Adminer, PaperCut and Samba without their December 2026 fixes, and file sharing signed with AES-GMAC.
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanFile } from "../src/scan.ts";
import { ADMINER_FINDING, ADMINER_HEAD, adminerLacksFix, GMAC_FINDING, ORDER_REACH, PAPERCUT_FINDING, papercutLacksFix, SAMBA_FINDING, sambaLacksFix } from "../src/holes.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const NAMES = [ADMINER_FINDING, PAPERCUT_FINDING, SAMBA_FINDING, GMAC_FINDING];
const at = (path: string, src: string) => scanFile(path, src).filter((f) => NAMES.includes(f.algorithm)).map((f) => [f.line, f.algorithm]);
const adminer = (v: string) => `<?php\n/** Adminer - Compact database management\n* @link https://www.adminer.org/\n* @author Jakub Vrana, https://www.vrana.cz/\n* @copyright 2007 Jakub Vrana\n* @version ${v}\n*/\nerror_reporting(6135);\n`;

test("only a version certain to be old counts", () => {
  for (const [v, old] of [["6.3.3", true], ["5.4.2", true], ["4.8.1", true], ["6.2", true], ["v6.3.0", true], ["6.3", false], ["6.3.4", false], ["6.4.0", false], ["7.0", false]] as const) assert.equal(adminerLacksFix(v), old, `Adminer ${v}`);
  for (const [v, old] of [["24.1.7", true], ["18.0", true], ["25.0.14", true], ["25.0.15", false], ["25.0", false], ["26.0.7", true], ["26.0.8", false], ["26.0", false], ["27.0.0", false]] as const) assert.equal(papercutLacksFix(v), old, `PaperCut ${v}`);
  for (const [v, old] of [["4.14.9", false], ["4.15.0", true], ["4.22.7", true], ["4.23.13", true], ["4.23.14", false], ["4.24.9", true], ["4.24.10", false], ["4.25.2", true], ["4.25.3", false], ["4.26.0", false], ["4.24", false]] as const) assert.equal(sambaLacksFix(v), old, `Samba ${v}`);
});

test("a copy of Adminer is found under any name, by its own header", () => {
  assert.deepEqual(at("public/db-9f3.php", adminer("5.4.2")), [[6, ADMINER_FINDING]]);
  assert.deepEqual(at("public/adminer.php", adminer("6.3.4")), []);
  assert.deepEqual(at("public/adminer.php", "<?php\ninclude './adminer-core.php'; // Adminer - Compact database management\n"), []);
  assert.deepEqual(at("notes.md", adminer("5.4.2")), []);
  assert.deepEqual(at("public/x.php", "\n".repeat(ADMINER_HEAD) + adminer("5.4.2")), []);
  assert.match(scanFile("a.php", adminer("5.4.2")).find((f) => f.algorithm === ADMINER_FINDING)!.fix, /files can't show.*other names/);
});

test("setup files that install an old release are reported where they name it", () => {
  for (const [path, src, line, name] of [
    ["docker-compose.yml", "services:\n  db-admin:\n    image: adminer:5.4.2-standalone\n", 3, ADMINER_FINDING],
    ["Dockerfile", "FROM docker.io/library/adminer:6.3.2\n", 1, ADMINER_FINDING],
    ["setup.sh", "curl -LO https://github.com/vrana/adminer/releases/download/v4.8.1/adminer-4.8.1.php\n", 1, ADMINER_FINDING],
    ["Dockerfile", "ENV PAPERCUT_VER 18.0.4\n", 1, PAPERCUT_FINDING],
    ["install.sh", "curl -O https://cdn.papercut.com/files/mf/25.x/pcmf-setup-25.0.14-linux-x64.sh\n", 1, PAPERCUT_FINDING],
    ["Dockerfile", "ARG SAMBA_VERSION=4.22.1\n", 1, SAMBA_FINDING],
    ["build.sh", "wget https://download.samba.org/pub/samba/stable/samba-4.24.9.tar.gz\n", 1, SAMBA_FINDING],
  ] as const) assert.deepEqual(at(path, src), [[line, name]], src);
  for (const [path, src] of [
    ["docker-compose.yml", "    image: adminer\n"], ["docker-compose.yml", "    image: adminer:latest\n"], ["docker-compose.yml", "    image: adminer:6\n"], ["docker-compose.yml", "    image: adminer:6.3.4\n"],
    ["docker-compose.yml", "    image: acme/adminer-proxy:1.0.2\n"], ["docker-compose.yml", "    # image: adminer:4.8.1\n"], ["Dockerfile", "ENV PAPERCUT_VER 26.0.8\n"],
    ["install.sh", "curl -O https://example.com/pc-mobility-print-1.0.3512.sh\n"], ["install.sh", "PAPERCUT_HIVE_VERSION=1.2.3\n"], ["install.sh", "apt-get install -y samba=2:4.19.5+dfsg-4ubuntu9.12\n"], ["Dockerfile", "ARG SAMBA_VERSION=4.25.3\n"],
  ] as const) assert.deepEqual(at(path, src), [], src);
});

test("file sharing set to sign with AES-GMAC is reported, and the settings that avoid it aren't", () => {
  assert.deepEqual(at("etc/samba/smb.conf", "[global]\n  server smb3 signing algorithms = AES-128-GMAC, AES-128-CMAC\n"), [[2, GMAC_FINDING]]);
  assert.deepEqual(at("etc/samba/smb.conf", "[global]\n  client smb3 signing algorithms = +AES-128-GMAC\n"), [[2, GMAC_FINDING]]);
  for (const src of ["  server smb3 signing algorithms = -AES-128-GMAC\n", "  server smb3 signing algorithms = AES-128-CMAC\n", "; server smb3 signing algorithms = AES-128-GMAC\n", "  server signing = mandatory\n", "  server smb encrypt = required\n  server smb3 signing algorithms = AES-128-GMAC\n"]) assert.deepEqual(at("etc/samba/smb.conf", `[global]\n${src}`), [], src);
  const ps = "Set-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer -Name SigningAlgorithmOrder -Value @('AES_GMAC','AES_CMAC')\n";
  assert.deepEqual(at("harden.ps1", ps), [[1, GMAC_FINDING]]);
  assert.deepEqual(at("harden.ps1", `Set-SmbServerConfiguration -EncryptData $true -Force\n${ps}`), []);
  assert.deepEqual(at("harden.ps1", ps.replace("'AES_GMAC',", "")), []);
  assert.deepEqual(at("smb.yml", `name: SigningAlgorithmOrder${"\n".repeat(ORDER_REACH + 1)}  - AES_GMAC\n`), []);
  assert.deepEqual(at("crypto.py", 'algorithm = "AES_GMAC"\n'), []);
  const fix = scanFile("harden.ps1", ps).find((f) => f.algorithm === GMAC_FINDING)!;
  assert.equal(fix.severity, "medium");
  assert.match(fix.fix, /RDMA.*can crash Windows.*SMB 1 or 2.*costs speed.*has to be on that path already/);
  for (const n of NAMES) assert.ok(KNOWN_ALGORITHMS.has(n), n);
  assert.deepEqual([ADMINER_HEAD, ORDER_REACH], [13, 5]);
});
