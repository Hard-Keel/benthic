// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// NIST's dates of December 30, 2026, and the order they put the work in.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { DATES_SENTENCE, lastYear, lastYearSentence } from "../src/deadlines.ts";
import { migrationPlan, migrationReportMarkdown } from "../src/report.ts";
import { readinessScore, gradeSentence } from "../src/score.ts";
import { scanFiles } from "../src/scan.ts";
import { rank } from "../src/map-rank.ts";
import type { Finding } from "../src/types.ts";

const scan = (content: string, path = "a.py") => scanFiles([{ path, content }]).findings;

test("curves under 384 bits end after 2027, the rest after 2032", () => {
  for (const f of [{ algorithm: "ECDSA" }, { algorithm: "EC" }, { algorithm: "Ed25519" }, { algorithm: "X25519" }, { algorithm: "ECDSA", curve: "P-256" }, { algorithm: "ECDSA", curve: "secp256k1" }, { algorithm: "ECDH", keySize: 256 }, { algorithm: "ECDSA", curve: "K-571" }, { algorithm: "ECDSA", curve: "brainpoolP384r1" }, { algorithm: "TLS key exchange" }, { algorithm: "SSH key exchange" }]) assert.equal(lastYear(f), 2027, JSON.stringify(f));
  for (const f of [{ algorithm: "RSA" }, { algorithm: "RSA signature", keySize: 2048 }, { algorithm: "RSA encryption" }, { algorithm: "Static RSA key exchange" }, { algorithm: "DH" }, { algorithm: "ECDSA", curve: "P-384" }, { algorithm: "ECDH", curve: "P-521" }, { algorithm: "ECDSA", keySize: 384 }, { algorithm: "ECDSA-P384" }, { algorithm: "Ed448" }, { algorithm: "X448" }]) assert.equal(lastYear(f), 2032, JSON.stringify(f));
  assert.match(lastYearSentence({ algorithm: "Ed25519" }), /after 2027/);
  assert.match(lastYearSentence({ algorithm: "RSA" }), /after 2028.*after 2032/);
});

test("the migration plan puts P-256 and Ed25519 ahead of RSA, and key exchange first within a date", () => {
  const found = scan("k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\ns = Ed25519PrivateKey.generate()\nx = X25519PrivateKey.generate()\np = dh.generate_parameters(generator=2, key_size=3072)\n");
  const plan = migrationPlan(found);
  assert.deepEqual(plan.map((g) => [g.algorithm, g.when]), [["X25519", "By the end of 2027"], ["Ed25519", "By the end of 2027"], ["RSA", "2028 to 2032"], ["DH", "2028 to 2032"]]);
  assert.ok(migrationReportMarkdown("x", found, "today").includes(DATES_SENTENCE));
});

test("each finding carries its own date", () => {
  const sig = readinessScore(scan("s = Ed25519PrivateKey.generate()\n"));
  assert.deepEqual([sig.grade, sig.score, sig.due, sig.method], ["B", 98, "2027", "2"]);
  assert.match(gradeSentence(sig), /NIST ends those curves for new signatures after 2027\./);
  const rsa = readinessScore(scan("k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"));
  assert.deepEqual([rsa.grade, rsa.score, rsa.due], ["B", 95, "2032"]);
  assert.equal(readinessScore([]).due, null);
});

test("on the map, the earlier date comes first inside one rating", () => {
  const cert = (algorithm: string) => ({ area: "host" as const, target: algorithm, ruleId: "host-cert-quantum", title: algorithm, algorithm, primitive: "signature" as const, risk: "quantum-vulnerable" as Finding["risk"], severity: "medium" as const, fix: "", internetFacing: false });
  assert.deepEqual(rank([cert("RSA signature"), cert("ECDSA")]).map((f) => f.algorithm), ["ECDSA", "RSA signature"]);
});

test("no other file keeps the dates that were replaced", () => {
  for (const f of readdirSync("src")) {
    if (f === "deadlines.ts") continue;
    assert.doesNotMatch(readFileSync(`src/${f}`, "utf8"), /IR 8547|SP 800-131A|\bafter 2030\b|\b(?:by|before) 2035\b|between 2030/i, f);
  }
});

test("Diffie-Hellman groups 22 to 24 are weak today, by the names settings use", () => {
  const at = (path: string, t: string) => scan(t, path).map((f) => [f.algorithm, f.risk]);
  const hit = [["DH group 22 to 24", "weak-now"]];
  for (const [p, t] of [["ipsec.conf", "  ike=aes256-sha256-modp2048s256!"], ["swanctl.conf", "  proposals = aes256gcm16-prfsha384-modp1024s160"], ["vpn.tf", "  phase1_dh_group_numbers = [14, 24]"], ["vpn.tf", '  dh_group = "DHGroup24"'], ["vpn.tf", '  pfs_group = "PFS24"']]) assert.deepEqual(at(p, t), hit, t);
  for (const [p, t] of [["ipsec.conf", "  ike=aes256-sha256-modp2048!"], ["ipsec.conf", "  # ike=aes256-sha256-modp2048s256"], ["vpn.tf", "  phase1_dh_group_numbers = [14, 20]"], ["vpn.tf", '  dh_group = "DHGroup14"'], ["variables.tf", '  allowed = ["DHGroup1", "DHGroup2", "DHGroup14", "DHGroup24", "DHGroup2048"]'], ["vpn.tf", "  dh_group_numbers = [2, 124, 240]"]]) assert.deepEqual(at(p, t).filter((x) => x[0] === hit[0][0]), [], t);
});

test("the oldest methods are weak today in the settings and commands that turn them on", () => {
  const at = (path: string, t: string) => scan(t, path).filter((f) => f.risk === "weak-now").map((f) => `${f.algorithm}@${f.line}`);
  const DH = "DH group 22 to 24", PAIR = "Pairing-based curve";
  const cisco = (l: string) => `crypto ikev2 proposal P\n encryption aes-cbc-256\n integrity sha256\n${l}`;
  for (const [p, t, want] of [
    ["vpn.tf", "  tunnel1_phase1_dh_group_numbers = [22, 23]", [`${DH}@1`]],
    ["ipsec.conf", "  ike=aes256-sha2;dh24", [`${DH}@1`]],
    ["ipsec.conf", "  phase2alg=aes_gcm256-null;dh22", [`${DH}@1`]],
    ["router.cfg", cisco(" group 24"), [`${DH}@4`]],
    ["router.cfg", cisco(" group 19 24"), [`${DH}@4`]],
    ["router.cfg", " set pfs group24", [`${DH}@1`]],
    ["fw.conf", "    set dhgrp 14 24", [`${DH}@1`]],
    ["junos.conf", "set security ike proposal P dh-group group24", [`${DH}@1`]],
    ["a.js", 'const s = crypto.createSign("DSA-SHA256");', ["DSA@1"]],
    ["gen.sh", "openssl dsaparam -genkey 2048 -out dsa.pem", ["DSA@1"]],
    ["gen.sh", "openssl genpkey -algorithm DSA -out k.pem", ["DSA@1"]],
    ["etc/ssh/sshd_config", "HostKeyAlgorithms +ssh-dss,ssh-ed25519", ["DSA@1"]],
    ["etc/ssh/sshd_config.d/10-old.conf", "PubkeyAcceptedAlgorithms ssh-dss", ["DSA@1"]],
    ["a.js", 'const d = crypto.getDiffieHellman("modp2");', ["DH@1"]],
    ["a.js", "const d = crypto.createDiffieHellman(1024);", ["DH@1"]],
    ["a.py", "p = dh.generate_parameters(generator=2, key_size=1024)", ["DH@1"]],
    ["a.py", "from py_ecc.bls12_381 import G1, G2, pairing\nx = pairing(G2, G1)", [`${PAIR}@2`]],
    ["a.py", "from py_ecc.bls import G2ProofOfPossession as bls_pop\ns = bls_pop.Sign(k, m)", [`${PAIR}@2`]],
    ["a.go", "k, err := sm9.GenerateSignMasterKey(rand.Reader)", [`${PAIR}@1`]],
  ] as [string, string, string[]][]) assert.deepEqual(at(p, t), want, `${p}: ${t}`);
  for (const [p, t] of [
    ["vpn.tf", "  tunnel1_phase1_dh_group_numbers = [19, 20, 21]"],
    ["ipsec.conf", "  ike=aes256-sha2;dh20"],
    ["router.cfg", " group 24"], // no policy above it
    ["router.cfg", cisco(" group 20")],
    ["router.cfg", `${cisco(" group 20")}\ninterface Vlan1\n group 24`],
    ["router.cfg", " set pfs group20"],
    ["fw.conf", "    set dhgrp 20 21"],
    ["a.js", 'const s = crypto.createSign("ecdsa-with-SHA256");'],
    ["a.js", 'const d = crypto.getDiffieHellman("modp14");'],
    ["a.js", "const d = crypto.createDiffieHellman(prime);"],
    ["a.js", "const d = crypto.createDiffieHellman(3072);"],
    ["gen.sh", "openssl ecparam -genkey -name secp384r1"],
    ["etc/ssh/sshd_config", "HostKeyAlgorithms -ssh-dss"],
    ["etc/ssh/sshd_config", "# HostKeyAlgorithms ssh-dss"],
    ["a.py", "x = pairing(user, mentor)"],
    ["a.go", "sm9.Name()"],
  ]) assert.deepEqual(at(p, t), [], `${p}: ${t}`);
});
