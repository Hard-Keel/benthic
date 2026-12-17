// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { ActivityLog } from "../src/map-activity.ts";
import { MAX_COMPARTMENTS, tenancyFromConfig, VAULT_ENDPOINT, vaultKeyOci } from "../src/cloud-oci.ts";
import { ociAuthority, ociCertificate, ociInstance, ociLoadBalancer } from "../src/cloud-oci-services.ts";
import { allowed, classify, commandOf, parseCloudScope, runCloud, type CloudCall, type CloudRunner, type CloudTool } from "../src/map-cloud.ts";
import { cloudScopeFromArgs, run } from "../src/cli.ts";
import { rank } from "../src/map-rank.ts";

// A self-signed test certificate, valid for a year from November 27 2026. No private key.
const RSA_1024 = `-----BEGIN CERTIFICATE-----
MIICEDCCAXmgAwIBAgIUDM7e/KRThb4z0rJ0zEojmGT4WCMwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMB4XDTI2MTEyNzE3MjEwMVoX
DTI3MTEyNzE3MjEwMVowGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMIGfMA0G
CSqGSIb3DQEBAQUAA4GNADCBiQKBgQDZju/WEzfsZawivHnBEyWQtjYNPWX6bS28
YI3nCZ9Juz/XxTo9n55dDJOADSeNBbiioC9vnsgpg65nRSkzzpHexjbYPUREBY/R
T4s/Jei1B6vHmWuGQ5lriJ6vSDXVJNUztyLYZN44Srd1FCujJYAKZD1O0FMpkqzo
0KQgQbV6UQIDAQABo1MwUTAdBgNVHQ4EFgQU1HAbju6B/5hVu3fVgfH9E9m4Tfsw
HwYDVR0jBBgwFoAU1HAbju6B/5hVu3fVgfH9E9m4TfswDwYDVR0TAQH/BAUwAwEB
/zANBgkqhkiG9w0BAQsFAAOBgQBD0V7enrZHG58q+wckbwFcI7s+4Q0S4hZoi7TQ
w7Nbis8Sy5Z9Dg70a0DWpMAJqGkJPQVIDT7/ZuzEPNelAmfqMarR7wTvqWV8vjfC
jJROJ6BQQWtpUnQIZs2bnrrMPesZlKIiajnvtrhXXal3BqbnXuWkaoS7PPNoOqes
OsPSww==
-----END CERTIFICATE-----`;

const NOW = new Date("2026-12-06T12:00:00Z");
const TENANCY = "ocid1.tenancy.oc1..aaaaaaaa3kzq7hxw2cyrbdnelmpv5tujo4sgfa6iqh";
const APPS = "ocid1.compartment.oc1..aaaaaaaafm2ytk6bwqelhzrcnd4oxuvp7ijs5ga3";
const ENDPOINT = "https://dbs7mkzqaaeuk-management.kms.us-ashburn-1.oraclecloud.com";
const ok = (data: unknown): CloudCall => ({ ok: true, data });

function fakeOci(answers: Record<string, CloudCall | ((args: string[]) => CloudCall)>): { runner: CloudRunner; calls: { tool: CloudTool; args: string[] }[] } {
  const calls: { tool: CloudTool; args: string[] }[] = [];
  const runner: CloudRunner = async (tool, args) => {
    calls.push({ tool, args });
    assert.ok(allowed(tool, args), `not a read-only call: ${tool} ${args.join(" ")}`);
    const a = answers[commandOf(args)];
    if (!a) return { ok: true, data: null };
    return typeof a === "function" ? a(args) : a;
  };
  return { runner, calls };
}

function tenancyAnswers() {
  return {
    "iam region-subscription list": ok({ data: [{ "region-name": "us-ashburn-1", status: "READY" }, { "region-name": "us-phoenix-1", status: "IN_PROGRESS" }] }),
    "iam compartment list": ok({ data: [{ id: APPS, name: "apps", "lifecycle-state": "ACTIVE" }] }),
    "kms management vault list": (args: string[]) => ok(args.includes(APPS) ? { data: [{ "display-name": "apps-vault", "lifecycle-state": "ACTIVE", "management-endpoint": ENDPOINT }, { "display-name": "odd", "lifecycle-state": "ACTIVE", "management-endpoint": "https://attacker.example.com" }] } : { data: [] }),
    "kms management key list": ok({ data: [
      { id: "ocid1.key.oc1.iad.dbs7mkzqaaeuk.abuwcljrdata", "display-name": "data", algorithm: "AES", "lifecycle-state": "ENABLED", "protection-mode": "HSM" },
      { id: "ocid1.key.oc1.iad.dbs7mkzqaaeuk.abuwcljrwrap", "display-name": "wrap", algorithm: "RSA", "lifecycle-state": "ENABLED", "protection-mode": "HSM" },
      { id: "ocid1.key.oc1.iad.dbs7mkzqaaeuk.abuwcljrjwt", "display-name": "jwt", algorithm: "ECDSA", "lifecycle-state": "DISABLED", "protection-mode": "SOFTWARE" },
      { id: "ocid1.key.oc1.iad.dbs7mkzqaaeuk.abuwcljrgone", "display-name": "gone", algorithm: "RSA", "lifecycle-state": "PENDING_DELETION" },
    ] }),
    "kms management key get": (args: string[]) => {
      const id = args[args.indexOf("--key-id") + 1];
      const shape = id.endsWith("data") ? { algorithm: "AES", length: 32 } : id.endsWith("wrap") ? { algorithm: "RSA", length: 384 } : { algorithm: "ECDSA", length: 48, "curve-id": "NIST_P384" };
      return ok({ data: { id, "key-shape": shape } });
    },
    "certs-mgmt certificate list": (args: string[]) => ok(args.includes(APPS) && args.includes("us-ashburn-1") ? { data: [{ name: "api-cert", "lifecycle-state": "ACTIVE", "config-type": "ISSUED_BY_INTERNAL_CA", "key-algorithm": "RSA2048", "current-version-summary": { validity: { "time-of-validity-not-after": "2027-06-01T00:00:00Z" } } }] } : null),
    "lb load-balancer list": (args: string[]) => ok(args.includes(APPS) ? { data: [{ "display-name": "shop", "is-private": false, listeners: { https: { name: "https", port: 443, protocol: "HTTP", "ssl-configuration": { protocols: ["TLSv1.1", "TLSv1.2"], "cipher-suite-name": "oci-modern-ssl-cipher-suite-v1" } } } }] } : null),
  };
}

test("oci: a tenancy across subscribed regions and compartments, read-only, with the named profile", async () => {
  const { runner, calls } = fakeOci(tenancyAnswers());
  const log = new ActivityLog();
  const out = await runCloud({ oci: { profile: "audit", tenancy: TENANCY } }, log, { runner, now: NOW });
  assert.ok(calls.every((c) => c.tool === "oci" && c.args.includes("--profile") && c.args[c.args.indexOf("--profile") + 1] === "audit"));
  // Only the ready region is read; the vault with an address outside Oracle Cloud is never called.
  assert.ok(!calls.some((c) => c.args.includes("us-phoenix-1")));
  assert.ok(!calls.some((c) => c.args.includes("https://attacker.example.com")));
  assert.ok(out.result.skipped.some((s) => /isn't an Oracle Cloud address/.test(s.reason)));
  assert.deepEqual(out.result.findings.map((f) => f.ruleId).sort(), ["cloud-cert-quantum", "cloud-kms-ec-sign", "cloud-kms-rsa-encrypt", "cloud-tls-old"]);
  const wrap = out.result.findings.find((f) => f.ruleId === "cloud-kms-rsa-encrypt")!;
  assert.equal(wrap.keySize, 3072);
  assert.equal(wrap.target, "Oracle Cloud us-ashburn-1 apps vault apps-vault key wrap");
  const jwt = out.result.findings.find((f) => f.ruleId === "cloud-kms-ec-sign")!;
  assert.equal(jwt.keySize, 384);
  assert.match(jwt.title, /ECDSA P-384 \(disabled\)/);
  assert.equal(out.result.findings.find((f) => f.ruleId === "cloud-tls-old")?.internetFacing, true);
  assert.deepEqual(out.inventory.map((i) => i.algorithm), ["AES-256"]);
  assert.match(out.result.checked[0], /1 region, 2 compartments, 1 vault, 3 keys, 1 certificate/);
  assert.match(out.notes[0], /profile audit: 1 region, 2 compartments/);
  assert.doesNotMatch(out.notes.join(" "), new RegExp(TENANCY));
  assert.ok(log.entries.length > 0);
  assert.equal(rank(out.result.findings).length, 4);
});

test("oci: the tenancy comes from the profile's tenancy line, and nothing else in the file is used", async () => {
  const config = `[DEFAULT]\nuser=ocid1.user.oc1..aaaa\ntenancy=${TENANCY}\nkey_file=~/.oci/key.pem\npass_phrase=not-read\n\n[audit]\ntenancy=ocid1.tenancy.oc1..bbbbbbbb\n`;
  assert.equal(tenancyFromConfig(config), TENANCY);
  assert.equal(tenancyFromConfig(config, "audit"), "ocid1.tenancy.oc1..bbbbbbbb");
  assert.equal(tenancyFromConfig(config, "missing"), undefined);
  assert.equal(tenancyFromConfig("[DEFAULT]\ntenancy=; rm -rf /\n"), undefined);
  const { runner, calls } = fakeOci(tenancyAnswers());
  await runCloud({ oci: {} }, new ActivityLog(), { runner, now: NOW, ociConfig: () => config });
  assert.equal(calls[0].args[calls[0].args.indexOf("--tenancy-id") + 1], TENANCY);

  const none = await runCloud({ oci: {} }, new ActivityLog(), { runner, ociConfig: () => null });
  assert.match(none.result.errors[0].message, /--tenancy/);
});

test("oci: a service the identity can't read is reported once, and the rest still runs", async () => {
  const deny: CloudCall = { ok: false, kind: "denied", message: 'ServiceError: {"code": "NotAuthorizedOrNotFound", "status": 404}' };
  const { runner } = fakeOci({ ...tenancyAnswers(), "certs-mgmt certificate list": deny, "certs-mgmt certificate-authority list": deny });
  const out = await runCloud({ oci: { tenancy: TENANCY } }, new ActivityLog(), { runner, now: NOW, concurrency: 1 });
  assert.equal(out.result.errors.filter((e) => /certificates/.test(e.message)).length, 1);
  assert.equal(out.result.errors[0].kind, "permission");
  assert.ok(out.result.findings.some((f) => f.ruleId === "cloud-tls-old"));

  assert.equal(classify('ServiceError: {"code": "NotAuthorizedOrNotFound", "message": "Authorization failed or requested resource not found."}'), "denied");
  assert.equal(classify('ServiceError: {"code": "NotAuthenticated", "status": 401}'), "signin");
  assert.equal(classify("ERROR: Could not find config file at /home/me/.oci/config"), "signin");

  const nosub = fakeOci({ "iam region-subscription list": { ok: false, kind: "signin", message: "NotAuthenticated" } });
  const o2 = await runCloud({ oci: { tenancy: TENANCY } }, new ActivityLog(), { runner: nosub.runner });
  assert.equal(o2.result.errors.length, 1);
  assert.match(o2.result.errors[0].message, /oci session authenticate/);
  assert.equal(o2.result.checked.length, 0);
});

test("oci: only list and get calls run, and vault calls go only to Oracle's own addresses", () => {
  assert.ok(allowed("oci", ["kms", "management", "key", "get", "--key-id", "ocid1.key.oc1.iad.x.y", "--endpoint", ENDPOINT]));
  assert.ok(!allowed("oci", ["kms", "management", "key", "schedule-deletion", "--key-id", "x"]));
  assert.ok(!allowed("oci", ["kms", "crypto", "decrypt", "--key-id", "x"]));
  assert.ok(!allowed("oci", ["lb", "load-balancer", "delete", "--load-balancer-id", "x"]));
  assert.ok(!allowed("oci", ["iam", "compartment", "list", "--compartment-id", "x;whoami"]));
  assert.ok(VAULT_ENDPOINT.test(ENDPOINT));
  assert.ok(VAULT_ENDPOINT.test("https://abc-management.kms.us-langley-1.oraclegovcloud.com"));
  assert.ok(!VAULT_ENDPOINT.test("https://abc-management.kms.us-ashburn-1.oraclecloud.com.example.net"));
  assert.ok(!VAULT_ENDPOINT.test("http://abc-management.kms.us-ashburn-1.oraclecloud.com"));
});

test("oci: vault key shapes become findings, strengths and inventory", () => {
  assert.equal(vaultKeyOci({ "key-shape": { algorithm: "AES", length: 16 } }, "k").inventory?.algorithm, "AES-128");
  assert.equal(vaultKeyOci({ "key-shape": { algorithm: "AES", length: 16 } }, "k").inventory?.nistQuantumLevel, 1);
  assert.equal(vaultKeyOci({ keyShape: { algorithm: "RSA", length: 256 } }, "k").finding?.keySize, 2048);
  assert.equal(vaultKeyOci({ "key-shape": { algorithm: "ECDSA", length: 66 } }, "k").finding?.keySize, 521);
  assert.equal(vaultKeyOci({ "key-shape": { algorithm: "ECDSA", length: 32 } }, "k").finding?.title, "Vault signing key uses ECDSA P-256");
  assert.equal(vaultKeyOci({ "key-shape": { algorithm: "ML_DSA_65" } }, "k").strength?.algorithm, "ML-DSA");
  assert.equal(vaultKeyOci({ algorithm: "RSA", "lifecycle-state": "DELETED" }, "k").finding, undefined);
  assert.match(String(vaultKeyOci({ algorithm: "AES", "protection-mode": "EXTERNAL" }, "k").inventory?.note), /external key manager/);
});

test("oci: certificates and certificate authorities", () => {
  const v = (d: string) => ({ "current-version-summary": { validity: { "time-of-validity-not-after": d } } });
  assert.equal(ociCertificate({ "key-algorithm": "ECDSA_P384", ...v("2027-09-01T00:00:00Z") }, "c", NOW)?.title, "Certificate uses ECDSA P-384");
  assert.equal(ociCertificate({ "key-algorithm": "RSA4096", ...v("2026-11-01T00:00:00Z") }, "c", NOW)?.ruleId, "cloud-cert-expired");
  assert.equal(ociCertificate({ "config-type": "IMPORTED", "key-algorithm": "RSA2048", ...v("2027-01-10T00:00:00Z") }, "c", NOW)?.ruleId, "cloud-cert-expiring");
  // A certificate the service issues renews itself, so it isn't warned about ahead of time.
  assert.equal(ociCertificate({ "config-type": "ISSUED_BY_INTERNAL_CA", "key-algorithm": "RSA2048", ...v("2027-01-10T00:00:00Z") }, "c", NOW)?.ruleId, "cloud-cert-quantum");
  assert.equal(ociCertificate({ "lifecycle-state": "DELETED", "key-algorithm": "RSA2048" }, "c", NOW), null);
  const root = ociAuthority({ "config-type": "ROOT_CA_GENERATED_INTERNALLY", "signing-algorithm": "SHA256_WITH_RSA", ...v("2036-01-01T00:00:00Z") }, "ca", NOW)!;
  assert.equal(root.ruleId, "cloud-ca-quantum");
  assert.equal(root.severity, "high");
  assert.equal(ociAuthority({ "config-type": "SUBORDINATE_CA_ISSUED_BY_INTERNAL_CA", "signing-algorithm": "SHA384_WITH_ECDSA" }, "ca", NOW)?.severity, "medium");
});

test("oci: load balancer listeners, cipher suites and certificates, and instance disk traffic", () => {
  const lb = {
    "display-name": "shop",
    "is-private": false,
    "ssl-cipher-suites": { custom: { name: "custom", ciphers: ["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "RC4-MD5"] } },
    listeners: {
      web: { name: "web", port: 80, protocol: "HTTP" },
      redirected: { name: "redirected", port: 8080, protocol: "HTTP", "rule-set-names": ["to-https"] },
      api: { name: "api", port: 443, protocol: "HTTP", "ssl-configuration": { protocols: ["TLSv1.2"], "cipher-suite-name": "custom" } },
      old: { name: "old", port: 8443, protocol: "HTTP", "ssl-configuration": { protocols: ["TLSv1", "TLSv1.1", "TLSv1.2"], "cipher-suite-name": "oci-wider-compatible-ssl-cipher-suite-v1" } },
      legacy: { name: "legacy", port: 9443, protocol: "TCP", "ssl-configuration": { protocols: ["TLSv1.2"], "cipher-suite-name": "oci-legacy-ssl-cipher-suite-v0" } },
      modern: { name: "modern", port: 10443, protocol: "HTTP2", "ssl-configuration": { protocols: ["TLSv1.2", "TLSv1.3"], "cipher-suite-name": "oci-default-http2-tls-13-ssl-cipher-suite-v1" } },
    },
    certificates: { old: { "certificate-name": "old", "public-certificate": RSA_1024 } },
  };
  const out = ociLoadBalancer(lb, "lb", NOW);
  assert.deepEqual(out.map((f) => `${f.target} ${f.ruleId}`), [
    "lb listener web cloud-unencrypted-traffic",
    "lb listener api cloud-tls-weak-cipher",
    "lb listener old cloud-tls-old",
    "lb listener old cloud-tls-weak-cipher",
    "lb listener legacy cloud-tls-weak-cipher",
    "lb certificate old cloud-cert-small-rsa",
  ]);
  assert.match(out[1].title, /DES-CBC3-SHA and RC4-MD5/);
  assert.match(out[2].title, /TLS 1\.0 and TLS 1\.1/);
  assert.ok(out.every((f) => f.internetFacing));
  assert.equal(ociLoadBalancer({ ...lb, "is-private": true, certificates: {} }, "lb", NOW).filter((f) => f.ruleId === "cloud-unencrypted-traffic").length, 0);

  assert.equal(ociInstance({ "launch-options": { "boot-volume-type": "PARAVIRTUALIZED", "is-pv-encryption-in-transit-enabled": false } }, "vm")?.severity, "low");
  assert.equal(ociInstance({ "launch-options": { "boot-volume-type": "PARAVIRTUALIZED", "is-pv-encryption-in-transit-enabled": true } }, "vm"), null);
  assert.equal(ociInstance({ "launch-options": { "boot-volume-type": "ISCSI", "is-pv-encryption-in-transit-enabled": false } }, "vm"), null);
  assert.equal(ociInstance({ "lifecycle-state": "TERMINATED", "launch-options": { "boot-volume-type": "PARAVIRTUALIZED", "is-pv-encryption-in-transit-enabled": false } }, "vm"), null);
});

test("oci: a very large tenancy is read up to the compartment limit and says what it left out", async () => {
  const many = Array.from({ length: MAX_COMPARTMENTS + 13 }, (_, i) => ({ id: `ocid1.compartment.oc1..aaaa${i.toString(36).padStart(6, "0")}`, name: `c${i}` }));
  const { runner } = fakeOci({ "iam region-subscription list": ok({ data: [{ "region-name": "us-ashburn-1" }] }), "iam compartment list": ok({ data: many }) });
  const out = await runCloud({ oci: { tenancy: TENANCY } }, new ActivityLog(), { runner, concurrency: 8 });
  assert.match(out.result.checked[0], new RegExp(`${MAX_COMPARTMENTS} compartments`));
  assert.match(out.result.skipped[0].reason, /^14 compartments past the first/);
});

test("oci: scope files and command options", () => {
  assert.deepEqual(parseCloudScope({ oci: { profile: "audit", tenancy: TENANCY, regions: ["us-ashburn-1", "bad region"], compartments: [APPS, "x"] } }), { oci: { profile: "audit", tenancy: TENANCY, regions: ["us-ashburn-1"], compartments: [APPS] } });
  const one = cloudScopeFromArgs({ provider: "oci", region: "eu-frankfurt-1", tenancy: TENANCY, compartment: APPS });
  assert.ok(!("error" in one));
  assert.deepEqual(one.scope, { oci: { tenancy: TENANCY, regions: ["eu-frankfurt-1"], compartments: [APPS] } });
  assert.ok("error" in cloudScopeFromArgs({ provider: "aws,oci", region: "us-east-1" }));
  assert.ok(!("error" in cloudScopeFromArgs({ provider: "aws,oci" })));
  assert.ok("error" in cloudScopeFromArgs({ provider: "oci", tenancy: "ocid1.user.oc1..aaaa" }));
});

test("cli: benthic cloud --provider oci prints the tenancy summary and changes nothing", async () => {
  const printed: string[] = [];
  const quiet = { log: console.log, err: process.stderr.write };
  console.log = (s: string) => void printed.push(String(s));
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    const { runner } = fakeOci(tenancyAnswers());
    const code = await run(["cloud", "--provider", "oci", "--tenancy", TENANCY, "--offline"], { cloudRunner: runner });
    assert.equal(code, 0);
    const text = printed.join("\n");
    assert.match(text, /Checked Oracle Cloud tenancy/);
    assert.match(text, /Nothing was changed\./);
  } finally {
    console.log = quiet.log;
    process.stderr.write = quiet.err;
  }
});
