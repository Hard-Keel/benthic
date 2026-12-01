// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ActivityLog } from "../src/map-activity.ts";
import { acmCert, classicPolicy, cloudFront, elbv2Policy, kmsKey, policyFindings } from "../src/cloud-aws.ts";
import { vaultCert, vaultKey } from "../src/cloud-azure.ts";
import { kmsKeyGcp } from "../src/cloud-gcp.ts";
import { allowed, classify, commandOf, modulusBits, parseCloudScope, READ_ONLY_COMMANDS, runCloud, type CloudCall, type CloudRunner, type CloudTool } from "../src/map-cloud.ts";
import { rank } from "../src/map-rank.ts";
import { parseScope, runMap, type Prompter } from "../src/map-run.ts";
import { run } from "../src/cli.ts";
import { loadSettings } from "../src/share-config.ts";
import type { Payload } from "../src/share.ts";

// ---------- a fake cloud: canned answers to read-only calls, keyed by command ----------

type Answer = CloudCall | ((args: string[]) => CloudCall);
const ok = (data: unknown): CloudCall => ({ ok: true, data });
const deny: CloudCall = { ok: false, kind: "denied", message: "An error occurred (AccessDeniedException) when calling the ListCertificates operation: not authorized" };

function fakeCloud(answers: Record<string, Answer>): { runner: CloudRunner; calls: { tool: CloudTool; args: string[] }[] } {
  const calls: { tool: CloudTool; args: string[] }[] = [];
  const runner: CloudRunner = async (tool, args) => {
    calls.push({ tool, args });
    // The real runner refuses anything that isn't read-only; the fake holds every call to the same rule.
    assert.ok(allowed(tool, args), `not a read-only call: ${tool} ${args.join(" ")}`);
    const a = answers[`${tool} ${commandOf(args).replace(/ (region|project)$/, "")}`];
    if (!a) return { ok: true, data: {} };
    return typeof a === "function" ? a(args) : a;
  };
  return { runner, calls };
}

const ACCOUNT = "123456789012";
const ARN = `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:loadbalancer/app/shop-public/50dc6c495c0c9188`;

const awsAnswers = (over: Record<string, Answer> = {}): Record<string, Answer> => ({
  "aws sts get-caller-identity": ok({ Account: ACCOUNT, Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/ReadOnly/brian`, UserId: "AROA" }),
  "aws configure get": ok("us-east-1"),
  "aws ec2 describe-regions": ok({ Regions: [{ RegionName: "us-east-1" }, { RegionName: "us-west-2" }] }),
  "aws kms list-aliases": (args) =>
    ok(args.includes("us-east-1") ? { Aliases: [{ AliasName: "alias/aws/s3", TargetKeyId: "aws-s3-key" }, { AliasName: "alias/jwt-signing", TargetKeyId: "1111-rsa" }, { AliasName: "alias/release-signing", TargetKeyId: "2222-ec" }] } : { Aliases: [] }),
  "aws kms list-keys": (args) => ok(args.includes("us-east-1") ? { Keys: ["aws-s3-key", "1111-rsa", "2222-ec", "3333-sym", "4444-mldsa", "5555-gone"].map((KeyId) => ({ KeyId })) } : { Keys: [] }),
  "aws kms describe-key": (args) => {
    const id = args[args.indexOf("--key-id") + 1];
    const meta: Record<string, object> = {
      "1111-rsa": { KeySpec: "RSA_2048", KeyUsage: "SIGN_VERIFY", KeyState: "Enabled" },
      "2222-ec": { KeySpec: "ECC_NIST_P256", KeyUsage: "SIGN_VERIFY", KeyState: "Disabled" },
      "3333-sym": { KeySpec: "SYMMETRIC_DEFAULT", KeyUsage: "ENCRYPT_DECRYPT", KeyState: "Enabled" },
      "4444-mldsa": { KeySpec: "ML_DSA_65", KeyUsage: "SIGN_VERIFY", KeyState: "Enabled" },
      "5555-gone": { KeySpec: "RSA_4096", KeyUsage: "ENCRYPT_DECRYPT", KeyState: "PendingDeletion" },
    };
    return ok({ KeyMetadata: meta[id] });
  },
  "aws acm list-certificates": (args) =>
    ok(
      args.includes("us-east-1")
        ? {
            CertificateSummaryList: [
              { DomainName: "shop.example.com", KeyAlgorithm: "RSA_2048", Status: "ISSUED", InUse: true, Type: "AMAZON_ISSUED" },
              { DomainName: "api.example.com", KeyAlgorithm: "EC_prime256v1", Status: "ISSUED", InUse: true, Type: "AMAZON_ISSUED" },
              { DomainName: "old.example.com", KeyAlgorithm: "RSA_1024", Status: "ISSUED", InUse: false, Type: "IMPORTED" },
              { DomainName: "stale.example.com", KeyAlgorithm: "RSA_2048", Status: "EXPIRED", InUse: true, Type: "IMPORTED" },
              { DomainName: "pending.example.com", KeyAlgorithm: "RSA_2048", Status: "PENDING_VALIDATION", InUse: false },
            ],
          }
        : { CertificateSummaryList: [] },
    ),
  "aws elbv2 describe-load-balancers": (args) => ok(args.includes("us-east-1") ? { LoadBalancers: [{ LoadBalancerArn: ARN, LoadBalancerName: "shop-public", Scheme: "internet-facing", Type: "application" }] } : { LoadBalancers: [] }),
  "aws elbv2 describe-listeners": ok({
    Listeners: [
      { Port: 443, Protocol: "HTTPS", SslPolicy: "ELBSecurityPolicy-2016-08" },
      { Port: 8443, Protocol: "HTTPS", SslPolicy: "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" },
      { Port: 80, Protocol: "HTTP" },
    ],
  }),
  "aws elbv2 describe-ssl-policies": ok({
    SslPolicies: [
      { Name: "ELBSecurityPolicy-2016-08", SslProtocols: ["TLSv1", "TLSv1.1", "TLSv1.2"], Ciphers: [{ Name: "ECDHE-RSA-AES128-GCM-SHA256" }, { Name: "AES128-SHA" }] },
      { Name: "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", SslProtocols: ["TLSv1.2", "TLSv1.3"], Ciphers: [{ Name: "TLS_AES_128_GCM_SHA256" }] },
    ],
  }),
  "aws elb describe-load-balancers": (args) =>
    ok(args.includes("us-west-2") ? { LoadBalancerDescriptions: [{ LoadBalancerName: "legacy", Scheme: "internet-facing", ListenerDescriptions: [{ Listener: { Protocol: "HTTPS", LoadBalancerPort: 443 }, PolicyNames: ["old-ssl"] }] }] } : { LoadBalancerDescriptions: [] }),
  "aws elb describe-load-balancer-policies": ok({
    PolicyDescriptions: [
      {
        PolicyName: "old-ssl",
        PolicyTypeName: "SSLNegotiationPolicyType",
        PolicyAttributeDescriptions: [
          { AttributeName: "Protocol-TLSv1", AttributeValue: "true" },
          { AttributeName: "Protocol-TLSv1.2", AttributeValue: "true" },
          { AttributeName: "DES-CBC3-SHA", AttributeValue: "true" },
          { AttributeName: "RC4-SHA", AttributeValue: "false" },
          { AttributeName: "Reference-Security-Policy", AttributeValue: "ELBSecurityPolicy-2015-05" },
        ],
      },
    ],
  }),
  "aws cloudfront list-distributions": ok({
    DistributionList: {
      Items: [
        { Id: "E1DEFAULT", DomainName: "d111.cloudfront.net", Enabled: true, ViewerCertificate: { CloudFrontDefaultCertificate: true, MinimumProtocolVersion: "TLSv1" } },
        { Id: "E2CUSTOM", DomainName: "d222.cloudfront.net", Aliases: { Items: ["www.example.com"] }, Enabled: true, ViewerCertificate: { ACMCertificateArn: "arn:aws:acm:us-east-1:123456789012:certificate/abc", MinimumProtocolVersion: "TLSv1.2_2021" } },
      ],
    },
  }),
  ...over,
});

// ---------- read-only, always ----------

test("cloud: only list, describe, get and show calls can run, with plain arguments", () => {
  for (const [tool, cmds] of Object.entries(READ_ONLY_COMMANDS) as [CloudTool, string[]][]) for (const c of cmds) assert.match(c.split(" ").pop()!, /^(list|describe|get|show)/, `${tool} ${c}`);
  assert.ok(allowed("aws", ["kms", "describe-key", "--key-id", "1234abcd-12ab", "--region", "us-east-1", "--output", "json"]));
  assert.ok(!allowed("aws", ["kms", "schedule-key-deletion", "--key-id", "x"]));
  assert.ok(!allowed("aws", ["kms", "create-key"]));
  assert.ok(!allowed("aws", ["s3", "ls"]));
  assert.ok(allowed("aws", ["configure", "get", "region"]));
  assert.ok(!allowed("aws", ["configure", "get", "aws_secret_access_key"]));
  assert.ok(!allowed("az", ["keyvault", "key", "delete", "--vault-name", "v", "--name", "k"]));
  assert.ok(!allowed("gcloud", ["kms", "keys", "versions", "destroy", "1"]));
  assert.ok(!allowed("aws", ["kms", "list-keys", "--region", "us-east-1;rm -rf /"]));
  assert.ok(!allowed("az", ["keyvault", "list", "--subscription", "a b"]));
  assert.ok(!allowed("gcloud", ["kms", "keys", "list", "--keyring", "x&calc"]));
});

test("cloud: errors from the provider tools read as sign-in, permission, missing or not available", () => {
  assert.equal(classify("Unable to locate credentials. You can configure credentials by running \"aws configure\"."), "signin");
  assert.equal(classify("Error when retrieving token from sso: Token has expired and refresh failed"), "signin");
  assert.equal(classify("An error occurred (AccessDeniedException) when calling the ListKeys operation"), "denied");
  assert.equal(classify("ERROR: Please run 'az login' to setup account."), "signin");
  assert.equal(classify("ERROR: (gcloud.kms.keyrings.list) PERMISSION_DENIED: Permission 'cloudkms.keyRings.list' denied"), "denied");
  assert.equal(classify("API [cloudkms.googleapis.com] not enabled on project. SERVICE_DISABLED"), "unsupported");
  assert.equal(classify("'az' is not recognized as an internal or external command"), "missing");
});

test("cloud: RSA modulus size from base64 and base64url", () => {
  const n = Buffer.alloc(256, 0xab);
  n[0] = 0xc1;
  assert.equal(modulusBits(n.toString("base64")), 2048);
  assert.equal(modulusBits(n.toString("base64url")), 2048);
  assert.equal(modulusBits(Buffer.concat([Buffer.from([0]), n.subarray(0, 128)]).toString("base64")), 1024);
  assert.equal(modulusBits(""), undefined);
});

// ---------- AWS ----------

test("aws: KMS key types become findings, strengths and inventory", () => {
  assert.equal(kmsKey({ KeySpec: "RSA_3072", KeyUsage: "SIGN_VERIFY" }, "k").finding?.ruleId, "cloud-kms-rsa-sign");
  assert.equal(kmsKey({ KeySpec: "RSA_3072", KeyUsage: "SIGN_VERIFY" }, "k").finding?.longLived, true);
  assert.equal(kmsKey({ KeySpec: "RSA_2048", KeyUsage: "ENCRYPT_DECRYPT" }, "k").finding?.primitive, "public-key-encryption");
  assert.equal(kmsKey({ KeySpec: "ECC_NIST_P384", KeyUsage: "KEY_AGREEMENT" }, "k").finding?.algorithm, "ECDH");
  assert.equal(kmsKey({ KeySpec: "ECC_NIST_EDWARDS25519", KeyUsage: "SIGN_VERIFY" }, "k").finding?.algorithm, "Ed25519");
  assert.equal(kmsKey({ KeySpec: "ECC_SECG_P256K1", KeyUsage: "SIGN_VERIFY" }, "k").finding?.keySize, 256);
  assert.equal(kmsKey({ KeySpec: "ML_DSA_87", KeyUsage: "SIGN_VERIFY" }, "k").strength?.algorithm, "ML-DSA");
  assert.equal(kmsKey({ KeySpec: "SYMMETRIC_DEFAULT" }, "k").inventory?.algorithm, "AES-256-GCM");
  assert.equal(kmsKey({ KeySpec: "HMAC_256" }, "k").inventory?.algorithm, "HMAC-SHA256");
});

test("aws: certificates, load balancer policies and CloudFront", () => {
  assert.equal(acmCert({ KeyAlgorithm: "RSA-2048", Status: "ISSUED", InUse: true }, "c").finding?.internetFacing, true);
  assert.equal(acmCert({ KeyAlgorithm: "RSA_2048", Status: "ISSUED", InUse: true, Type: "PRIVATE" }, "c").finding?.internetFacing, false);
  assert.equal(acmCert({ KeyAlgorithm: "RSA_1024", Status: "ISSUED" }, "c").finding?.risk, "weak-now");
  assert.equal(acmCert({ KeyAlgorithm: "EC_secp384r1", Status: "ISSUED" }, "c").finding?.keySize, 384);
  assert.equal(acmCert({ KeyAlgorithm: "RSA_2048", Status: "EXPIRED", InUse: false }, "c").finding, undefined);
  const pq = policyFindings(elbv2Policy("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", new Map()), "lb", true, "alb");
  assert.deepEqual(pq.findings, []);
  assert.equal(pq.strength?.algorithm, "Hybrid ML-KEM key exchange");
  const old = policyFindings(elbv2Policy("ELBSecurityPolicy-TLS-1-0-2015-04", new Map()), "lb", true, "alb");
  assert.deepEqual(old.findings.map((f) => f.ruleId), ["cloud-tls-old", "cloud-tls-kex"]);
  assert.match(old.findings[0].title, /TLS 1\.0 and TLS 1\.1/);
  const cp = classicPolicy({ PolicyName: "p", PolicyTypeName: "SSLNegotiationPolicyType", PolicyAttributeDescriptions: [{ AttributeName: "Protocol-TLSv1.2", AttributeValue: "true" }, { AttributeName: "RC4-SHA", AttributeValue: "true" }] })!;
  assert.deepEqual(policyFindings(cp, "lb", true, "classic").findings.map((f) => f.ruleId), ["cloud-tls-weak-cipher", "cloud-tls-kex"]);
  assert.equal(cloudFront({ Enabled: true, ViewerCertificate: { MinimumProtocolVersion: "TLSv1.1_2016" } }, "cf").findings[0].ruleId, "cloud-tls-old");
  assert.deepEqual(cloudFront({ Enabled: true, ViewerCertificate: { MinimumProtocolVersion: "TLSv1.2_2021" } }, "cf").findings, []);
  assert.equal(cloudFront({ Enabled: false, ViewerCertificate: { MinimumProtocolVersion: "TLSv1.2_2021" } }, "cf").strength, undefined);
});

test("aws: a whole account, read-only, every region, with the named profile", async () => {
  const { runner, calls } = fakeCloud(awsAnswers());
  const log = new ActivityLog();
  const out = await runCloud({ aws: { profile: "audit" } }, log, { runner });
  // Every call carries the profile and asks for JSON.
  for (const c of calls) assert.ok(c.args.includes("--profile") && c.args.includes("audit"), c.args.join(" "));
  assert.ok(calls.filter((c) => commandOf(c.args) !== "configure get region").every((c) => c.args.includes("json")));
  // AWS-managed keys and keys pending deletion aren't described or reported.
  assert.ok(!calls.some((c) => c.args.includes("aws-s3-key") && commandOf(c.args) === "kms describe-key"));
  const rules = out.result.findings.map((f) => f.ruleId).sort();
  assert.deepEqual(rules, [
    "cloud-cert-expired",
    "cloud-cert-quantum",
    "cloud-cert-quantum",
    "cloud-cert-small-rsa",
    "cloud-kms-ec-sign",
    "cloud-kms-rsa-sign",
    "cloud-tls-kex",
    "cloud-tls-kex",
    "cloud-tls-old",
    "cloud-tls-old",
    "cloud-tls-old",
    "cloud-tls-weak-cipher",
    "cloud-unencrypted-traffic", // port 80 on the public load balancer, with no redirect to HTTPS
  ]);
  assert.ok(out.result.findings.every((f) => f.area === "cloud"));
  assert.ok(out.result.findings.some((f) => f.target === "AWS 123456789012 us-east-1 KMS key alias/jwt-signing (1111-rsa)"));
  assert.match(out.result.findings.find((f) => f.ruleId === "cloud-kms-ec-sign")!.title, /disabled/);
  assert.deepEqual(out.result.strengths.map((s) => s.algorithm).sort(), ["Hybrid ML-KEM key exchange", "Hybrid ML-KEM key exchange", "Hybrid ML-KEM key exchange", "ML-DSA"]);
  assert.deepEqual(out.inventory.map((i) => i.algorithm).sort(), ["AES-256-GCM", "AES-256-GCM", "ML-DSA-65"]);
  assert.equal(out.result.checked.length, 3); // two regions and CloudFront
  assert.match(out.notes[0], /123456789012 \(profile audit\)/);
  // Internet-facing key exchange ranks in tier 2, signing keys that must last ranks in tier 3.
  const ranked = rank(out.result.findings);
  assert.equal(ranked.find((f) => f.ruleId === "cloud-tls-kex" && f.target.includes("shop-public"))?.tier, 2);
  assert.equal(ranked.find((f) => f.ruleId === "cloud-kms-rsa-sign")?.tier, 3);
  assert.equal(ranked[0].tier, 1);
  assert.ok(log.entries.length > 10);
});

test("aws: a service it can't read is reported once, and the rest still runs", async () => {
  const { runner } = fakeCloud(awsAnswers({ "aws acm list-certificates": deny }));
  const out = await runCloud({ aws: { regions: ["us-east-1", "us-west-2"] } }, new ActivityLog(), { runner });
  const acm = out.result.errors.filter((e) => /certificates/.test(e.message));
  assert.equal(acm.length, 1);
  assert.equal(acm[0].kind, "permission");
  assert.match(acm[0].message, /read-only permissions/);
  assert.ok(out.result.findings.some((f) => f.ruleId === "cloud-kms-rsa-sign"));
});

test("aws: a key whose own key policy refuses describe-key doesn't hide the other keys", async () => {
  const base = awsAnswers();
  const describe = base["aws kms describe-key"] as (a: string[]) => CloudCall;
  const { runner } = fakeCloud({ ...base, "aws kms describe-key": (args) => (args.includes("1111-rsa") ? deny : describe(args)) });
  const out = await runCloud({ aws: { regions: ["us-east-1"] } }, new ActivityLog(), { runner });
  assert.ok(out.result.findings.some((f) => f.ruleId === "cloud-kms-ec-sign"));
  assert.equal(out.result.errors.filter((e) => e.target.includes("1111-rsa")).length, 1);
});

test("aws: not signed in or no CLI stops early with what to do", async () => {
  const signin = fakeCloud({ "aws sts get-caller-identity": { ok: false, kind: "signin", message: "Unable to locate credentials" } });
  const a = await runCloud({ aws: {} }, new ActivityLog(), { runner: signin.runner });
  assert.equal(signin.calls.length, 1);
  assert.match(a.result.errors[0].message, /aws sso login/);
  const missing = fakeCloud({ "aws sts get-caller-identity": { ok: false, kind: "missing", message: "aws isn't installed" } });
  const b = await runCloud({ aws: {} }, new ActivityLog(), { runner: missing.runner });
  assert.match(b.result.errors[0].message, /Install the AWS CLI/);
});

test("aws: without a region list it falls back to the home region and us-east-1", async () => {
  const { runner, calls } = fakeCloud(awsAnswers({ "aws ec2 describe-regions": deny, "aws configure get": ok("eu-west-1") }));
  const out = await runCloud({ aws: {} }, new ActivityLog(), { runner });
  const regions = new Set(calls.filter((c) => commandOf(c.args) === "kms list-keys").map((c) => c.args[c.args.indexOf("--region") + 1]));
  assert.deepEqual([...regions].sort(), ["eu-west-1", "us-east-1"]);
  assert.match(out.result.skipped[0].reason, /--region/);
});

// ---------- Azure and Google Cloud ----------

test("azure: key vault keys and certificates, skipping keys that back a certificate", async () => {
  const n = Buffer.alloc(256, 0x9f).toString("base64");
  const { runner, calls } = fakeCloud({
    "az account show": ok({ id: "00000000-1111-2222-3333-444444444444", name: "Hard Keel", user: { name: "ops@example.com" } }),
    "az keyvault list": ok([{ name: "hk-vault" }]),
    "az keyvault key list": ok([{ name: "storage-cmk" }, { name: "signer" }, { name: "web-cert", managed: true }]),
    "az keyvault key show": (args) => {
      const name = args[args.indexOf("--name") + 1];
      return ok(name === "storage-cmk" ? { key: { kty: "RSA-HSM", n, keyOps: ["wrapKey", "unwrapKey"] } } : { key: { kty: "EC", crv: "P-256", keyOps: ["sign", "verify"] } });
    },
    "az keyvault certificate list": ok([{ name: "web-cert" }]),
    "az keyvault certificate show": ok({ policy: { keyProperties: { keyType: "RSA", keySize: 2048 } } }),
  });
  const out = await runCloud({ azure: {} }, new ActivityLog(), { runner });
  assert.ok(!calls.some((c) => c.args.includes("web-cert") && commandOf(c.args) === "keyvault key show"));
  assert.deepEqual(out.result.findings.map((f) => f.ruleId).sort(), ["cloud-cert-quantum", "cloud-keyvault-ec-sign", "cloud-keyvault-rsa-encrypt"]);
  assert.equal(out.result.findings.find((f) => f.ruleId === "cloud-keyvault-rsa-encrypt")?.keySize, 2048);
  assert.match(out.result.checked[0], /1 key vault, 2 keys, 1 certificate/);
  assert.equal(vaultKey({ key: { kty: "oct-HSM" } }, "k").inventory?.algorithm, "AES-256");
  assert.equal(vaultCert({ policy: { keyProperties: { keyType: "RSA", keySize: 1024 } } }, "c").finding?.risk, "weak-now");
});

test("gcp: Cloud KMS keys across locations, one error when the API is off", async () => {
  const { runner, calls } = fakeCloud({
    "gcloud config get-value": ok("hardkeel-prod"),
    "gcloud kms locations list": ok([{ locationId: "global" }, { locationId: "us-west1" }]),
    "gcloud kms keyrings list": (args) => ok(args.includes("global") ? [{ name: "projects/hardkeel-prod/locations/global/keyRings/app" }] : []),
    "gcloud kms keys list": ok([
      { name: "projects/hardkeel-prod/locations/global/keyRings/app/cryptoKeys/data", purpose: "ENCRYPT_DECRYPT", primary: { algorithm: "GOOGLE_SYMMETRIC_ENCRYPTION", state: "ENABLED" } },
      { name: "projects/hardkeel-prod/locations/global/keyRings/app/cryptoKeys/jwt", purpose: "ASYMMETRIC_SIGN", versionTemplate: { algorithm: "EC_SIGN_P256_SHA256" } },
      { name: "projects/hardkeel-prod/locations/global/keyRings/app/cryptoKeys/pq", purpose: "ASYMMETRIC_SIGN", versionTemplate: { algorithm: "PQ_SIGN_ML_DSA_65" } },
    ]),
  });
  const out = await runCloud({ gcp: {} }, new ActivityLog(), { runner });
  assert.ok(calls.every((c) => c.args.includes("--format=json")));
  assert.deepEqual(out.result.findings.map((f) => f.ruleId), ["cloud-kms-ec-sign"]);
  assert.equal(out.result.findings[0].target, "Google Cloud hardkeel-prod global key app/jwt");
  assert.deepEqual(out.result.strengths.map((s) => s.algorithm), ["ML-DSA"]);
  assert.equal(kmsKeyGcp({ versionTemplate: { algorithm: "RSA_DECRYPT_OAEP_3072_SHA256" } }, "k").finding?.keySize, 3072);
  assert.equal(kmsKeyGcp({ primary: { algorithm: "RSA_SIGN_PSS_2048_SHA256", state: "DESTROYED" } }, "k").finding, undefined);

  const off = fakeCloud({ "gcloud kms keyrings list": { ok: false, kind: "unsupported", message: "SERVICE_DISABLED" } });
  const o2 = await runCloud({ gcp: { projects: ["hardkeel-prod"], locations: ["global", "us-west1", "us-east1"] } }, new ActivityLog(), { runner: off.runner, concurrency: 1 });
  assert.equal(o2.result.skipped.length, 1);
});

// ---------- scope files, the map, and the command ----------

test("cloud: scope file entries are checked", () => {
  assert.deepEqual(parseCloudScope({ aws: { profile: "audit", regions: ["us-east-1", "bad region"] } }), { aws: { profile: "audit", regions: ["us-east-1"] } });
  assert.ok("error" in parseCloudScope({}));
  assert.ok("error" in parseCloudScope({ oracle: {} }));
  const s = parseScope(JSON.stringify({ version: 1, areas: { cloud: { aws: {}, gcp: { projects: ["hardkeel-prod"] } } } }));
  assert.ok(!("error" in s) && s.areas.cloud?.gcp?.projects?.[0] === "hardkeel-prod");
});

test("map: cloud accounts are asked about, and run only on yes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-"));
  const answers = ["", "", "", "", "aws", "yes", "", ""];
  const p: Prompter = { ask: async () => answers.shift() ?? "", close: () => {} };
  const { runner } = fakeCloud(awsAnswers());
  const out = await runMap({ outDir: join(dir, "out"), cwd: dir, version: "0.0.0", settings: loadSettings(join(dir, "none.json")), sharingOn: false, interactive: true, prompter: () => p, write: () => {}, cloud: { runner }, offerOpen: false });
  assert.equal(out.code, 0);
  assert.deepEqual(out.facts?.areas, ["cloud"]);
  assert.ok(out.report!.findings.some((f) => f.area === "cloud" && f.ruleId === "cloud-kms-rsa-sign"));
  const cbom = JSON.parse(readFileSync(join(dir, "out", "map.cbom.json"), "utf8"));
  assert.ok(cbom.components.some((c: { name: string }) => c.name === "AES-256-GCM"));
  assert.doesNotMatch(JSON.stringify(out.facts), /123456789012|example\.com|us-east-1|shop-public/);
});

test("cli: quantum-scan cloud writes every format, and the summary carries no account details", async () => {
  const cfg = join(mkdtempSync(join(tmpdir(), "qs-cfg-")), "settings.json");
  const dir = mkdtempSync(join(tmpdir(), "qs-out-"));
  process.env.QUANTUM_SCAN_CONFIG = cfg;
  const sent: Payload[] = [];
  const send = async (p: Payload) => (sent.push(p), true);
  const printed: string[] = [];
  const quiet = { log: console.log, err: process.stderr.write };
  console.log = (s: string) => void printed.push(String(s));
  process.stderr.write = (() => true) as typeof process.stderr.write;
  try {
    for (const k of ["CI", "GITHUB_ACTIONS", "DO_NOT_TRACK", "QUANTUM_SCAN_SHARING", "QUANTUM_SCAN_OFFLINE"]) delete process.env[k];
    const { runner } = fakeCloud(awsAnswers());
    const code = await run(["cloud", "--provider", "aws", "--region", "us-east-1", "--cbom", join(dir, "c.json"), "--report", join(dir, "r.md"), "--html", join(dir, "r.html"), "--fail-on", "broken"], { send, cloudRunner: runner });
    assert.equal(code, 1); // TLS 1.0 and an expired certificate are broken now
    const text = printed.join("\n");
    assert.match(text, /cloud accounts/);
    assert.match(text, /Checked AWS account 123456789012/);
    assert.match(text, /Read-only: \d+ list, describe, get or show calls\. Nothing was changed\./);
    const cbom = JSON.parse(readFileSync(join(dir, "c.json"), "utf8"));
    assert.equal(cbom.specVersion, "1.6");
    assert.ok(cbom.components.some((c: { name: string }) => c.name === "RSA signature-2048"));
    assert.match(readFileSync(join(dir, "r.md"), "utf8"), /cloud accounts named above/);
    assert.match(readFileSync(join(dir, "r.html"), "utf8"), /shop-public/);

    printed.length = 0;
    await run(["cloud", "--provider", "aws", "--region", "us-east-1", "--format", "sarif"], { send, cloudRunner: runner });
    const sarif = JSON.parse(printed.join("\n"));
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.every((r: { locations: { logicalLocations?: unknown[] }[] }) => r.locations[0].logicalLocations?.length));

    assert.equal(sent.length, 2);
    for (const p of sent) {
      assert.equal(p.command, "map");
      assert.deepEqual(p.areas, ["cloud"]);
      assert.doesNotMatch(JSON.stringify(p), /123456789012|example\.com|us-east-1|shop-public|jwt-signing|arn:/);
    }
    assert.ok(Object.keys(sent[0].rules).includes("cloud-kms-rsa-sign"));

    assert.equal(await run(["cloud"], { send, cloudRunner: runner }), 2);
    assert.equal(await run(["cloud", "--provider", "oracle"], { send, cloudRunner: runner }), 2);
  } finally {
    console.log = quiet.log;
    process.stderr.write = quiet.err;
    delete process.env.QUANTUM_SCAN_CONFIG;
  }
});
