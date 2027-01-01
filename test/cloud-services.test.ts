// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
import { test } from "node:test";
import assert from "node:assert/strict";
import { ActivityLog } from "../src/map-activity.ts";
import { cloudFront, redirectsToHttps } from "../src/cloud-aws.ts";
import { apigwFindings, apigwPolicy, cache, certFromPem, openSearch, pemKey, privateCa, rdsInstance, requiresTls, transferServer, awsSignIn } from "../src/cloud-aws-services.ts";
import { redisCache, storageAccount, webApp } from "../src/cloud-azure-services.ts";
import { gcpPolicy, sqlInstance, targetProxy } from "../src/cloud-gcp-services.ts";
import { allowed, commandOf, runCloud, type CloudCall, type CloudRunner, type CloudTool } from "../src/map-cloud.ts";
import { rank } from "../src/map-rank.ts";

// Self-signed test certificates, valid for a year from November 27 2026. No private keys.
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
const EC_P256 = `-----BEGIN CERTIFICATE-----
MIIBiTCCAS+gAwIBAgIUFD/rT5ZE98JZqJL5t34mavCOMKIwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMB4XDTI2MTEyNzE3MjEwMVoXDTI3
MTEyNzE3MjEwMVowGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAErPEpJcbC3+f4VbXuij/5Mkyr0g1F5icyqlL/1KMR
iOIAw0RbyJRXgE6kY9WEbRNLv9K7gukQrIGgZSCWR4P7vKNTMFEwHQYDVR0OBBYE
FCGDXkJydp9V96vKFDYkLt7+nH+rMB8GA1UdIwQYMBaAFCGDXkJydp9V96vKFDYk
Lt7+nH+rMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAPXxKMvj
CK9S43zNCpGYsjdp7MJKMMpGpOa2vQ6yeFg7AiApwUQymnMdqy0B2qI7mcntPmol
BlIaHBDvxTcLKe26kw==
-----END CERTIFICATE-----`;
const NOW = new Date("2026-12-01T00:00:00Z");

type Answer = CloudCall | ((args: string[]) => CloudCall);
const ok = (data: unknown): CloudCall => ({ ok: true, data });

function fakeCloud(answers: Record<string, Answer>): { runner: CloudRunner; calls: { tool: CloudTool; args: string[] }[] } {
  const calls: { tool: CloudTool; args: string[] }[] = [];
  const runner: CloudRunner = async (tool, args) => {
    calls.push({ tool, args });
    assert.ok(allowed(tool, args), `not a read-only call: ${tool} ${args.join(" ")}`);
    const a = answers[`${tool} ${commandOf(args).replace(/ (region|project)$/, "")}`];
    if (!a) return { ok: true, data: {} };
    return typeof a === "function" ? a(args) : a;
  };
  return { runner, calls };
}

test("AWS: who can sign in with a password alone", async () => {
  const found: any[] = [];
  const asked: string[] = [];
  const answer: Record<string, unknown> = {
    "get-account-summary": { SummaryMap: { AccountMFAEnabled: 0, AccountAccessKeysPresent: 1 } },
    "list-users": { Users: [{ UserName: "alex", PasswordLastUsed: "2026-12-30T00:00:00Z" }, { UserName: "old", PasswordLastUsed: "2025-01-02T00:00:00Z" }, { UserName: "robot", CreateDate: "2020-01-01T00:00:00Z" }, { UserName: "x; rm" }] },
  };
  const ctx = { now: new Date("2027-01-01T00:00:00Z"), inv: () => {}, push: (f: any) => { if (f) found.push(f); }, svc: async (_s: string, _t: string, args: string[]) => {
    asked.push(args.join(" "));
    if (args[1] === "get-login-profile") return args[3] === "robot" ? { absent: true } : { LoginProfile: { UserName: args[3] } };
    if (args[1] === "list-mfa-devices") return { MFADevices: args[3] === "alex" ? [{ SerialNumber: "x" }] : [] };
    return answer[args[1]];
  } } as any;
  assert.deepEqual(await awsSignIn(ctx, "AWS 1"), ["2 of 3 accounts with a console password"]);
  assert.deepEqual(found.map((f) => `${f.ruleId} ${f.severity} ${f.target}`), ["cloud-root-no-mfa critical AWS 1 root account", "cloud-root-key high AWS 1 root account", "cloud-user-no-mfa high AWS 1 IAM user old", "cloud-user-unused medium AWS 1 IAM user old"]);
  assert.ok(!asked.some((a) => a.includes("rm")));
});

test("aws services: API Gateway policies", () => {
  assert.deepEqual(apigwPolicy("TLS_1_0"), { min: "1.0", pq: false });
  assert.deepEqual(apigwPolicy("SecurityPolicy_TLS13_1_2_PQ_2025_09"), { min: "1.2", pq: true });
  assert.deepEqual(apigwPolicy("SecurityPolicy_TLS13_1_3_2025_09"), { min: "1.3", pq: false });
  assert.deepEqual(apigwFindings("TLS_1_0", "d", true, "API custom domain").findings.map((f) => f.ruleId), ["cloud-tls-old", "cloud-tls-kex"]);
  assert.deepEqual(apigwFindings("TLS_1_2", "d", false, "API custom domain").findings, []);
  const pq = apigwFindings("SecurityPolicy_TLS13_1_2_PQ_2025_09", "d", true, "API custom domain");
  assert.deepEqual(pq.findings, []);
  assert.equal(pq.strength?.algorithm, "Hybrid ML-KEM key exchange");
});

test("aws services: search domains and caches", () => {
  const os = openSearch({ DomainEndpointOptions: { TLSSecurityPolicy: "Policy-Min-TLS-1-0-2019-07", EnforceHTTPS: false }, NodeToNodeEncryptionOptions: { Enabled: false }, EncryptionAtRestOptions: { Enabled: false } }, "s");
  assert.deepEqual(os.map((f) => f.ruleId), ["cloud-tls-old", "cloud-unencrypted-traffic", "cloud-unencrypted-traffic", "cloud-at-rest-off"]);
  assert.equal(os[0].internetFacing, true);
  assert.equal(openSearch({ VPCOptions: { VPCId: "vpc-1" }, DomainEndpointOptions: { TLSSecurityPolicy: "Policy-Min-TLS-1-0-2019-07" } }, "s")[0].internetFacing, false);
  assert.deepEqual(openSearch({ DomainEndpointOptions: { TLSSecurityPolicy: "Policy-Min-TLS-1-2-PFS-2023-10", EnforceHTTPS: true }, NodeToNodeEncryptionOptions: { Enabled: true }, EncryptionAtRestOptions: { Enabled: true } }, "s"), []);
  assert.deepEqual(cache({ Engine: "redis", TransitEncryptionEnabled: false, AtRestEncryptionEnabled: false }, "c", true).map((f) => f.ruleId), ["cloud-unencrypted-traffic", "cloud-at-rest-off"]);
  assert.equal(cache({ Engine: "valkey", TransitEncryptionEnabled: true, TransitEncryptionMode: "preferred", AtRestEncryptionEnabled: true }, "c", true)[0].severity, "low");
  assert.deepEqual(cache({ Engine: "memcached", TransitEncryptionEnabled: true }, "c", false), []);
});

test("aws services: database certificates and storage", () => {
  const old = rdsInstance({ CACertificateIdentifier: "rds-ca-2019", StorageEncrypted: false, PubliclyAccessible: true }, "db", NOW);
  assert.deepEqual(old.findings.map((f) => f.ruleId), ["cloud-cert-expired", "cloud-at-rest-off"]);
  assert.equal(old.findings[0].internetFacing, true);
  const soon = rdsInstance({ CACertificateIdentifier: "rds-ca-rsa2048-g1", CertificateDetails: { ValidTill: "2027-01-10T00:00:00Z" }, StorageEncrypted: true }, "db", NOW);
  assert.deepEqual(soon.findings.map((f) => f.ruleId), ["cloud-cert-expiring"]);
  assert.equal(soon.inventory?.algorithm, "RSA-2048");
  // Storage of a cluster member is judged once, on the cluster.
  assert.deepEqual(rdsInstance({ CACertificateIdentifier: "rds-ca-ecc384-g1", StorageEncrypted: false, DBClusterIdentifier: "c1" }, "db", NOW).findings, []);
});

test("aws services: private certificate authorities", () => {
  const root = privateCa({ Status: "ACTIVE", Type: "ROOT", CertificateAuthorityConfiguration: { KeyAlgorithm: "RSA_4096" } }, "ca");
  assert.equal(root.finding?.ruleId, "cloud-ca-quantum");
  assert.equal(root.finding?.severity, "high");
  assert.equal(root.finding?.longLived, true);
  assert.equal(root.inventory?.algorithm, "RSA-4096");
  assert.equal(privateCa({ Status: "ACTIVE", Type: "SUBORDINATE", CertificateAuthorityConfiguration: { KeyAlgorithm: "EC_prime256v1" } }, "ca").finding?.severity, "medium");
  assert.equal(privateCa({ Status: "ACTIVE", CertificateAuthorityConfiguration: { KeyAlgorithm: "ML_DSA_65" } }, "ca").strength?.algorithm, "ML-DSA");
  assert.deepEqual(privateCa({ Status: "DISABLED", CertificateAuthorityConfiguration: { KeyAlgorithm: "RSA_2048" } }, "ca"), {});
});

test("aws services: uploaded certificates read with the X.509 parser", () => {
  assert.equal(pemKey(RSA_1024).bits, 1024);
  assert.equal(pemKey(EC_P256).curve, "prime256v1");
  assert.deepEqual(pemKey("not a certificate"), {});
  assert.equal(certFromPem(RSA_1024, "c", NOW, true)?.ruleId, "cloud-cert-small-rsa");
  assert.equal(certFromPem(EC_P256, "c", NOW, true)?.ruleId, "cloud-cert-quantum");
  assert.equal(certFromPem(EC_P256, "c", new Date("2028-06-01T00:00:00Z"), true)?.ruleId, "cloud-cert-expired");
  assert.equal(certFromPem("", "c", NOW, true), null);
});

test("aws services: file transfer servers", () => {
  const old = transferServer({ Protocols: ["SFTP", "FTP"], SecurityPolicyName: "TransferSecurityPolicy-2018-11", EndpointType: "PUBLIC" }, { SshKexs: ["diffie-hellman-group14-sha1", "ecdh-sha2-nistp256"], SshMacs: ["hmac-sha1"], SshCiphers: ["aes128-ctr"] }, "t");
  assert.deepEqual(old.findings.map((f) => f.ruleId), ["cloud-unencrypted-traffic", "cloud-ssh-weak", "cloud-ssh-kex"]);
  assert.equal(old.findings[0].severity, "high");
  const pq = transferServer({ Protocols: ["SFTP"], SecurityPolicyName: "TransferSecurityPolicy-2025-03", EndpointType: "VPC_ENDPOINT" }, { SshKexs: ["mlkem768x25519-sha256", "curve25519-sha256"], SshMacs: ["hmac-sha2-256-etm@openssh.com"], SshCiphers: ["aes256-gcm@openssh.com"] }, "t");
  assert.deepEqual(pq.findings, []);
  assert.equal(pq.strength?.algorithm, "Hybrid ML-KEM key exchange");
  assert.deepEqual(transferServer({ Protocols: ["FTPS"], SecurityPolicyName: "TransferSecurityPolicy-2024-01" }, null, "t").findings, []);
});

test("aws services: bucket policies that require TLS", () => {
  const deny = { Version: "2012-10-17", Statement: [{ Effect: "Deny", Principal: "*", Action: "s3:*", Resource: ["arn:aws:s3:::b", "arn:aws:s3:::b/*"], Condition: { Bool: { "aws:SecureTransport": "false" } } }] };
  assert.equal(requiresTls(JSON.stringify(deny)), true);
  assert.equal(requiresTls({ Statement: { Effect: "Deny", Condition: { NumericLessThan: { "s3:TlsVersion": "1.2" } } } }), true);
  assert.equal(requiresTls(JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject" }] })), false);
  assert.equal(requiresTls("{not json"), false);
});

test("aws services: CloudFront plain HTTP and old origin TLS, and HTTP listeners", () => {
  const cf = cloudFront({ Enabled: true, ViewerCertificate: { MinimumProtocolVersion: "TLSv1.2_2021" }, DefaultCacheBehavior: { ViewerProtocolPolicy: "allow-all" }, Origins: { Items: [{ DomainName: "origin.example.com", CustomOriginConfig: { OriginProtocolPolicy: "http-only" } }, { DomainName: "legacy.example.com", CustomOriginConfig: { OriginProtocolPolicy: "https-only", OriginSslProtocols: { Items: ["TLSv1", "TLSv1.2"] } } }, { DomainName: "b.s3.amazonaws.com", S3OriginConfig: {} }] } }, "cf");
  assert.deepEqual(cf.findings.map((f) => f.ruleId), ["cloud-unencrypted-traffic", "cloud-unencrypted-traffic", "cloud-tls-old"]);
  assert.match(cf.findings[1].title, /origin\.example\.com/);
  assert.equal(cf.findings[2].severity, "low");
  const some = cloudFront({ Enabled: true, ViewerCertificate: { MinimumProtocolVersion: "TLSv1.2_2021" }, DefaultCacheBehavior: { ViewerProtocolPolicy: "redirect-to-https" }, CacheBehaviors: { Items: [{ ViewerProtocolPolicy: "allow-all" }] } }, "cf");
  assert.match(some.findings[0].title, /one path/);
  assert.equal(redirectsToHttps({ DefaultActions: [{ Type: "redirect", RedirectConfig: { Protocol: "HTTPS", Port: "443", StatusCode: "HTTP_301" } }] }), true);
  assert.equal(redirectsToHttps({ DefaultActions: [{ Type: "forward" }] }), false);
});

// ---------- the whole run ----------

const ACCOUNT = "123456789012";
const base = (over: Record<string, Answer> = {}): Record<string, Answer> => ({
  "aws sts get-caller-identity": ok({ Account: ACCOUNT, Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/ReadOnly/someone` }),
  "aws ec2 describe-regions": ok({ Regions: [{ RegionName: "us-east-1" }, { RegionName: "eu-west-1" }] }),
  "aws apigateway get-domain-names": (a) => ok(a.includes("us-east-1") ? { items: [{ domainName: "api.example.com", securityPolicy: "TLS_1_0", endpointConfiguration: { types: ["REGIONAL"] } }, { domainName: "pq.example.com", securityPolicy: "SecurityPolicy_TLS13_1_2_PQ_2025_09", endpointConfiguration: { types: ["REGIONAL"] } }] } : { items: [] }),
  "aws opensearch list-domain-names": (a) => ok(a.includes("us-east-1") ? { DomainNames: [{ DomainName: "logs" }] } : { DomainNames: [] }),
  "aws opensearch describe-domains": ok({ DomainStatusList: [{ DomainName: "logs", VPCOptions: { VPCId: "vpc-1" }, DomainEndpointOptions: { TLSSecurityPolicy: "Policy-Min-TLS-1-0-2019-07", EnforceHTTPS: true }, NodeToNodeEncryptionOptions: { Enabled: true }, EncryptionAtRestOptions: { Enabled: true } }] }),
  "aws rds describe-db-instances": (a) => ok(a.includes("us-east-1") ? { DBInstances: [{ DBInstanceIdentifier: "orders", CACertificateIdentifier: "rds-ca-rsa2048-g1", CertificateDetails: { ValidTill: "2028-01-01T00:00:00Z" }, StorageEncrypted: false }] } : { DBInstances: [] }),
  "aws ec2 get-ebs-encryption-by-default": (a) => ok({ EbsEncryptionByDefault: a.includes("eu-west-1") }),
  "aws ec2 describe-key-pairs": ok({ KeyPairs: [{ KeyName: "ops", KeyType: "ed25519" }] }),
  "aws acm-pca list-certificate-authorities": (a) => ok(a.includes("us-east-1") ? { CertificateAuthorities: [{ Arn: `arn:aws:acm-pca:us-east-1:${ACCOUNT}:certificate-authority/abc`, Type: "ROOT", Status: "ACTIVE", CertificateAuthorityConfiguration: { KeyAlgorithm: "RSA_2048", Subject: { CommonName: "Internal Root" } } }] } : {}),
  "aws transfer list-servers": (a) => ok(a.includes("us-east-1") ? { Servers: [{ ServerId: "s-0123456789abcdef0" }] } : { Servers: [] }),
  "aws transfer describe-server": ok({ Server: { ServerId: "s-0123456789abcdef0", Protocols: ["SFTP"], SecurityPolicyName: "TransferSecurityPolicy-2020-06", EndpointType: "PUBLIC" } }),
  "aws transfer describe-security-policy": ok({ SecurityPolicy: { SshKexs: ["curve25519-sha256", "diffie-hellman-group16-sha512"], SshMacs: ["hmac-sha2-256"], SshCiphers: ["aes256-gcm@openssh.com"] } }),
  "aws kafka list-clusters-v2": (a) => (a.includes("eu-west-1") ? { ok: false, kind: "unsupported", message: "Could not connect to the endpoint URL" } : ok({ ClusterInfoList: [] })),
  "aws iam list-server-certificates": ok({ ServerCertificateMetadataList: [{ ServerCertificateName: "old-upload", Expiration: "2027-11-27T00:00:00Z" }] }),
  "aws iam get-server-certificate": ok({ ServerCertificate: { CertificateBody: RSA_1024 } }),
  "aws s3api list-buckets": ok({ Buckets: [{ Name: "site-assets" }, { Name: "backups.example" }, { Name: "locked" }] }),
  "aws s3api get-bucket-policy": (a) => {
    const b = a[a.indexOf("--bucket") + 1];
    if (b === "site-assets") return { ok: false, kind: "other", message: "An error occurred (NoSuchBucketPolicy) when calling the GetBucketPolicy operation: The bucket policy does not exist" };
    if (b === "locked") return ok({ Policy: JSON.stringify({ Statement: [{ Effect: "Deny", Principal: "*", Action: "s3:*", Condition: { Bool: { "aws:SecureTransport": "false" } } }] }) });
    return ok({ Policy: JSON.stringify({ Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "s3:GetObject" }] }) });
  },
  ...over,
});

test("aws services: the whole run, read-only, with each service in its place", async () => {
  const { runner, calls } = fakeCloud(base());
  const out = await runCloud({ aws: {} }, new ActivityLog(), { runner, now: NOW });
  const rules = out.result.findings.map((f) => `${f.ruleId} ${f.target.replace("AWS 123456789012 ", "")}`).sort();
  assert.deepEqual(rules, [
    "cloud-at-rest-off us-east-1 EC2",
    "cloud-at-rest-off us-east-1 database orders",
    "cloud-ca-quantum us-east-1 private CA Internal Root",
    "cloud-cert-small-rsa IAM server certificate old-upload",
    "cloud-ssh-kex us-east-1 file transfer server s-0123456789abcdef0",
    "cloud-tls-kex us-east-1 API domain api.example.com",
    "cloud-tls-old us-east-1 API domain api.example.com",
    "cloud-tls-old us-east-1 search domain logs",
    "cloud-unencrypted-traffic S3",
  ]);
  const s3 = out.result.findings.find((f) => f.target.endsWith("S3"))!;
  assert.equal(s3.title, "2 of 3 buckets accept requests without TLS: backups.example, site-assets");
  // A bucket with no policy isn't an error, it's a bucket with no TLS rule.
  assert.ok(!out.result.errors.some((e) => /bucket/.test(e.target)));
  // A service AWS doesn't run in a region is one quiet line.
  assert.deepEqual(out.result.skipped.map((s) => `${s.target}: ${s.reason}`), ["AWS 123456789012 MSK: not offered in eu-west-1"]);
  assert.deepEqual(out.result.strengths.map((s) => s.target.replace("AWS 123456789012 ", "")), ["us-east-1 API domain pq.example.com"]);
  assert.ok(out.inventory.some((i) => i.algorithm === "Ed25519" && i.file.endsWith("key pair ops")));
  assert.ok(out.inventory.some((i) => i.algorithm === "RSA-2048" && i.note === "AWS Private CA"));
  // The security policy is read once, and the search domain's policy check runs for the private (VPC) domain too.
  assert.equal(calls.filter((c) => commandOf(c.args) === "transfer describe-security-policy").length, 1);
  assert.equal(out.result.findings.find((f) => f.ruleId === "cloud-tls-old" && f.target.includes("logs"))?.internetFacing, false);
  assert.match(out.result.checked.find((c) => c.includes("us-east-1"))!, /2 API endpoints, 1 search domain, 1 database, 1 SSH key pair, 1 file transfer server/);
  assert.match(out.result.checked.find((c) => c.includes("account-wide"))!, /1 uploaded certificate, 3 buckets/);
  // Public API domains with old key exchange rank above private settings.
  const ranked = rank(out.result.findings);
  assert.equal(ranked.find((f) => f.ruleId === "cloud-tls-kex")?.tier, 2);
});

test("aws services: one denied service is reported once and the rest still run", async () => {
  const deny: CloudCall = { ok: false, kind: "denied", message: "An error occurred (AccessDeniedException) when calling the ListDomainNames operation" };
  const { runner } = fakeCloud(base({ "aws opensearch list-domain-names": deny, "aws s3api get-bucket-policy": deny }));
  const out = await runCloud({ aws: {} }, new ActivityLog(), { runner, now: NOW });
  assert.equal(out.result.errors.filter((e) => /search domains/.test(e.message)).length, 1);
  // Per-bucket refusals stay with each bucket, and no TLS finding is guessed for them.
  assert.equal(out.result.errors.filter((e) => /bucket/.test(e.target)).length, 3);
  assert.ok(!out.result.findings.some((f) => f.target.endsWith("S3")));
  assert.ok(out.result.findings.some((f) => f.ruleId === "cloud-ca-quantum"));
});

// ---------- Azure ----------

test("azure services: storage, apps and caches", () => {
  assert.deepEqual(storageAccount({ enableHttpsTrafficOnly: true }, "s"), []);
  const s = storageAccount({ enableHttpsTrafficOnly: false, networkRuleSet: { defaultAction: "Deny" } }, "s");
  assert.equal(s[0].ruleId, "cloud-unencrypted-traffic");
  assert.equal(s[0].internetFacing, false);
  const app = webApp({ kind: "app,linux", httpsOnly: false }, { minTlsVersion: "1.0", scmMinTlsVersion: "1.1", ftpsState: "AllAllowed" }, "a");
  assert.deepEqual(app.map((f) => f.ruleId), ["cloud-unencrypted-traffic", "cloud-tls-old", "cloud-tls-old", "cloud-unencrypted-traffic"]);
  assert.match(app[1].fix, /May 31, 2027/);
  assert.match(webApp({ kind: "functionapp", httpsOnly: false }, {}, "a")[0].title, /^Functions app/);
  assert.deepEqual(webApp({ httpsOnly: true }, { minTlsVersion: "1.2", scmMinTlsVersion: "1.2", ftpsState: "FtpsOnly" }, "a"), []);
  assert.equal(redisCache({ enableNonSslPort: true }, "c")[0].ruleId, "cloud-unencrypted-traffic");
  assert.deepEqual(redisCache({ enableNonSslPort: false }, "c"), []);
});

test("azure services: a subscription with no key vault access still checks the rest", async () => {
  const site = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/web/providers/Microsoft.Web/sites/shop";
  const { runner, calls } = fakeCloud({
    "az account show": ok({ id: "00000000-0000-0000-0000-000000000001", name: "Production", user: { name: "someone@example.com" } }),
    "az keyvault list": { ok: false, kind: "denied", message: "AuthorizationFailed" },
    "az storage account list": ok([{ name: "logs", enableHttpsTrafficOnly: false }, { name: "assets", enableHttpsTrafficOnly: true }]),
    "az webapp list": ok([{ id: site, name: "shop", kind: "app", httpsOnly: true }, { id: "/bad id", name: "odd" }]),
    "az webapp config show": ok({ minTlsVersion: "1.1", ftpsState: "Disabled" }),
    "az redis list": { ok: false, kind: "denied", message: "AuthorizationFailed" },
  });
  const out = await runCloud({ azure: {} }, new ActivityLog(), { runner });
  assert.deepEqual(out.result.findings.map((f) => `${f.ruleId} ${f.target}`).sort(), ["cloud-tls-old Azure Production app shop", "cloud-unencrypted-traffic Azure Production storage account logs"]);
  assert.equal(calls.filter((c) => commandOf(c.args) === "webapp config show").length, 1);
  assert.equal(out.result.errors.length, 2);
  assert.match(out.result.checked[0], /2 storage accounts, 1 app of 2/);
});

// ---------- Google Cloud ----------

test("gcp services: load balancer TLS policies and Cloud SQL", () => {
  const policies = new Map([["old", gcpPolicy({ name: "old", minTlsVersion: "TLS_1_0", enabledFeatures: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"] })], ["modern", gcpPolicy({ name: "modern", minTlsVersion: "TLS_1_2", enabledFeatures: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"] })]]);
  assert.deepEqual(targetProxy({ name: "web" }, policies, "p").map((f) => f.ruleId), ["cloud-tls-old"]);
  assert.match(targetProxy({ name: "web" }, policies, "p")[0].title, /default TLS policy/);
  assert.deepEqual(targetProxy({ name: "web", sslPolicy: "https://www.googleapis.com/compute/v1/projects/p/global/sslPolicies/old" }, policies, "p").map((f) => f.ruleId), ["cloud-tls-old", "cloud-tls-weak-cipher"]);
  assert.deepEqual(targetProxy({ name: "web", sslPolicy: "modern" }, policies, "p"), []);
  assert.equal(targetProxy({ name: "inside", region: "us-central1" }, policies, "p")[0].internetFacing, false);
  const open = sqlInstance({ settings: { ipConfiguration: { ipv4Enabled: true, sslMode: "ALLOW_UNENCRYPTED_AND_ENCRYPTED", authorizedNetworks: [{ value: "0.0.0.0/0" }] } }, serverCaCert: { expirationTime: "2026-12-20T00:00:00Z" } }, "db", NOW);
  assert.deepEqual(open.map((f) => `${f.ruleId} ${f.severity}`), ["cloud-unencrypted-traffic high", "cloud-cert-expiring medium"]);
  assert.equal(sqlInstance({ settings: { ipConfiguration: { requireSsl: false } } }, "db", NOW)[0].severity, "medium");
  assert.deepEqual(sqlInstance({ settings: { ipConfiguration: { sslMode: "ENCRYPTED_ONLY" } }, serverCaCert: { expirationTime: "2035-01-01T00:00:00Z" } }, "db", NOW), []);
});

test("gcp services: a project where Cloud SQL isn't turned on still checks load balancers", async () => {
  const { runner } = fakeCloud({
    "gcloud config get-value": ok("hardkeel-prod"),
    "gcloud kms locations list": ok([{ locationId: "global" }]),
    "gcloud compute ssl-policies list": ok([]),
    "gcloud compute target-https-proxies list": ok([{ name: "shop-https" }]),
    "gcloud compute ssl-certificates list": ok([{ name: "shop", type: "MANAGED", certificate: EC_P256 }]),
    "gcloud sql instances list": { ok: false, kind: "unsupported", message: "API [sqladmin.googleapis.com] not enabled on project. SERVICE_DISABLED" },
  });
  const out = await runCloud({ gcp: {} }, new ActivityLog(), { runner, now: NOW });
  assert.deepEqual(out.result.findings.map((f) => f.ruleId).sort(), ["cloud-cert-quantum", "cloud-tls-old"]);
  assert.match(out.result.findings.find((f) => f.ruleId === "cloud-cert-quantum")!.title, /Google-managed certificate uses ECDSA P-256/);
  assert.equal(out.result.skipped.length, 1);
  assert.match(out.result.checked[0], /1 load balancer front end, 1 certificate/);
});
