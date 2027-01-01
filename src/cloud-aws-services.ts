// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// AWS beyond keys and load balancers: API Gateway, OpenSearch, ElastiCache, RDS, Redshift, EFS, MSK,
// EC2 key pairs and default disk encryption, Private CA, uploaded IAM certificates, Transfer Family
// (SFTP and FTP) servers and S3 bucket TLS rules. Every call lists, describes or gets settings.

import { X509Certificate } from "node:crypto";
import type { InventoryItem } from "./inventory.ts";
import type { MapFinding, MapStrength } from "./map-types.ts";
import { ALGORITHMS } from "./rules.ts";
import { pool, SAFE_ARG, SIG_FIX, KEX_FIX } from "./cloud-common.ts";

type F = Omit<MapFinding, "area">;
type S = Omit<MapStrength, "area">;
type Inv = Omit<InventoryItem, "file" | "line">;

export interface AwsCtx {
  /** One read-only call. Returns null when it failed (the failure is already reported). */
  /** absent: an error that only means "there's nothing here", like a bucket with no policy. The call then returns { absent: true }. */
  svc: (service: string, target: string, args: string[], what: string, perItem?: boolean, absent?: RegExp) => Promise<any | null>;
  push: (f?: F, s?: S) => void;
  inv: (item: Inv, target: string) => void;
  now: Date;
}

/** The API Gateway policy for REST API custom domains with hybrid ML-KEM key exchange (November 2025). */
export const APIGW_PQ_POLICY = "SecurityPolicy_TLS13_1_2_PQ_2025_09";
export const OPENSEARCH_POLICY = "Policy-Min-TLS-1-2-PFS-2023-10";
export const TRANSFER_PQ_POLICY = "TransferSecurityPolicy-2025-03";

const list = <T = any>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);
const TLS = ALGORITHMS["TLS 1.0/1.1"];
const TRANSIT_FIX = "Require TLS for every connection.";
const AT_REST_FIX = "Turn on encryption at rest, ideally with a customer-managed KMS key. For most services this means making an encrypted copy and switching over.";

export const oldTls = (target: string, title: string, fix: string, internetFacing: boolean, severity: F["severity"] = TLS.severity): F => ({
  target, ruleId: "cloud-tls-old", title, algorithm: "TLS 1.0/1.1", primitive: TLS.primitive, risk: TLS.risk, severity, fix, internetFacing,
});
export const plainTraffic = (target: string, title: string, fix: string, internetFacing: boolean, severity: F["severity"] = "medium"): F => ({
  target, ruleId: "cloud-unencrypted-traffic", title, algorithm: "Unencrypted traffic allowed", primitive: "setting", risk: "exposed", severity, fix, internetFacing,
});
export const atRestOff = (target: string, title: string, fix = AT_REST_FIX, severity: F["severity"] = "medium"): F => ({
  target, ruleId: "cloud-at-rest-off", title, algorithm: "Encryption at rest off", primitive: "setting", risk: "exposed", severity, fix, internetFacing: false,
});
const noPqKex = (target: string, title: string, fix: string, internetFacing: boolean): F => ({
  target, ruleId: "cloud-tls-kex", title, algorithm: "TLS key exchange", primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix, internetFacing,
});
const pqStrength = (target: string, title: string): S => ({ target, algorithm: "Hybrid ML-KEM key exchange", title });

// ---------- API Gateway ----------

/** What an API Gateway security policy allows. TLS_1_0 and TLS_1_2 are the legacy names. */
export function apigwPolicy(name: string): { min?: string; pq: boolean } {
  const n = String(name ?? "");
  if (n === "TLS_1_0") return { min: "1.0", pq: false };
  if (n === "TLS_1_2") return { min: "1.2", pq: false };
  const m = n.match(/^SecurityPolicy_TLS1[23]_1_([0-3])/);
  return { min: m ? `1.${m[1]}` : undefined, pq: /_PQ_/.test(n) };
}

export function apigwFindings(policy: string, target: string, internetFacing: boolean, what: string): { findings: F[]; strength?: S } {
  const p = apigwPolicy(policy);
  const findings: F[] = [];
  if (p.min === "1.0" || p.min === "1.1") findings.push(oldTls(target, `${what} accepts TLS ${p.min} (security policy ${policy})`, `Switch to ${APIGW_PQ_POLICY}, which allows TLS 1.2 and 1.3 and adds hybrid ML-KEM key exchange.`, internetFacing));
  if (p.pq) return { findings, strength: pqStrength(target, `${what} offers hybrid ML-KEM key exchange`) };
  if (internetFacing) findings.push(noPqKex(target, `${what} has no quantum-safe key exchange`, `Switch to ${APIGW_PQ_POLICY} for hybrid ML-KEM key exchange. It still serves TLS 1.2 clients.`, true));
  return { findings };
}

// ---------- OpenSearch ----------

export function openSearch(d: any, target: string): F[] {
  const out: F[] = [];
  const ep = d?.DomainEndpointOptions ?? {};
  const internetFacing = !d?.VPCOptions?.VPCId;
  if (String(ep.TLSSecurityPolicy ?? "") === "Policy-Min-TLS-1-0-2019-07") out.push(oldTls(target, "Search domain accepts TLS 1.0 and 1.1", `Set the domain's TLS security policy to ${OPENSEARCH_POLICY}.`, internetFacing));
  if (ep.EnforceHTTPS === false) out.push(plainTraffic(target, "Search domain accepts plain HTTP", "Turn on Require HTTPS for all traffic to the domain.", internetFacing));
  if (d?.NodeToNodeEncryptionOptions?.Enabled === false) out.push(plainTraffic(target, "Search domain's nodes talk to each other without encryption", "Turn on node-to-node encryption.", false, "low"));
  if (d?.EncryptionAtRestOptions?.Enabled === false) out.push(atRestOff(target, "Search domain's data is not encrypted at rest"));
  return out;
}

// ---------- ElastiCache ----------

export function cache(c: any, target: string, replicationGroup: boolean): F[] {
  const out: F[] = [];
  const engine = String(c?.Engine ?? "").toLowerCase();
  if (c?.TransitEncryptionEnabled === false || c?.TransitEncryptionEnabled === undefined && !replicationGroup) {
    out.push(plainTraffic(target, "Cache accepts connections without encryption", "Turn on encryption in transit. Recent Valkey, Redis OSS and Memcached versions can switch over without a new cluster.", false));
  } else if (String(c?.TransitEncryptionMode ?? "") === "preferred") {
    out.push(plainTraffic(target, "Cache still accepts unencrypted connections alongside encrypted ones", "Change the transit encryption mode from preferred to required once every client uses TLS.", false, "low"));
  }
  if (c?.AtRestEncryptionEnabled === false && engine !== "memcached") out.push(atRestOff(target, "Cache data is not encrypted at rest"));
  return out;
}

// ---------- RDS ----------

const RDS_CA: Record<string, Inv> = {
  "rds-ca-rsa2048-g1": { algorithm: "RSA-2048", family: "RSA", primitive: "signature", functions: ["sign", "verify"], keySize: 2048, note: "RDS server certificate authority" },
  "rds-ca-rsa4096-g1": { algorithm: "RSA-4096", family: "RSA", primitive: "signature", functions: ["sign", "verify"], keySize: 4096, note: "RDS server certificate authority" },
  "rds-ca-ecc384-g1": { algorithm: "ECDSA-P384", family: "ECDSA", primitive: "signature", functions: ["sign", "verify"], keySize: 384, note: "RDS server certificate authority" },
};

export function rdsInstance(d: any, target: string, now: Date): { findings: F[]; inventory?: Inv } {
  const out: F[] = [];
  const ca = String(d?.CACertificateIdentifier ?? d?.CertificateDetails?.CAIdentifier ?? "");
  const till = Date.parse(String(d?.CertificateDetails?.ValidTill ?? ""));
  const caFix = "Switch the database to the rds-ca-rsa2048-g1 or rds-ca-ecc384-g1 certificate authority, and update the CA bundle your apps trust.";
  if (ca === "rds-ca-2019" || (!Number.isNaN(till) && till < now.getTime())) {
    out.push({ target, ruleId: "cloud-cert-expired", title: ca === "rds-ca-2019" ? "Database uses the rds-ca-2019 certificate authority, which expired in August 2024" : "Database's server certificate has expired", algorithm: "Expired certificate", primitive: "protocol", risk: "weak-now", severity: "high", fix: caFix, internetFacing: d?.PubliclyAccessible === true });
  } else if (!Number.isNaN(till) && till - now.getTime() < 60 * 86_400_000) {
    out.push({ target, ruleId: "cloud-cert-expiring", title: `Database's server certificate expires on ${new Date(till).toISOString().slice(0, 10)}`, algorithm: "Expiring certificate", primitive: "protocol", risk: "weak-now", severity: "medium", fix: "Rotate the certificate before then (Modify, then the certificate authority), and check the CA bundle your apps trust.", internetFacing: d?.PubliclyAccessible === true });
  }
  if (d?.StorageEncrypted === false && !d?.DBClusterIdentifier) out.push(atRestOff(target, "Database storage is not encrypted", "Take a snapshot, copy it with encryption turned on, and restore from the encrypted copy."));
  return { findings: out, inventory: RDS_CA[ca] };
}

// ---------- Private CA ----------

export function privateCa(c: any, target: string): { finding?: F; strength?: S; inventory?: Inv } {
  if (c?.Status !== "ACTIVE") return {};
  const conf = c?.CertificateAuthorityConfiguration ?? {};
  const key = String(conf.KeyAlgorithm ?? "");
  const root = c?.Type === "ROOT";
  const what = root ? "Root certificate authority" : "Certificate authority";
  const ml = key.match(/^ML_DSA_(44|65|87)$/);
  if (ml) return { strength: { target, algorithm: "ML-DSA", title: `${what} signs with ML-DSA-${ml[1]}` }, inventory: { algorithm: `ML-DSA-${ml[1]}`, family: "ML-DSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: { "44": 2, "65": 3, "87": 5 }[ml[1] as "44"], note: "AWS Private CA" } };
  const rsa = key.match(/^RSA_(\d{4})$/);
  const ec = key.match(/^EC_(\w+)$/);
  if (!rsa && !ec) return {};
  const label = rsa ? `RSA-${rsa[1]}` : `ECDSA ${ec![1]}`;
  const bits = rsa ? Number(rsa[1]) : { prime256v1: 256, secp384r1: 384, secp521r1: 521 }[ec![1]];
  return {
    finding: { target, ruleId: "cloud-ca-quantum", title: `${what} signs with ${label}`, algorithm: rsa ? "RSA signature" : "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: root ? "high" : "medium", fix: "Plan an ML-DSA certificate authority. AWS Private CA offers ML-DSA-44, 65 and 87: start a new ML-DSA hierarchy for internal services that can use it, and keep this one for the rest until they can.", internetFacing: false, longLived: true, keySize: bits },
    inventory: { algorithm: rsa ? `RSA-${rsa[1]}` : `ECDSA-${ec![1]}`, family: rsa ? "RSA" : "ECDSA", primitive: "signature", functions: ["sign", "verify"], keySize: bits, note: "AWS Private CA" },
  };
}

// ---------- uploaded certificates ----------

/** Key type and size from a certificate in PEM form, read with Node's own X.509 parser. */
export function pemKey(pem: string): { type?: string; bits?: number; curve?: string; notAfter?: number } {
  try {
    const x = new X509Certificate(pem);
    const k = x.publicKey;
    const d = (k.asymmetricKeyDetails ?? {}) as { modulusLength?: number; namedCurve?: string };
    const curveBits: Record<string, number> = { prime256v1: 256, secp384r1: 384, secp521r1: 521 };
    return { type: k.asymmetricKeyType, bits: d.modulusLength ?? (d.namedCurve ? curveBits[d.namedCurve] : undefined), curve: d.namedCurve, notAfter: Date.parse(x.validTo) };
  } catch {
    return {};
  }
}

const CURVE_NAME: Record<string, string> = { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" };

export function certFromPem(pem: string, target: string, now: Date, internetFacing: boolean, what = "Certificate"): F | null {
  const k = pemKey(pem);
  if (k.notAfter !== undefined && !Number.isNaN(k.notAfter) && k.notAfter < now.getTime())
    return { target, ruleId: "cloud-cert-expired", title: `${what} has expired`, algorithm: "Expired certificate", primitive: "protocol", risk: "weak-now", severity: "medium", fix: "Delete it if nothing uses it, or replace it.", internetFacing };
  if (k.type === "rsa" && k.bits && k.bits < 2048)
    return { target, ruleId: "cloud-cert-small-rsa", title: `${what} uses a ${k.bits}-bit RSA key`, algorithm: "RSA", primitive: "signature", risk: "weak-now", severity: "high", keySize: k.bits, fix: "Reissue with an ECDSA P-384 key, or RSA of at least 3072 bits.", internetFacing };
  if (k.type === "rsa" || k.type === "ec" || k.type === "ed25519")
    return { target, ruleId: "cloud-cert-quantum", title: `${what} uses ${k.type === "rsa" ? `${k.bits}-bit RSA` : k.type === "ec" ? `ECDSA ${CURVE_NAME[k.curve ?? ""] ?? k.curve ?? ""}`.trim() : "Ed25519"}`, algorithm: k.type === "rsa" ? "RSA signature" : k.type === "ec" ? "ECDSA" : "Ed25519", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: k.bits, fix: "Plan to move to ML-DSA certificates once your certificate authority offers them. Short-lived certificates make the switch easy.", internetFacing };
  return null;
}

// ---------- Transfer Family ----------

const SSH_WEAK = /sha1$|-sha1-|^diffie-hellman-group1-|md5|-cbc$|3des|arcfour/i;

export function transferServer(server: any, policy: any, target: string): { findings: F[]; strength?: S } {
  const out: F[] = [];
  const protocols = list<string>(server?.Protocols).map(String);
  const internetFacing = server?.EndpointType !== "VPC_ENDPOINT";
  const name = String(server?.SecurityPolicyName ?? "");
  if (protocols.includes("FTP")) out.push(plainTraffic(target, "File transfer server accepts plain FTP, with no encryption", "Turn off FTP and use SFTP or FTPS.", internetFacing, "high"));
  if (!protocols.length || protocols.includes("SFTP")) {
    const kex = list<string>(policy?.SshKexs).map(String);
    const weak = [...kex, ...list<string>(policy?.SshMacs).map(String), ...list<string>(policy?.SshCiphers).map(String)].filter((a) => SSH_WEAK.test(a));
    if (weak.length) out.push({ target, ruleId: "cloud-ssh-weak", title: `SFTP policy ${name} allows ${weak.slice(0, 2).join(" and ")}${weak.length > 2 ? ` and ${weak.length - 2} more` : ""}`, algorithm: "SSH weak settings", primitive: "protocol", risk: "weak-now", severity: "medium", fix: `Switch the server to ${TRANSFER_PQ_POLICY}, which drops SHA-1 and adds hybrid ML-KEM key exchange.`, internetFacing });
    if (kex.some((k) => /^mlkem/i.test(k))) return { findings: out, strength: { target, algorithm: "Hybrid ML-KEM key exchange", title: `SFTP policy ${name} offers hybrid ML-KEM key exchange` } };
    if (kex.length || name) out.push({ target, ruleId: "cloud-ssh-kex", title: `SFTP policy ${name || "in use"} has no quantum-safe key exchange`, algorithm: "SSH key exchange", primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: `Switch the server to ${TRANSFER_PQ_POLICY} for hybrid ML-KEM key exchange. OpenSSH 9.9 and later, PuTTY and JSch support it, and older clients still connect.`, internetFacing });
  }
  return { findings: out };
}

// ---------- S3 ----------

/** Does a bucket policy refuse requests that don't use TLS? */
export function requiresTls(policyJson: unknown): boolean {
  let p: any = policyJson;
  if (typeof p === "string") {
    try {
      p = JSON.parse(p);
    } catch {
      return false;
    }
  }
  return list<any>(Array.isArray(p?.Statement) ? p.Statement : [p?.Statement]).some((s) => {
    if (String(s?.Effect) !== "Deny") return false;
    const c = s?.Condition ?? {};
    const secure = c.Bool?.["aws:SecureTransport"];
    const tlsVersion = c.NumericLessThan?.["s3:TlsVersion"];
    return String(secure).toLowerCase() === "false" || [secure].flat().map(String).includes("false") || tlsVersion !== undefined;
  });
}

const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const NAME = /^[A-Za-z0-9._-]{1,255}$/;
const SERVER_ID = /^s-[0-9a-f]{17}$/;

/** Region by region. Each part is skipped quietly when the service isn't offered there. */
export async function awsRegional(ctx: AwsCtx, where: string, region: string): Promise<string[]> {
  const { svc, push, inv, now } = ctx;
  const r = ["--region", region];
  const counted: string[] = [];

  // API Gateway REST APIs: custom domains, and the default endpoint of each API where its policy is reported.
  const domains = await svc("API Gateway", where, ["apigateway", "get-domain-names", ...r], "list API custom domains and their TLS policies");
  let apis = 0;
  for (const d of list<any>(domains?.items)) {
    apis++;
    const types = list<string>(d?.endpointConfiguration?.types);
    const res = apigwFindings(String(d?.securityPolicy ?? "TLS_1_2"), `${where} API domain ${String(d?.domainName ?? "")}`, !types.includes("PRIVATE"), "API custom domain");
    for (const f of res.findings) push(f);
    push(undefined, res.strength);
  }
  const rest = await svc("API Gateway", where, ["apigateway", "get-rest-apis", ...r], "list REST APIs and their TLS policies");
  for (const a of list<any>(rest?.items)) {
    if (!a?.securityPolicy || a?.disableExecuteApiEndpoint === true) continue;
    apis++;
    const types = list<string>(a?.endpointConfiguration?.types);
    const res = apigwFindings(String(a.securityPolicy), `${where} REST API ${String(a?.name ?? a?.id ?? "")}`, !types.includes("PRIVATE"), "REST API");
    for (const f of res.findings) push(f);
    push(undefined, res.strength);
  }
  if (apis) counted.push(`${apis} API endpoint${apis === 1 ? "" : "s"}`);

  // OpenSearch domains, five per describe call.
  const os = await svc("OpenSearch", where, ["opensearch", "list-domain-names", ...r], "list search domains");
  const osNames = list<any>(os?.DomainNames).map((d) => String(d?.DomainName ?? "")).filter((n) => /^[a-z][a-z0-9-]{2,27}$/.test(n));
  for (let i = 0; i < osNames.length; i += 5) {
    const d = await svc("OpenSearch", where, ["opensearch", "describe-domains", "--domain-names", ...osNames.slice(i, i + 5), ...r], "read the search domains' encryption settings");
    for (const s of list<any>(d?.DomainStatusList)) for (const f of openSearch(s, `${where} search domain ${String(s?.DomainName ?? "")}`)) push(f);
  }
  if (osNames.length) counted.push(`${osNames.length} search domain${osNames.length === 1 ? "" : "s"}`);

  // ElastiCache: replication groups, then clusters that aren't part of one.
  const rgs = await svc("ElastiCache", where, ["elasticache", "describe-replication-groups", ...r], "read cache encryption settings");
  let caches = 0;
  for (const g of list<any>(rgs?.ReplicationGroups)) {
    caches++;
    for (const f of cache(g, `${where} cache ${String(g?.ReplicationGroupId ?? "")}`, true)) push(f);
  }
  const ccs = await svc("ElastiCache", where, ["elasticache", "describe-cache-clusters", ...r], "read cache encryption settings");
  for (const c of list<any>(ccs?.CacheClusters)) {
    if (c?.ReplicationGroupId) continue;
    caches++;
    for (const f of cache(c, `${where} cache ${String(c?.CacheClusterId ?? "")}`, false)) push(f);
  }
  if (caches) counted.push(`${caches} cache${caches === 1 ? "" : "s"}`);

  // RDS, Aurora, DocumentDB and Neptune.
  const dbs = await svc("RDS", where, ["rds", "describe-db-instances", ...r], "read database certificates and encryption");
  let dbCount = 0;
  for (const d of list<any>(dbs?.DBInstances)) {
    dbCount++;
    const target = `${where} database ${String(d?.DBInstanceIdentifier ?? "")}`;
    const res = rdsInstance(d, target, now);
    for (const f of res.findings) push(f);
    if (res.inventory) inv(res.inventory, target);
  }
  const clusters = await svc("RDS", where, ["rds", "describe-db-clusters", ...r], "read database cluster encryption");
  for (const c of list<any>(clusters?.DBClusters)) if (c?.StorageEncrypted === false) push(atRestOff(`${where} database cluster ${String(c?.DBClusterIdentifier ?? "")}`, "Database cluster storage is not encrypted", "Take a snapshot, copy it with encryption turned on, and restore from the encrypted copy."));
  const rs = await svc("Redshift", where, ["redshift", "describe-clusters", ...r], "read data warehouse encryption");
  for (const c of list<any>(rs?.Clusters)) {
    dbCount++;
    if (c?.Encrypted === false) push(atRestOff(`${where} data warehouse ${String(c?.ClusterIdentifier ?? "")}`, "Data warehouse is not encrypted", "Turn on encryption for the cluster. Redshift can encrypt an existing cluster in place."));
  }
  if (dbCount) counted.push(`${dbCount} database${dbCount === 1 ? "" : "s"}`);

  // EFS file systems.
  const efs = await svc("EFS", where, ["efs", "describe-file-systems", ...r], "read file system encryption");
  for (const fs of list<any>(efs?.FileSystems)) if (fs?.Encrypted === false) push(atRestOff(`${where} file system ${String(fs?.Name || fs?.FileSystemId || "")}`, "File system is not encrypted", "Create an encrypted file system and copy the data across with DataSync."));

  // MSK (Kafka) clusters.
  const msk = await svc("MSK", where, ["kafka", "list-clusters-v2", ...r], "read Kafka cluster encryption");
  for (const c of list<any>(msk?.ClusterInfoList)) {
    const t = c?.Provisioned?.EncryptionInfo?.EncryptionInTransit;
    if (!t) continue;
    const target = `${where} Kafka cluster ${String(c?.ClusterName ?? "")}`;
    if (t.ClientBroker === "PLAINTEXT" || t.ClientBroker === "TLS_PLAINTEXT") push(plainTraffic(target, t.ClientBroker === "PLAINTEXT" ? "Kafka cluster accepts only unencrypted client connections" : "Kafka cluster accepts unencrypted client connections alongside TLS", "Set client-broker encryption to TLS only once every client uses it.", false));
    if (t.InCluster === false) push(plainTraffic(target, "Kafka brokers talk to each other without encryption", "Turn on encryption within the cluster (needs a new cluster).", false, "low"));
  }

  // EC2: default disk encryption, and the SSH key pairs people log in with.
  const ebs = await svc("EC2", where, ["ec2", "get-ebs-encryption-by-default", ...r], "read whether new disks are encrypted by default");
  if (ebs && ebs.EbsEncryptionByDefault === false) push(atRestOff(`${where} EC2`, "New disks in this region aren't encrypted by default", "Turn on EBS encryption by default for the region (EC2 settings, Data protection and security). It applies to new disks and costs nothing extra.", "low"));
  const kp = await svc("EC2", where, ["ec2", "describe-key-pairs", ...r], "list SSH key pair types");
  const pairs = list<any>(kp?.KeyPairs);
  for (const p of pairs) {
    const t = String(p?.KeyType ?? "rsa");
    inv(t === "ed25519" ? { algorithm: "Ed25519", family: "EdDSA", primitive: "signature", functions: ["sign", "verify"], note: "EC2 SSH key pair" } : { algorithm: "RSA", family: "RSA", primitive: "signature", functions: ["sign", "verify"], note: "EC2 SSH key pair" }, `${where} EC2 key pair ${String(p?.KeyName ?? "")}`);
  }
  if (pairs.length) counted.push(`${pairs.length} SSH key pair${pairs.length === 1 ? "" : "s"}`);

  // Private CA.
  const pca = await svc("Private CA", where, ["acm-pca", "list-certificate-authorities", ...r], "list private certificate authorities and their key types");
  for (const c of list<any>(pca?.CertificateAuthorities)) {
    const cn = String(c?.CertificateAuthorityConfiguration?.Subject?.CommonName ?? String(c?.Arn ?? "").split("/").pop() ?? "");
    const target = `${where} private CA ${cn}`;
    const res = privateCa(c, target);
    push(res.finding, res.strength);
    if (res.inventory) inv(res.inventory, target);
  }

  // Transfer Family servers, with each security policy read once.
  const tf = await svc("Transfer Family", where, ["transfer", "list-servers", ...r], "list file transfer servers");
  const ids = list<any>(tf?.Servers).map((s) => String(s?.ServerId ?? "")).filter((s) => SERVER_ID.test(s));
  const policies = new Map<string, any>();
  for (const id of ids) {
    const d = await svc("Transfer Family", `${where} file transfer server ${id}`, ["transfer", "describe-server", "--server-id", id, ...r], "read the server's protocols and security policy", true);
    const server = d?.Server;
    if (!server) continue;
    const pn = String(server.SecurityPolicyName ?? "");
    if (pn && NAME.test(pn) && !policies.has(pn)) {
      const p = await svc("Transfer Family", where, ["transfer", "describe-security-policy", "--security-policy-name", pn, ...r], "read the security policy's algorithms");
      policies.set(pn, p?.SecurityPolicy ?? null);
    }
    const res = transferServer(server, policies.get(pn), `${where} file transfer server ${id}`);
    for (const f of res.findings) push(f);
    push(undefined, res.strength);
  }
  if (ids.length) counted.push(`${ids.length} file transfer server${ids.length === 1 ? "" : "s"}`);
  return counted;
}

/** Account-wide: uploaded IAM server certificates and S3 bucket TLS rules. */
/** An account with a console password counts as unused after this many days. */
const UNUSED_DAYS = 181;
const USER = /^[\w+=,.@-]{1,64}$/;

/** Who can sign in to the account with a password, and whether a second step is asked. Names and dates only. */
export async function awsSignIn(ctx: AwsCtx, tag: string, most = 300): Promise<string[]> {
  const { svc, push, now } = ctx;
  const at = { algorithm: "Risky sign-in setting", primitive: "setting" as const, risk: "exposed" as const, internetFacing: true, audit: true as const };
  const sum = (await svc("IAM sign-in", `${tag} IAM`, ["iam", "get-account-summary"], "read whether the root account has a second step"))?.SummaryMap;
  if (sum) {
    if (Number(sum.AccountMFAEnabled) === 0) push({ ...at, ruleId: "cloud-root-no-mfa", target: `${tag} root account`, severity: "critical", title: "The AWS root account signs in with only a password", fix: "Sign in as root and add a passkey, a security key or an authenticator app under Security credentials. Root can do everything, close the account included, and no policy can limit it." });
    if (Number(sum.AccountAccessKeysPresent) > 0) push({ ...at, algorithm: "Administrator account to check", ruleId: "cloud-root-key", target: `${tag} root account`, severity: "high", title: "The AWS root account has access keys", fix: "Delete them under Security credentials, and give programs a role of their own. Whoever finds a root key has the whole account, with no second step." });
  }
  const users = list<any>((await svc("IAM sign-in", `${tag} IAM`, ["iam", "list-users"], "list the people and programs with an account"))?.Users).filter((u) => USER.test(String(u?.UserName ?? "")));
  const checked = users.slice(0, most);
  const bare: string[] = [];
  const old: string[] = [];
  let people = 0;
  await pool(checked, 4, async (u) => {
    const name = String(u.UserName);
    const p = await svc("IAM sign-in", `${tag} IAM user ${name}`, ["iam", "get-login-profile", "--user-name", name], "read whether this account has a console password (never the password)", true, /NoSuchEntity|cannot be found/i);
    if (!p?.LoginProfile) return;
    people++;
    const m = await svc("IAM sign-in", `${tag} IAM user ${name}`, ["iam", "list-mfa-devices", "--user-name", name], "read whether this account has a second step", true);
    if (m && !list(m.MFADevices).length) bare.push(name);
    const last = Date.parse(String(u.PasswordLastUsed ?? u.CreateDate ?? ""));
    if (now.getTime() - last >= UNUSED_DAYS * 86_400_000) old.push(name);
  });
  for (const name of bare.sort()) push({ ...at, ruleId: "cloud-user-no-mfa", target: `${tag} IAM user ${name}`, severity: "high", title: "People sign in to AWS with only a password", fix: "Add a second step for each of them under IAM > Users > Security credentials, and a policy that denies everything until one is set. Better still, move people to IAM Identity Center and delete these accounts." });
  for (const name of old.sort()) push({ ...at, algorithm: "Administrator account to check", ruleId: "cloud-user-unused", target: `${tag} IAM user ${name}`, severity: "medium", title: "AWS accounts with a password that nobody has used in six months", fix: "Ask who it belongs to, then turn its console access off under IAM > Users > Security credentials, and delete it a month later." });
  return users.length ? [`${people} of ${checked.length} accounts with a console password${users.length > most ? ` (the first ${most} of ${users.length})` : ""}`] : [];
}

/**
 * Asks the account whether AWS keys found in the code are its own, and what their owner may do. The key's id goes only
 * to the AWS account that is being checked. Its secret half is never used, so nothing signs in with it.
 */
export async function awsLeakedKeys(ctx: AwsCtx, tag: string, keys: { id: string; target: string }[]): Promise<{ target: string; owner: string; admin: boolean }[]> {
  const { svc, push } = ctx;
  const out: { target: string; owner: string; admin: boolean }[] = [];
  const all = (d: any) => list<any>(d?.AttachedPolicies).some((p) => /:iam::aws:policy\/AdministratorAccess$/.test(String(p?.PolicyArn ?? "")));
  for (const k of keys.slice(0, 20)) {
    if (!/^AKIA[0-9A-Z]{16}$/.test(k.id)) continue;
    const used = await svc("IAM keys", `${tag} key in ${k.target}`, ["iam", "get-access-key-last-used", "--access-key-id", k.id], "ask whose key this is", true, /NoSuchEntity|AccessDenied|cannot be found|not authorized/i);
    const name = String(used?.UserName ?? "");
    if (!USER.test(name)) continue; // another account's key, or a deleted one
    const owner = `${tag} IAM user ${name}`;
    const mine = list<any>((await svc("IAM keys", owner, ["iam", "list-access-keys", "--user-name", name], "read whether the key is switched on", true))?.AccessKeyMetadata).find((x) => x?.AccessKeyId === k.id);
    if (mine?.Status !== "Active") continue;
    let admin = all(await svc("IAM keys", owner, ["iam", "list-attached-user-policies", "--user-name", name], "read whether this account is an administrator", true));
    if (!admin) for (const g of list<any>((await svc("IAM keys", owner, ["iam", "list-groups-for-user", "--user-name", name], "read which groups this account is in", true))?.Groups).slice(0, 10)) {
      const group = String(g?.GroupName ?? "");
      if (USER.test(group) && all(await svc("IAM keys", `${tag} IAM group ${group}`, ["iam", "list-attached-group-policies", "--group-name", group], "read whether this group is for administrators", true))) admin = true;
      if (admin) break;
    }
    out.push({ target: k.target, owner, admin });
    push({ algorithm: "Leaked key that works", primitive: "setting", risk: "exposed", internetFacing: true, audit: true, ruleId: "cloud-leaked-key", severity: "critical", target: `${owner}, by the key in ${k.target}`, title: `A working AWS key is in your code${admin ? ", and it may do everything in the account" : ""}`, fix: "Switch it off now under IAM > Users > Security credentials, see what stops working, then delete it. Give the program a role instead. Search CloudTrail for what the key did since it went into the code." });
  }
  return out;
}

export async function awsGlobal(ctx: AwsCtx, tag: string, buckets = 100): Promise<string[]> {
  const { svc, push, now } = ctx;
  const counted: string[] = [];
  const certs = await svc("IAM certificates", `${tag} IAM`, ["iam", "list-server-certificates"], "list uploaded server certificates");
  const meta = list<any>(certs?.ServerCertificateMetadataList).filter((m) => NAME.test(String(m?.ServerCertificateName ?? "")));
  await pool(meta, 2, async (m) => {
    const name = String(m.ServerCertificateName);
    const target = `${tag} IAM server certificate ${name}`;
    const d = await svc("IAM certificates", target, ["iam", "get-server-certificate", "--server-certificate-name", name], "read the certificate's key type (the public certificate only)", true);
    const pem = String(d?.ServerCertificate?.CertificateBody ?? "");
    const f = pem ? certFromPem(pem, target, now, true, "Uploaded server certificate") : Date.parse(String(m.Expiration ?? "")) < now.getTime() ? certFromPem("", target, now, true) : null;
    if (f) push(f);
  });
  if (meta.length) counted.push(`${meta.length} uploaded certificate${meta.length === 1 ? "" : "s"}`);

  const b = await svc("S3", `${tag} S3`, ["s3api", "list-buckets"], "list storage buckets");
  const names = list<any>(b?.Buckets).map((x) => String(x?.Name ?? "")).filter((n) => BUCKET.test(n) && SAFE_ARG.test(n));
  const open: string[] = [];
  const checked = names.slice(0, buckets);
  await pool(checked, 4, async (name) => {
    const p = await svc("S3", `${tag} S3 bucket ${name}`, ["s3api", "get-bucket-policy", "--bucket", name], "read whether the bucket requires TLS", true, /NoSuchBucketPolicy|bucket policy does not exist/i);
    if (p === null) return;
    if (p.absent || !requiresTls(p?.Policy)) open.push(name);
  });
  if (open.length) {
    open.sort();
    const shown = open.slice(0, 3).join(", ");
    push(plainTraffic(`${tag} S3`, `${open.length === checked.length ? (open.length === 1 ? "The bucket accepts" : `All ${open.length} buckets accept`) : `${open.length} of ${checked.length} buckets accept`} requests without TLS: ${shown}${open.length > 3 ? ` and ${open.length - 3} more` : ""}`, "Add a bucket policy statement that denies requests where aws:SecureTransport is false. AWS's own clients already use TLS, so this only stops plain-HTTP requests.", false, "low"));
  }
  counted.push(...(await awsSignIn(ctx, tag)));
  if (names.length) counted.push(`${Math.min(names.length, buckets)} bucket${names.length === 1 ? "" : "s"}${names.length > buckets ? ` of ${names.length}` : ""}`);
  return counted;
}

export { KEX_FIX, SIG_FIX };
