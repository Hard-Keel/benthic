// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// AWS: KMS keys, ACM certificates, load balancer TLS policies and CloudFront distributions here,
// and the rest of the services in cloud-aws-services.ts.
// Read-only: list, describe and get calls through the AWS CLI, with the profile and sign-in it already has.

import type { ActivityLog } from "./map-activity.ts";
import type { InventoryItem } from "./inventory.ts";
import type { MapFinding, MapStrength } from "./map-types.ts";
import { ALGORITHMS } from "./rules.ts";
import { awsGlobal, awsLeakedKeys, awsRegional, oldTls, plainTraffic, type AwsCtx } from "./cloud-aws-services.ts";
import { CERT_FIX, emptyCloud, failure, KEX_FIX, PKE_FIX, pool, PROFILE, REGION, SAFE_ARG, SIG_FIX, type CloudCall, type CloudResult, type CloudScope, type ProviderOptions } from "./cloud-common.ts";

/** The recommended post-quantum policy for Application and Network Load Balancers (hybrid ML-KEM, TLS 1.2 and 1.3). */
export const ELB_PQ_POLICY = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09";
const OLD_TLS = new Set(["SSLv3", "TLSv1", "TLSv1.1"]);
const PROTOCOL_WORD: Record<string, string> = { SSLv3: "SSL 3.0", TLSv1: "TLS 1.0", "TLSv1.1": "TLS 1.1" };
const WEAK_CIPHER = /DES-CBC3|3DES|RC4|NULL|EXPORT|(^|-)DES-CBC-|ADH|anon/i;
const CF_OLD = new Set(["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"]);
const EC_BITS: Record<string, number> = { prime256v1: 256, secp384r1: 384, secp521r1: 521, P256: 256, P384: 384, P521: 521, SECG_P256K1: 256 };
const ACM_KEY_TYPES = "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1";

type Call = (args: string[]) => Promise<CloudCall>;

/** What svc returns when the call said the thing simply isn't there, like a bucket with no policy. */
export const ABSENT = Object.freeze({ absent: true });

const list = <T = any>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);

/** One KMS key, from describe-key's KeyMetadata. */
export function kmsKey(meta: any, target: string): { finding?: Omit<MapFinding, "area">; strength?: Omit<MapStrength, "area">; inventory?: Omit<InventoryItem, "file" | "line"> } {
  const spec = String(meta?.KeySpec ?? meta?.CustomerMasterKeySpec ?? "");
  const usage = String(meta?.KeyUsage ?? "");
  const off = meta?.KeyState && meta.KeyState !== "Enabled" ? ` (${String(meta.KeyState).toLowerCase()})` : "";
  if (spec === "SYMMETRIC_DEFAULT" || spec === "") return { inventory: { algorithm: "AES-256-GCM", family: "AES", primitive: "ae", functions: ["encrypt", "decrypt"], keySize: 256, mode: "gcm", nistQuantumLevel: 5, note: "AWS KMS symmetric key" } };
  const hmac = spec.match(/^HMAC_(224|256|384|512)$/);
  if (hmac) return { inventory: { algorithm: `HMAC-SHA${hmac[1]}`, family: "HMAC", primitive: "mac", functions: ["tag"], note: "AWS KMS HMAC key" } };
  const mldsa = spec.match(/^ML_DSA_(44|65|87)$/);
  if (mldsa) return { strength: { target, algorithm: "ML-DSA", title: `KMS signing key uses ML-DSA-${mldsa[1]}` }, inventory: { algorithm: `ML-DSA-${mldsa[1]}`, family: "ML-DSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: { "44": 2, "65": 3, "87": 5 }[mldsa[1] as "44"] } };
  const rsa = spec.match(/^RSA_(\d{4})$/);
  const sign = usage === "SIGN_VERIFY";
  if (rsa) {
    const bits = Number(rsa[1]);
    if (sign) return { finding: { target, ruleId: "cloud-kms-rsa-sign", title: `KMS signing key uses RSA-${bits}${off}`, algorithm: "RSA signature", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: SIG_FIX, internetFacing: false, longLived: true, keySize: bits } };
    return { finding: { target, ruleId: "cloud-kms-rsa-encrypt", title: `KMS encryption key uses RSA-${bits}${off}`, algorithm: "RSA encryption", primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", fix: PKE_FIX, internetFacing: false, keySize: bits } };
  }
  if (/^ECC_|^SM2$/.test(spec)) {
    const curve = spec.replace(/^ECC_(NIST_)?/, "");
    const label = spec === "SM2" ? "SM2" : curve === "EDWARDS25519" ? "Ed25519" : curve.replace("SECG_", "");
    if (usage === "KEY_AGREEMENT") return { finding: { target, ruleId: "cloud-kms-ecdh", title: `KMS key agreement key uses ${label}${off}`, algorithm: "ECDH", primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: KEX_FIX, internetFacing: false, keySize: EC_BITS[curve] } };
    const alg = label === "Ed25519" ? "Ed25519" : "ECDSA";
    if (sign) return { finding: { target, ruleId: "cloud-kms-ec-sign", title: `KMS signing key uses ${label}${off}`, algorithm: alg, primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: SIG_FIX, internetFacing: false, longLived: true, keySize: EC_BITS[curve] } };
    return { finding: { target, ruleId: "cloud-kms-ec-encrypt", title: `KMS encryption key uses ${label}${off}`, algorithm: "EC", primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", fix: PKE_FIX, internetFacing: false, keySize: EC_BITS[curve] } };
  }
  return {};
}

/** One ACM certificate, from list-certificates' summary. */
export function acmCert(c: any, target: string): { finding?: Omit<MapFinding, "area">; strength?: Omit<MapStrength, "area"> } {
  const status = String(c?.Status ?? "");
  const inUse = c?.InUse === true;
  const internetFacing = inUse && c?.Type !== "PRIVATE";
  if (status === "EXPIRED") {
    if (!inUse) return {};
    return { finding: { target, ruleId: "cloud-cert-expired", title: "Certificate in use has expired", algorithm: "Expired certificate", primitive: "protocol", risk: "weak-now", severity: "high", fix: "Renew or replace the certificate. Clients refuse expired ones.", internetFacing } };
  }
  if (status !== "ISSUED") return {};
  const alg = String(c?.KeyAlgorithm ?? "");
  const note = inUse ? "" : " (not in use)";
  if (/ML[-_]?DSA/i.test(alg)) return { strength: { target, algorithm: "ML-DSA", title: "Certificate uses ML-DSA" } };
  const rsa = alg.match(/^RSA[-_](\d{4})$/);
  if (rsa) {
    const bits = Number(rsa[1]);
    if (bits < 2048) return { finding: { target, ruleId: "cloud-cert-small-rsa", title: `Certificate uses a ${bits}-bit RSA key${note}`, algorithm: "RSA", primitive: "signature", risk: "weak-now", severity: "high", keySize: bits, fix: "Reissue with an ECDSA P-384 key, or RSA of at least 3072 bits.", internetFacing } };
    return { finding: { target, ruleId: "cloud-cert-quantum", title: `Certificate uses ${bits}-bit RSA${note}`, algorithm: "RSA signature", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: bits, fix: CERT_FIX, internetFacing } };
  }
  const ec = alg.match(/^EC[-_](\w+)$/);
  if (ec) return { finding: { target, ruleId: "cloud-cert-quantum", title: `Certificate uses ECDSA ${ec[1]}${note}`, algorithm: "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: EC_BITS[ec[1]], fix: CERT_FIX, internetFacing } };
  return {};
}

/** A TLS policy's settings: protocols, ciphers, and whether it offers hybrid ML-KEM key exchange. */
export interface TlsPolicy {
  name: string;
  protocols: string[];
  ciphers: string[];
  pq: boolean;
}

export function policyFindings(p: TlsPolicy, target: string, internetFacing: boolean, kind: "alb" | "classic"): { findings: Omit<MapFinding, "area">[]; strength?: Omit<MapStrength, "area"> } {
  const out: Omit<MapFinding, "area">[] = [];
  const switchTo = kind === "classic" ? "Move to an Application or Network Load Balancer with" : "Switch the listener to";
  const old = p.protocols.filter((x) => OLD_TLS.has(x));
  if (old.length) {
    const a = ALGORITHMS["TLS 1.0/1.1"];
    out.push({ target, ruleId: "cloud-tls-old", title: `TLS policy ${p.name} accepts ${old.map((x) => PROTOCOL_WORD[x]).join(" and ")}`, algorithm: "TLS 1.0/1.1", primitive: a.primitive, risk: a.risk, severity: a.severity, fix: `${switchTo} ${ELB_PQ_POLICY}, which allows only TLS 1.2 and 1.3.`, internetFacing });
  }
  const weak = p.ciphers.filter((c) => WEAK_CIPHER.test(c));
  if (weak.length) out.push({ target, ruleId: "cloud-tls-weak-cipher", title: `TLS policy ${p.name} allows ${weak.slice(0, 2).join(" and ")}${weak.length > 2 ? ` and ${weak.length - 2} more weak ciphers` : ""}`, algorithm: "Weak TLS ciphers", primitive: "protocol", risk: "weak-now", severity: "high", fix: `${switchTo} ${ELB_PQ_POLICY}, which allows only AES-GCM cipher suites.`, internetFacing });
  if (p.pq) return { findings: out, strength: { target, algorithm: "Hybrid ML-KEM key exchange", title: `TLS policy ${p.name} offers hybrid ML-KEM key exchange` } };
  out.push({
    target,
    ruleId: "cloud-tls-kex",
    title: `TLS policy ${p.name} has no quantum-safe key exchange`,
    algorithm: "TLS key exchange",
    primitive: "key-agreement",
    risk: "quantum-vulnerable",
    severity: "high",
    fix: kind === "classic" ? `Classic Load Balancers have no quantum-safe option. Move to an Application or Network Load Balancer with ${ELB_PQ_POLICY}.` : `Switch the listener to ${ELB_PQ_POLICY} for hybrid ML-KEM key exchange. It costs nothing extra and still serves older clients.`,
    internetFacing,
  });
  return { findings: out };
}

/** A predefined ELBv2 policy from describe-ssl-policies, or what its name says when AWS didn't list it. */
export function elbv2Policy(name: string, listed: Map<string, any>): TlsPolicy {
  const p = listed.get(name);
  const pq = /-PQ-/i.test(name);
  if (!p) {
    // Not in the list (a newer policy): judge by the name. Policies named TLS13-1-2 or newer allow 1.2 and up.
    const protocols = /TLS13-1-[23]|TLS-1-2|FS-1-2/.test(name) ? ["TLSv1.2"] : /TLS-1-1|FS-1-1/.test(name) ? ["TLSv1.1", "TLSv1.2"] : /TLS13-1-1/.test(name) ? ["TLSv1.1", "TLSv1.2"] : /TLS13-1-0|2016-08|2015-05|TLS-1-0|FS-2018-06/.test(name) ? ["TLSv1", "TLSv1.1", "TLSv1.2"] : [];
    return { name, protocols, ciphers: [], pq };
  }
  return { name, protocols: list<string>(p.SslProtocols), ciphers: list<any>(p.Ciphers).map((c) => String(c?.Name ?? "")), pq };
}

/** A Classic Load Balancer's SSL negotiation policy, from describe-load-balancer-policies. */
export function classicPolicy(desc: any): TlsPolicy | null {
  if (!desc || desc.PolicyTypeName !== "SSLNegotiationPolicyType") return null;
  const attrs = list<any>(desc.PolicyAttributeDescriptions);
  const on = attrs.filter((a) => a?.AttributeValue === "true").map((a) => String(a.AttributeName));
  const ref = attrs.find((a) => a?.AttributeName === "Reference-Security-Policy")?.AttributeValue;
  const protocols = on.filter((a) => a.startsWith("Protocol-")).map((a) => a.slice("Protocol-".length));
  const ciphers = on.filter((a) => !a.startsWith("Protocol-") && a !== "Server-Defined-Cipher-Order");
  return { name: String(ref ?? desc.PolicyName ?? "custom"), protocols, ciphers, pq: false };
}

/** Plain HTTP to viewers or origins, and old TLS to origins, for one CloudFront distribution. */
export function cloudFrontTransport(d: any, target: string): Omit<MapFinding, "area">[] {
  const out: Omit<MapFinding, "area">[] = [];
  const behaviors = [d?.DefaultCacheBehavior, ...list<any>(d?.CacheBehaviors?.Items)].filter(Boolean);
  const plain = behaviors.filter((b) => b?.ViewerProtocolPolicy === "allow-all");
  if (plain.length) out.push(plainTraffic(target, plain.length === behaviors.length ? "Distribution serves viewers over plain HTTP as well as HTTPS" : `Distribution serves plain HTTP on ${plain.length === 1 ? "one path" : `${plain.length} paths`}`, "Set the viewer protocol policy to Redirect HTTP to HTTPS on every behavior.", true));
  for (const origin of list<any>(d?.Origins?.Items)) {
    const c = origin?.CustomOriginConfig;
    if (!c) continue;
    const name = String(origin?.DomainName ?? origin?.Id ?? "");
    if (c.OriginProtocolPolicy === "http-only") {
      out.push(plainTraffic(target, `Distribution fetches from origin ${name} over plain HTTP`, "Set the origin protocol policy to HTTPS only, with a certificate on the origin.", true));
      continue;
    }
    const oldOrigin = list<string>(c.OriginSslProtocols?.Items).filter((x) => x === "SSLv3" || x === "TLSv1" || x === "TLSv1.1");
    if (oldOrigin.length) out.push(oldTls(target, `Distribution allows ${oldOrigin.map((x) => (x === "SSLv3" ? "SSL 3.0" : x === "TLSv1" ? "TLS 1.0" : "TLS 1.1")).join(" and ")} to origin ${name}`, "Allow only TLSv1.2 in the origin's SSL protocols.", false, "low"));
  }
  return out;
}

/** One CloudFront distribution, from list-distributions. */
export function cloudFront(d: any, target: string): { findings: Omit<MapFinding, "area">[]; strength?: Omit<MapStrength, "area"> } {
  const out: Omit<MapFinding, "area">[] = [];
  const vc = d?.ViewerCertificate ?? {};
  const min = String(vc.MinimumProtocolVersion ?? "");
  const a = ALGORITHMS["TLS 1.0/1.1"];
  if (vc.CloudFrontDefaultCertificate === true) {
    out.push({ target, ruleId: "cloud-tls-old", title: "Uses the default cloudfront.net certificate, which accepts TLS 1.0 and 1.1", algorithm: "TLS 1.0/1.1", primitive: a.primitive, risk: a.risk, severity: "medium", fix: "Serve it on your own domain with an ACM certificate and the TLSv1.2_2021 security policy or newer.", internetFacing: true });
  } else if (CF_OLD.has(min)) {
    out.push({ target, ruleId: "cloud-tls-old", title: `Security policy ${min} accepts ${min === "SSLv3" ? "SSL 3.0 and TLS 1.0" : min.startsWith("TLSv1.1") ? "TLS 1.1" : "TLS 1.0 and 1.1"}`, algorithm: "TLS 1.0/1.1", primitive: a.primitive, risk: a.risk, severity: a.severity, fix: "Change the distribution's security policy to TLSv1.2_2021 or newer.", internetFacing: true });
  }
  out.push(...cloudFrontTransport(d, target));
  // CloudFront has offered hybrid ML-KEM key exchange to viewers on every security policy since September 2025.
  return { findings: out, strength: d?.Enabled === false ? undefined : { target, algorithm: "Hybrid ML-KEM key exchange", title: "CloudFront offers hybrid ML-KEM key exchange to viewers" } };
}

/** Does an HTTP listener send everyone to HTTPS? */
export function redirectsToHttps(l: any): boolean {
  return list<any>(l?.DefaultActions).some((a) => a?.Type === "redirect" && String(a?.RedirectConfig?.Protocol ?? "").toUpperCase() === "HTTPS");
}

const ELB_ARN = /^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:loadbalancer\/[A-Za-z0-9/_.-]+$/;
const KEY_ID = /^[A-Za-z0-9-]{1,128}$|^mrk-[a-f0-9]{32}$/;
const ELB_NAME = /^[A-Za-z0-9-]{1,32}$/;
const POLICY_NAME = /^[A-Za-z0-9._-]{1,128}$/;

export async function runAws(scope: NonNullable<CloudScope["aws"]>, log: ActivityLog, o: ProviderOptions): Promise<CloudResult> {
  const res = emptyCloud();
  const base = scope.profile && PROFILE.test(scope.profile) ? ["--profile", scope.profile] : [];
  const call: Call = (args) => o.runner("aws", [...args, "--output", "json", ...base]);
  const who = scope.profile ? `AWS profile ${scope.profile}` : "AWS";

  log.record("cloud", who, "aws sts get-caller-identity: which account is signed in");
  const id = await call(["sts", "get-caller-identity"]);
  if (!id.ok) {
    failure(res, "aws", who, id, "read the signed-in AWS account");
    return res;
  }
  const account = String(id.data?.Account ?? "unknown");
  const tag = `AWS ${account}`;
  res.notes.push(`AWS account ${account}${scope.profile ? ` (profile ${scope.profile})` : ""}, signed in as ${String(id.data?.Arn ?? "unknown").split(":").pop()}`);

  let regions = (scope.regions ?? []).filter((r) => REGION.test(r));
  if (!regions.length) {
    const conf = await o.runner("aws", ["configure", "get", "region", ...base]);
    const home = conf.ok && typeof conf.data === "string" && REGION.test(conf.data.trim()) ? conf.data.trim() : "us-east-1";
    log.record("cloud", tag, "aws ec2 describe-regions: list the regions turned on for this account");
    const r = await call(["ec2", "describe-regions", "--region", home]);
    if (r.ok) regions = list<any>(r.data?.Regions).map((x) => String(x?.RegionName ?? "")).filter((x) => REGION.test(x));
    if (!regions.length) {
      regions = [...new Set([home, "us-east-1"])];
      res.result.skipped.push({ target: tag, reason: `couldn't list this account's regions, so only ${regions.join(" and ")} ${regions.length === 1 ? "was" : "were"} checked. Use --region to name others` });
    }
  }

  // A service the identity can't read in one region usually can't be read in any. Report it once.
  const denied = new Set<string>();
  // A key's own key policy can refuse one key while allowing the rest, so describe-key failures stay with that key.
  // A service AWS doesn't offer in a region is listed once, with the regions, instead of once per region.
  const unoffered = new Map<string, string[]>();
  const svc: AwsCtx["svc"] = async (service, target, args, what, perItem = false, absent) => {
    if (denied.has(service)) return null;
    log.record("cloud", target, `aws ${args[0]} ${args[1]}: ${what}`);
    const r = await call(args);
    if (r.ok) return r.data ?? {};
    if (absent?.test(r.message)) return ABSENT;
    const region = args.includes("--region") ? args[args.indexOf("--region") + 1] : "";
    if (r.kind === "unsupported" && region && regions.length > 1) {
      unoffered.set(service, [...(unoffered.get(service) ?? []), region]);
      return null;
    }
    if (!perItem && (r.kind === "denied" || r.kind === "signin")) {
      // Regions run side by side, so another region may have reported it while this call ran.
      if (denied.has(service)) return null;
      denied.add(service);
      failure(res, "aws", `${tag} ${service}`, r, what);
    } else failure(res, "aws", target, r, what);
    return null;
  };
  const push = (f?: Omit<MapFinding, "area">, s?: Omit<MapStrength, "area">) => {
    if (f) res.result.findings.push({ area: "cloud", ...f });
    if (s) res.result.strengths.push({ area: "cloud", ...s });
  };

  const sslPolicies = async (region: string) => {
    const d = await svc("load balancer TLS policies", `${tag} ${region}`, ["elbv2", "describe-ssl-policies", "--region", region], "read the TLS policies load balancers can use");
    return new Map<string, any>(list<any>(d?.SslPolicies).map((p) => [String(p?.Name), p]));
  };

  const ctx: AwsCtx = { svc, push, inv: (item, target) => res.inventory.push({ ...item, file: target, line: 0 }), now: o.now };

  await pool(regions, o.concurrency, async (region) => {
    const where = `${tag} ${region}`;
    const counts = { keys: 0, certs: 0, listeners: 0 };

    // KMS keys. Keys whose only aliases are alias/aws/... are AWS-managed and always symmetric.
    const aliases = await svc("KMS", where, ["kms", "list-aliases", "--region", region], "list KMS key names");
    const names = new Map<string, string[]>();
    for (const a of list<any>(aliases?.Aliases)) if (a?.TargetKeyId) names.set(a.TargetKeyId, [...(names.get(a.TargetKeyId) ?? []), String(a.AliasName)]);
    const keys = await svc("KMS", where, ["kms", "list-keys", "--region", region], "list KMS keys");
    const ids = list<any>(keys?.Keys).map((k) => String(k?.KeyId ?? "")).filter((k) => KEY_ID.test(k) && SAFE_ARG.test(k));
    await pool(ids, 2, async (keyId) => {
      const label = names.get(keyId)?.find((n) => !n.startsWith("alias/aws/")) ?? names.get(keyId)?.[0] ?? keyId;
      const target = `${where} KMS key ${label === keyId ? keyId : `${label} (${keyId})`}`;
      counts.keys++;
      if (names.get(keyId)?.every((n) => n.startsWith("alias/aws/"))) {
        res.inventory.push({ ...kmsKey({ KeySpec: "SYMMETRIC_DEFAULT" }, target).inventory!, file: target, line: 0 });
        return;
      }
      const d = await svc("KMS", target, ["kms", "describe-key", "--key-id", keyId, "--region", region], "read the key's type and size", true);
      const meta = d?.KeyMetadata;
      if (!meta || /^Pending/.test(String(meta.KeyState ?? ""))) return;
      const r = kmsKey(meta, target);
      push(r.finding, r.strength);
      if (r.inventory) res.inventory.push({ ...r.inventory, file: target, line: 0 });
    });

    // ACM certificates. By default ACM lists only RSA 1024 and 2048, so ask for every key type.
    const certs = await svc("ACM", where, ["acm", "list-certificates", "--includes", ACM_KEY_TYPES, "--region", region], "list certificates and their key types");
    for (const c of list<any>(certs?.CertificateSummaryList)) {
      counts.certs++;
      const r = acmCert(c, `${where} certificate ${String(c?.DomainName ?? "unnamed")}`);
      push(r.finding, r.strength);
    }

    // Application and Network Load Balancers.
    const lbs = await svc("load balancers", where, ["elbv2", "describe-load-balancers", "--region", region], "list load balancers");
    let policies: Map<string, any> | null = null;
    for (const lb of list<any>(lbs?.LoadBalancers)) {
      const arn = String(lb?.LoadBalancerArn ?? "");
      if (!ELB_ARN.test(arn) || !SAFE_ARG.test(arn)) continue;
      const ls = await svc("load balancers", `${where} load balancer ${lb.LoadBalancerName}`, ["elbv2", "describe-listeners", "--load-balancer-arn", arn, "--region", region], "read the listeners' TLS policies");
      for (const l of list<any>(ls?.Listeners)) {
        if (l?.Protocol === "HTTP") {
          if (lb.Scheme === "internet-facing" && !redirectsToHttps(l)) push(plainTraffic(`${where} load balancer ${lb.LoadBalancerName}:${l.Port}`, `Load balancer serves plain HTTP on port ${l.Port}`, "Make the HTTP listener redirect to HTTPS, or remove it.", true));
          continue;
        }
        if (!l?.SslPolicy || !/^(HTTPS|TLS)$/.test(String(l.Protocol))) continue;
        counts.listeners++;
        policies ??= await sslPolicies(region);
        const r = policyFindings(elbv2Policy(String(l.SslPolicy), policies), `${where} load balancer ${lb.LoadBalancerName}:${l.Port}`, lb.Scheme === "internet-facing", "alb");
        for (const f of r.findings) push(f);
        push(undefined, r.strength);
      }
    }

    // Classic Load Balancers.
    const classic = await svc("classic load balancers", where, ["elb", "describe-load-balancers", "--region", region], "list Classic Load Balancers");
    for (const lb of list<any>(classic?.LoadBalancerDescriptions)) {
      const name = String(lb?.LoadBalancerName ?? "");
      if (!ELB_NAME.test(name)) continue;
      for (const ld of list<any>(lb.ListenerDescriptions)) {
        const l = ld?.Listener;
        if (/^HTTP$/i.test(String(l?.Protocol ?? ""))) {
          if (lb.Scheme !== "internal") push(plainTraffic(`${where} classic load balancer ${name}:${l.LoadBalancerPort}`, `Classic Load Balancer serves plain HTTP on port ${l.LoadBalancerPort}`, "Serve HTTPS only. Classic Load Balancers can't redirect, so move to an Application Load Balancer with an HTTP-to-HTTPS redirect if you need port 80.", true));
          continue;
        }
        if (!/^(HTTPS|SSL)$/i.test(String(l?.Protocol ?? ""))) continue;
        counts.listeners++;
        const target = `${where} classic load balancer ${name}:${l.LoadBalancerPort}`;
        const pn = list<string>(ld.PolicyNames).filter((p) => POLICY_NAME.test(p));
        let policy: TlsPolicy | null = null;
        if (pn.length) {
          const d = await svc("classic load balancers", target, ["elb", "describe-load-balancer-policies", "--load-balancer-name", name, "--policy-names", ...pn, "--region", region], "read the listener's TLS settings");
          for (const p of list<any>(d?.PolicyDescriptions)) policy ??= classicPolicy(p);
        }
        // With no policy set, a Classic Load Balancer uses its old default, which accepts TLS 1.0 and 1.1.
        const r = policyFindings(policy ?? { name: "the default policy", protocols: ["TLSv1", "TLSv1.1", "TLSv1.2"], ciphers: [], pq: false }, target, lb.Scheme !== "internal", "classic");
        for (const f of r.findings) push(f);
      }
    }
    const more = await awsRegional(ctx, where, region);
    res.result.checked.push(`${where}: ${[`${counts.keys} KMS key${counts.keys === 1 ? "" : "s"}`, `${counts.certs} certificate${counts.certs === 1 ? "" : "s"}`, `${counts.listeners} TLS listener${counts.listeners === 1 ? "" : "s"}`, ...more].join(", ")}`);
  });

  // CloudFront is global: one call.
  const cf = await svc("CloudFront", `${tag} CloudFront`, ["cloudfront", "list-distributions"], "list CloudFront distributions and their TLS settings");
  if (cf) {
    const items = list<any>(cf?.DistributionList?.Items);
    for (const d of items) {
      const name = list<string>(d?.Aliases?.Items)[0] ?? String(d?.DomainName ?? "");
      const r = cloudFront(d, `${tag} CloudFront ${String(d?.Id ?? "")} (${name})`);
      for (const f of r.findings) push(f);
      push(undefined, r.strength);
    }
    res.result.checked.push(`${tag} CloudFront: ${items.length} distribution${items.length === 1 ? "" : "s"}`);
  }
  const known = await awsLeakedKeys(ctx, tag, o.leakedKeys ?? []);
  if (known.length) res.result.clues = { cloudKeys: known };
  const global = await awsGlobal(ctx, tag);
  if (global.length) res.result.checked.push(`${tag} account-wide: ${global.join(", ")}`);
  for (const [service, where] of unoffered) res.result.skipped.push({ target: `${tag} ${service}`, reason: `not offered in ${where.length === 1 ? where[0] : `${where.length} regions (${where.sort().join(", ")})`}` });
  return res;
}
