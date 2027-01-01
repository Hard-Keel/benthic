// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Oracle Cloud beyond Vault: Certificates service certificates and certificate authorities, load
// balancer TLS settings and certificates, and compute in-transit encryption. Every call lists settings.

import type { MapFinding } from "./map-types.ts";
import { certFromPem, oldTls, plainTraffic } from "./cloud-aws-services.ts";
import { CERT_FIX } from "./cloud-common.ts";

type F = Omit<MapFinding, "area">;

const rows = <T = any>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : Array.isArray((v as any)?.data) ? ((v as any).data as T[]) : []);
const field = (o: any, kebab: string): any => (o == null ? undefined : o[kebab] ?? o[kebab.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase())]);
const entries = (v: unknown): any[] => (v && typeof v === "object" && !Array.isArray(v) ? Object.values(v as Record<string, unknown>) : rows(v));
const NAME = /^[A-Za-z0-9 ._-]{1,100}$/;
const label = (v: unknown, fallback: string) => (NAME.test(String(v ?? "")) ? String(v) : fallback);

const DAY = 86_400_000;
const EXPIRING_DAYS = 60;
const WEAK_CIPHER = /3DES|DES-CBC|RC4|NULL|EXPORT|IDEA|MD5|anon/i;
/** Oracle's predefined suites that carry deprecated ciphers. Oracle says the wider-compatible suite can't be used with TLS 1.3 for that reason. */
const DEPRECATED_SUITES: Record<string, string> = {
  "oci-wider-compatible-ssl-cipher-suite-v1": "Oracle's wider-compatible cipher suite",
  "oci-legacy-ssl-cipher-suite-v0": "Oracle's legacy cipher suite",
};
const SUITE_FIX = "Switch the listener to oci-modern-ssl-cipher-suite-v1, or oci-tls-13-recommended-ssl-cipher-suite-v1 if every client speaks TLS 1.3.";
const TLS_FIX = "Edit the listener's SSL settings to allow only TLSv1.2 and TLSv1.3.";

export interface OciCtx {
  /** One read-only call for a service, in this region. Returns null when it failed (the failure is already reported). */
  call: (service: string, target: string, args: string[], what: string) => Promise<any | null>;
  push: (f?: F) => void;
  now: Date;
}

/** RSA2048, RSA4096, ECDSA_P256, ECDSA_P384 and the like. */
function keyAlgorithm(v: unknown): { label: string; algorithm: string; bits?: number } | undefined {
  const s = String(v ?? "").toUpperCase();
  const rsa = s.match(/^RSA_?(\d{4})$/);
  if (rsa) return { label: `${rsa[1]}-bit RSA`, algorithm: "RSA signature", bits: Number(rsa[1]) };
  const ec = s.match(/^ECDSA_?P(256|384|521)$/);
  if (ec) return { label: `ECDSA P-${ec[1]}`, algorithm: "ECDSA", bits: Number(ec[1]) };
  return undefined;
}

function notAfter(o: any): number {
  const v = field(o, "current-version-summary") ?? field(o, "current-version") ?? {};
  return Date.parse(String(field(field(v, "validity") ?? {}, "time-of-validity-not-after") ?? ""));
}

/** One certificate from `oci certs-mgmt certificate list`. */
export function ociCertificate(c: any, target: string, now: Date): F | null {
  if (field(c, "lifecycle-state") && field(c, "lifecycle-state") !== "ACTIVE") return null;
  const end = notAfter(c);
  const imported = field(c, "config-type") === "IMPORTED";
  if (!Number.isNaN(end) && end < now.getTime()) return { target, ruleId: "cloud-cert-expired", title: "Certificate has expired", algorithm: "Expired certificate", primitive: "protocol", risk: "weak-now", severity: "medium", fix: imported ? "Import a renewed certificate, or delete it if nothing uses it." : "Renew it, or delete it if nothing uses it.", internetFacing: false };
  // Certificates the service issues renew on their own, so only imported ones get a warning ahead of time.
  if (imported && !Number.isNaN(end) && end - now.getTime() < EXPIRING_DAYS * DAY) return { target, ruleId: "cloud-cert-expiring", title: `Imported certificate expires on ${new Date(end).toISOString().slice(0, 10)}`, algorithm: "Expiring certificate", primitive: "protocol", risk: "weak-now", severity: "medium", fix: "Import the renewed certificate as a new version before that date.", internetFacing: false };
  const k = keyAlgorithm(field(c, "key-algorithm"));
  if (!k) return null;
  if (k.algorithm === "RSA signature" && k.bits! < 2048) return { target, ruleId: "cloud-cert-small-rsa", title: `Certificate uses a ${k.bits}-bit RSA key`, algorithm: "RSA", primitive: "signature", risk: "weak-now", severity: "high", keySize: k.bits, fix: "Reissue with an ECDSA P-384 key, or RSA of at least 3072 bits.", internetFacing: false };
  return { target, ruleId: "cloud-cert-quantum", title: `Certificate uses ${k.label}`, algorithm: k.algorithm, primitive: "signature", risk: "quantum-vulnerable", severity: "medium", keySize: k.bits, fix: CERT_FIX, internetFacing: false };
}

/** One certificate authority from `oci certs-mgmt certificate-authority list`. */
export function ociAuthority(c: any, target: string, now: Date): F | null {
  if (field(c, "lifecycle-state") && field(c, "lifecycle-state") !== "ACTIVE") return null;
  const root = /^ROOT/.test(String(field(c, "config-type") ?? ""));
  const what = root ? "Root certificate authority" : "Certificate authority";
  const end = notAfter(c);
  if (!Number.isNaN(end) && end < now.getTime()) return { target, ruleId: "cloud-cert-expired", title: `${what} has expired`, algorithm: "Expired certificate", primitive: "protocol", risk: "weak-now", severity: "high", fix: "Renew the certificate authority, then reissue what it signed.", internetFacing: false };
  const alg = String(field(c, "signing-algorithm") ?? "").toUpperCase();
  const m = alg.match(/^SHA(\d{3})_WITH_(RSA|ECDSA)$/);
  if (!m) return null;
  return { target, ruleId: "cloud-ca-quantum", title: `${what} signs with ${m[2]} (SHA-${m[1]})`, algorithm: m[2] === "RSA" ? "RSA signature" : "ECDSA", primitive: "signature", risk: "quantum-vulnerable", severity: root ? "high" : "medium", fix: "Plan an ML-DSA certificate authority once Oracle offers one. Keep certificates it issues short-lived, so moving them over is quick.", internetFacing: false, longLived: true };
}

/** One load balancer from `oci lb load-balancer list`: its listeners, cipher suites and certificates. */
export function ociLoadBalancer(lb: any, target: string, now: Date): F[] {
  const out: F[] = [];
  const internetFacing = field(lb, "is-private") !== true;
  const custom = new Map<string, string[]>();
  for (const s of entries(field(lb, "ssl-cipher-suites"))) custom.set(String(field(s, "name") ?? ""), rows(field(s, "ciphers")).map(String));
  for (const l of entries(field(lb, "listeners"))) {
    const lt = `${target} listener ${label(field(l, "name"), "")}`.trim();
    const ssl = field(l, "ssl-configuration");
    const protocol = String(field(l, "protocol") ?? "").toUpperCase();
    if (!ssl) {
      if (internetFacing && /^HTTP/.test(protocol) && !rows(field(l, "rule-set-names")).length)
        out.push(plainTraffic(lt, `Load balancer serves plain HTTP on port ${Number(field(l, "port")) || "?"} with no redirect rule`, "Add a rule set that redirects HTTP to HTTPS, or remove the HTTP listener.", true));
      continue;
    }
    const versions = rows<string>(field(ssl, "protocols")).map(String);
    const old = versions.filter((v) => v === "TLSv1" || v === "TLSv1.1");
    if (old.length) out.push(oldTls(lt, `Listener accepts ${old.map((v) => (v === "TLSv1" ? "TLS 1.0" : "TLS 1.1")).join(" and ")}`, TLS_FIX, internetFacing));
    const suite = String(field(ssl, "cipher-suite-name") ?? "");
    const weak = (custom.get(suite) ?? []).filter((c) => WEAK_CIPHER.test(c));
    if (weak.length) out.push({ target: lt, ruleId: "cloud-tls-weak-cipher", title: `Cipher suite ${label(suite, "in use")} allows ${weak.slice(0, 2).join(" and ")}${weak.length > 2 ? ` and ${weak.length - 2} more weak ciphers` : ""}`, algorithm: "Weak TLS ciphers", primitive: "protocol", risk: "weak-now", severity: "high", fix: SUITE_FIX, internetFacing });
    else if (DEPRECATED_SUITES[suite]) out.push({ target: lt, ruleId: "cloud-tls-weak-cipher", title: `Listener uses ${DEPRECATED_SUITES[suite]}, which includes deprecated ciphers`, algorithm: "Weak TLS ciphers", primitive: "protocol", risk: "weak-now", severity: "medium", fix: SUITE_FIX, internetFacing });
  }
  for (const c of entries(field(lb, "certificates"))) {
    const pem = String(field(c, "public-certificate") ?? "");
    if (!pem) continue;
    const f = certFromPem(pem, `${target} certificate ${label(field(c, "certificate-name"), "")}`.trim(), now, internetFacing, "Load balancer certificate");
    if (f) out.push(f);
  }
  return out;
}

/** One compute instance from `oci compute instance list`. Paravirtualized volume traffic is only encrypted when in-transit encryption is on. */
export function ociInstance(i: any, target: string): F | null {
  if (/TERMINAT/.test(String(field(i, "lifecycle-state") ?? ""))) return null;
  const lo = field(i, "launch-options") ?? {};
  if (field(lo, "boot-volume-type") !== "PARAVIRTUALIZED" || field(lo, "is-pv-encryption-in-transit-enabled") !== false) return null;
  return plainTraffic(target, "Disk traffic between the instance and its volumes isn't encrypted in transit", "Turn on in-transit encryption for the instance's paravirtualized volume attachments. For the boot volume this is set when the instance is launched.", false, "low");
}

/** Certificates, load balancers and instances in one compartment and region. Returns what was counted. */
export async function ociServices(ctx: OciCtx, where: string, compartment: string): Promise<{ certificates: number; authorities: number; balancers: number; instances: number }> {
  const { call, push, now } = ctx;
  const c = ["--compartment-id", compartment, "--all"];
  const certs = rows(await call("Certificates", where, ["certs-mgmt", "certificate", "list", ...c], "list certificates (algorithms and dates only)"));
  for (const x of certs) push(ociCertificate(x, `${where} certificate ${label(field(x, "name"), "")}`.trim(), now) ?? undefined);
  const cas = rows(await call("Certificates", where, ["certs-mgmt", "certificate-authority", "list", ...c], "list certificate authorities"));
  for (const x of cas) push(ociAuthority(x, `${where} certificate authority ${label(field(x, "name"), "")}`.trim(), now) ?? undefined);
  const lbs = rows(await call("Load Balancer", where, ["lb", "load-balancer", "list", ...c], "list load balancers, their listeners and certificates"));
  for (const x of lbs) for (const f of ociLoadBalancer(x, `${where} load balancer ${label(field(x, "display-name"), "")}`.trim(), now)) push(f);
  const vms = rows(await call("Compute", where, ["compute", "instance", "list", ...c], "list instances and their volume encryption settings"));
  for (const x of vms) push(ociInstance(x, `${where} instance ${label(field(x, "display-name"), "")}`.trim()) ?? undefined);
  return { certificates: certs.length, authorities: cas.length, balancers: lbs.length, instances: vms.filter((x) => !/TERMINAT/.test(String(field(x, "lifecycle-state") ?? ""))).length };
}
