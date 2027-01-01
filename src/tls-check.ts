// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Quick check of hosts the person names. For TLS: the two handshakes a current browser makes.
// One with normal settings, and one offering only the hybrid ML-KEM groups, to see whether the
// server can do quantum-safe key exchange. Then the certificate's key and signature.
// For SSH (ssh://host, or port 22): the settings the server announces before any login, read from
// one connection that sends only a client banner.
// Nothing else is probed (no old TLS versions, no cipher sweeps): the full checks stay in
// `benthic map`, which needs proof that the domain is yours.

import { canTestHybrid, handshake, HYBRID_GROUPS, parseTarget, sshFindings, sshKexInit, type HandshakeFn, type SshFn, type WebTarget } from "./map-web.ts";
import { CHAIN_ALGORITHM, chainVerdict } from "./ca-trust.ts";
import { toFinding } from "./map-rank.ts";
import { materialFindings, parseCertificate } from "./der.ts";
import type { Finding, KeyMaterial } from "./types.ts";

export const MAX_TLS_TARGETS = 20;

export interface TlsCheck {
  target: string; // host:port
  kind?: "tls" | "ssh";
  ok: boolean;
  error?: string;
  protocol?: string;
  keyExchange?: string;
  /** true: offers hybrid ML-KEM; false: doesn't; null: this Node.js can't test it. */
  hybrid: boolean | null;
  certificate?: KeyMaterial & { key?: string };
  /**
   * Only with --profile cnsa2, TLS 1.3 only: whether the server takes ML-KEM-1024 key exchange
   * (SecP384r1MLKEM1024; null when this Node.js can't offer it) and the TLS_AES_256_GCM_SHA384 suite.
   */
  cnsa?: { kex: boolean | null; aes256: boolean };
  /** SSH only: the server's banner and the key exchange and host key methods it offers. */
  ssh?: { banner: string; kex: string[]; hostKeys: string[] };
  findings: Finding[];
}

/** Parses the hosts typed on the command line. */
export function tlsTargets(args: string[]): { targets: WebTarget[]; errors: string[] } {
  const targets: WebTarget[] = [];
  const errors: string[] = [];
  for (const a of args) {
    const t = parseTarget(a);
    if ("error" in t) errors.push(t.error.replace("under a domain you proved, ", ""));
    else if (!targets.some((x) => x.label === t.label)) targets.push(t);
  }
  if (targets.length > MAX_TLS_TARGETS) errors.push(`At most ${MAX_TLS_TARGETS} hosts at a time.`);
  return { targets: targets.slice(0, MAX_TLS_TARGETS), errors };
}

/** Reads what an SSH server offers and whether any of its key exchange methods is quantum-safe. */
export async function checkSshQuick(t: WebTarget, ssh: SshFn = sshKexInit): Promise<TlsCheck> {
  const k = await ssh(t.host, t.port);
  if ("error" in k) return { target: t.label, kind: "ssh", ok: false, error: k.message, hybrid: null, findings: [] };
  const r = sshFindings(k, "web", t.label, true);
  const kex = k.kex.filter((x) => !x.startsWith("ext-info") && !x.startsWith("kex-strict"));
  return {
    target: t.label,
    kind: "ssh",
    ok: true,
    protocol: "SSH",
    keyExchange: r.pqc ? kex.find((x) => /mlkem|sntrup/.test(x)) : kex[0],
    hybrid: r.pqc,
    ssh: { banner: k.banner, kex, hostKeys: k.hostKeys },
    findings: r.findings.map((f) => ({ ...toFinding(f), snippet: `${t.label} ${k.banner}` })),
  };
}

/** The hybrid CNSA 2.0 asks for: ML-KEM-1024 with P-384. */
export const CNSA_GROUP = "SecP384r1MLKEM1024";

/**
 * Two handshakes, like a browser makes. With cnsa, two more on TLS 1.3 servers: one offering only
 * SecP384r1MLKEM1024 and one offering only the AES-256 suite.
 */
export async function checkTlsQuick(t: WebTarget, hs: HandshakeFn = handshake, hybridTestable = canTestHybrid(), cnsa = false): Promise<TlsCheck> {
  const main = await hs(t.host, t.port, { minVersion: "TLSv1.2" });
  if (!main.ok) return { target: t.label, ok: false, error: main.message ?? main.error ?? "couldn't connect", hybrid: null, findings: [] };
  let hybrid: boolean | null = null;
  let kx = main.keyExchange;
  if (main.protocol === "TLSv1.3" && hybridTestable) {
    const h = await hs(t.host, t.port, { minVersion: "TLSv1.3", ecdhCurve: HYBRID_GROUPS });
    hybrid = h.ok;
    if (h.ok && h.keyExchange) kx = h.keyExchange;
  } else if (main.protocol !== "TLSv1.3") {
    hybrid = false;
  }
  const findings: Finding[] = [];
  if (hybrid === false) {
    findings.push({
      kind: "config",
      ruleId: "tls-kex",
      title: `${t.label} offers no quantum-safe key exchange (${main.keyExchange ?? "classical"}${main.protocol === "TLSv1.3" ? "" : `, ${main.protocol ?? "old TLS"}`})`,
      algorithm: "TLS key exchange",
      primitive: "key-agreement",
      risk: "quantum-vulnerable",
      severity: "high",
      file: t.label,
      line: 0,
      snippet: `${main.protocol ?? "TLS"} ${main.keyExchange ?? ""}`.trim(),
      fix:
        main.protocol === "TLSv1.3"
          ? "Turn on hybrid X25519MLKEM768 key exchange. Recent OpenSSL (3.5+), BoringSSL, nginx, Caddy and most CDNs support it."
          : "Move to TLS 1.3 first, then turn on hybrid X25519MLKEM768 key exchange.",
    });
  }
  let certificate: TlsCheck["certificate"];
  if (main.cert) {
    const p = parseCertificate(new Uint8Array(main.cert.raw));
    if (p) {
      const k = p.key;
      certificate = { ...p.material, key: k ? (k.algorithm ? `${k.algorithm}${k.keySize ? `-${k.keySize}` : ""}${k.curve ? ` ${k.curve}` : ""}` : k.pqc?.algorithm) ?? undefined : undefined };
      findings.push(...materialFindings(t.label, 0, "CERTIFICATE", p).findings.map((f) => ({ ...f, snippet: `${t.label} certificate ${p.material.subject ?? ""}`.trim() })));
    }
    const v = main.authorized && main.chain?.length ? chainVerdict(main.chain) : null;
    if (v) findings.push({ kind: "config", ruleId: "tls-cert-p256-authority", title: `${t.label}: ${v.title}`, algorithm: CHAIN_ALGORITHM, primitive: "signature", risk: v.outlives ? "exposed" : "quantum-vulnerable", severity: v.outlives ? "high" : "low", file: t.label, line: 0, snippet: `${t.label} certificate chain`, fix: v.fix });
  }
  let cnsaResult: TlsCheck["cnsa"];
  if (cnsa && main.protocol === "TLSv1.3") {
    const kex = hybridTestable ? (await hs(t.host, t.port, { minVersion: "TLSv1.3", ecdhCurve: CNSA_GROUP })).ok : null;
    const aes256 = (await hs(t.host, t.port, { minVersion: "TLSv1.3", ciphers: "TLS_AES_256_GCM_SHA384" })).ok;
    cnsaResult = { kex, aes256 };
  }
  return { target: t.label, ok: true, protocol: main.protocol ?? undefined, keyExchange: kx, hybrid, certificate, ...(cnsaResult ? { cnsa: cnsaResult } : {}), findings };
}

export function tlsText(results: TlsCheck[]): string {
  const out: string[] = [];
  for (const r of results) {
    out.push(r.kind === "ssh" ? `ssh://${r.target}` : r.target);
    if (!r.ok) {
      out.push(`  Couldn't connect: ${r.error}`, "");
      continue;
    }
    if (r.kind === "ssh" && r.ssh) {
      out.push(`  ${r.ssh.banner}`, `  Key exchange ${r.keyExchange ?? "unknown"}${r.hybrid ? ", quantum-safe hybrid offered" : ", no quantum-safe option offered"}`);
      out.push(`  Host keys: ${r.ssh.hostKeys.join(", ") || "none listed"}`);
      for (const f of r.findings) out.push(`  ! ${f.title}`, `    ${f.fix}`);
      out.push("");
      continue;
    }
    const proto = (r.protocol ?? "TLS").replace("TLSv", "TLS ");
    const kx =
      r.hybrid === true
        ? `${r.keyExchange ?? "hybrid ML-KEM"}, quantum-safe hybrid`
        : r.hybrid === false
          ? `${r.keyExchange ?? "classical"}, no quantum-safe option offered`
          : `${r.keyExchange ?? "unknown"}; hybrid ML-KEM not tested (needs Node.js with OpenSSL 3.5 or later)`;
    out.push(`  ${proto}, key exchange ${kx}`);
    const c = r.certificate;
    if (c) out.push(`  Certificate: ${c.key ?? "unknown key"}, signed with ${c.signatureAlgorithm ?? "unknown"}${c.notAfter ? `, valid until ${c.notAfter.slice(0, 10)}` : ""}`);
    for (const f of r.findings) out.push(`  ! ${f.title}`, `    ${f.fix}`);
    out.push("");
  }
  return out.join("\n").trimEnd();
}
