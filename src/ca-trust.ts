// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The certificate authorities behind a website's certificate. Chrome, Edge, Firefox and Apple's devices stop
// trusting any public authority whose own key is ECDSA P-256 on March 15, 2027, and Windows drops root
// certificates of that kind on February 23, 2027. A site under one gets a full-page warning from that day,
// whatever key its own certificate holds. Private authorities a company runs for itself aren't part of it.
//
// Read from the certificates the handshake already brings back. An ECDSA signature is as long as the key that
// made it, so a certificate shows what kind of key signed it even when the server doesn't send the authority's
// own certificate.

import type { X509Certificate } from "node:crypto";

export const P256_CUTOFF = Date.UTC(2027, 2, 15);
/** The most of one chain that is read. */
export const CHAIN_MAX = 11;
export const CHAIN_ALGORITHM = "Authority browsers will stop trusting";

function tlv(b: Uint8Array, i: number): { tag: number; start: number; end: number } {
  let len = b[i + 1];
  let start = i + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + b[start + k];
    start += n;
  }
  return { tag: b[i], start, end: start + len };
}

const EC_SIGNATURES = new Set(["2a8648ce3d0401", "2a8648ce3d040302", "2a8648ce3d040303", "2a8648ce3d040304"]);

/** The curve of the key that signed a certificate, or null when it wasn't an elliptic-curve key. */
export function signerCurve(der: Uint8Array): "P-256" | "P-384" | "P-521" | null {
  try {
    const cert = tlv(der, 0);
    const tbs = tlv(der, cert.start);
    const alg = tlv(der, tbs.end);
    const oid = tlv(der, alg.start);
    if (!EC_SIGNATURES.has(Buffer.from(der.subarray(oid.start, oid.end)).toString("hex"))) return null;
    const sig = tlv(der, alg.end);
    const n = sig.end - sig.start - 1; // the first byte counts unused bits
    if (sig.tag !== 0x03 || n < 8 || sig.end > der.length) return null;
    // Two numbers as long as the key: at most 72 bytes for P-256, 104 for P-384, 139 for P-521.
    return n <= 72 ? "P-256" : n <= 104 ? "P-384" : "P-521";
  } catch {
    return null;
  }
}

const nameIn = (dn: string, key: string) => new RegExp(`(?:^|\\n)${key}=([^\\n]*)`).exec(dn)?.[1]?.trim() ?? "";
function authorityName(dn: string): string {
  const cn = nameIn(dn, "CN");
  const o = nameIn(dn, "O");
  return cn && o && !cn.includes(o) ? `${cn}, ${o}` : cn || o || "an authority it doesn't name";
}

/** The authorities in a chain (the site's own certificate first) whose key is ECDSA P-256, each once. */
export function p256Authorities(chain: X509Certificate[]): string[] {
  const out: string[] = [];
  for (const c of chain.slice(0, CHAIN_MAX)) {
    if (c.subject === c.issuer || signerCurve(new Uint8Array(c.raw)) !== "P-256") continue;
    const name = authorityName(c.issuer);
    if (!out.includes(name)) out.push(name);
  }
  return out;
}

export interface ChainVerdict { title: string; fix: string; outlives: boolean }

const FIX =
  "Before February 23, 2027, replace the certificate with one whose authorities use only RSA or ECDSA P-384 keys. Ask your host or certificate authority for that chain by name, and give the new certificate an ECDSA P-384 or RSA 3072-bit key of its own.";

/** What to say about a trusted site's chain, or null when browsers will go on accepting it. */
export function chainVerdict(chain: X509Certificate[], now = Date.now()): ChainVerdict | null {
  const names = p256Authorities(chain);
  if (!names.length) return null;
  const ends = Date.parse(chain[0].validTo);
  const outlives = !(ends < P256_CUTOFF);
  const day = Number.isFinite(ends) ? new Date(ends).toISOString().slice(0, 10) : "an unknown date";
  if (now >= P256_CUTOFF) return { outlives: true, fix: FIX.replace("Before February 23, 2027, replace", "Now, replace"), title: `Browsers block this site: its certificate comes from an authority they stopped trusting on March 15, 2027 (${names.join("; ")})` };
  if (outlives) return { outlives, fix: FIX, title: `Browsers will block this site from March 15, 2027: its certificate, good until ${day}, comes from an authority they stop trusting that day (${names.join("; ")})` };
  return { outlives, fix: `${FIX} Many hosts switch by themselves: check again after the renewal.`, title: `The next certificate has to come from a different authority: browsers stop trusting this one on March 15, 2027 (${names.join("; ")}). This certificate ends ${day}` };
}
