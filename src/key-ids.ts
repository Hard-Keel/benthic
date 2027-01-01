// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Tells whether two places hold the same key, by its public half. A private key's public half is worked out here in
// memory, turned into SSH's fingerprint and dropped. Nothing of the private half is kept, written or sent.

import { createHash, createPrivateKey, createPublicKey, type KeyObject, type X509Certificate } from "node:crypto";

const text = (b: Buffer | string) => { const v = Buffer.from(b as string); const n = Buffer.alloc(4); n.writeUInt32BE(v.length); return Buffer.concat([n, v]); };
const mpint = (b64: string) => { let v = Buffer.from(b64, "base64url"); while (v.length > 1 && v[0] === 0) v = v.subarray(1); return text(v[0] & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v); };
const fingerprint = (blob: Buffer) => `SHA256:${createHash("sha256").update(blob).digest("base64").replace(/=+$/, "")}`;
const CURVES: Record<string, [string, number]> = { "P-256": ["nistp256", 32], "P-384": ["nistp384", 48], "P-521": ["nistp521", 66] };

/** The fingerprint ssh-keygen -l would show for this key, or null for a kind SSH doesn't use. */
export function keyId(k: KeyObject): string | null {
  let j: any;
  try {
    j = (k.type === "private" ? createPublicKey(k) : k).export({ format: "jwk" });
  } catch {
    return null;
  }
  if (j.kty === "RSA") return fingerprint(Buffer.concat([text("ssh-rsa"), mpint(j.e), mpint(j.n)]));
  if (j.kty === "OKP" && j.crv === "Ed25519") return fingerprint(Buffer.concat([text("ssh-ed25519"), text(Buffer.from(j.x, "base64url"))]));
  const c = j.kty === "EC" ? CURVES[j.crv] : undefined;
  if (!c) return null;
  const part = (s: string) => { const b = Buffer.from(s, "base64url"); return Buffer.concat([Buffer.alloc(Math.max(0, c[1] - b.length)), b]); };
  return fingerprint(Buffer.concat([text(`ecdsa-sha2-${c[0]}`), text(c[0]), text(Buffer.concat([Buffer.from([4]), part(j.x), part(j.y)]))]));
}

export const certId = (c: X509Certificate): string | null => {
  try {
    return keyId(c.publicKey);
  } catch {
    return null;
  }
};

/** A private key in any of the usual text forms. locked: it needs a passphrase. Null when it can't be read. */
export function privateKeyId(pem: string): { id: string; locked: boolean } | null {
  // In settings files the line breaks are often written as \n.
  const p = pem.replace(/\\r/g, "").replace(/\\n/g, "\n").replace(/^[ \t"']+/gm, "").replace(/\r/g, "");
  const m = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----\n([\s\S]+?)\n?-----END \1-----/.exec(p);
  if (!m) return null;
  if (m[1] === "OPENSSH PRIVATE KEY") {
    // OpenSSH's own form keeps the public half in the clear, ahead of the private one.
    const b = Buffer.from(m[2].replace(/\s+/g, ""), "base64");
    if (b.subarray(0, 15).toString("latin1") !== "openssh-key-v1\0") return null;
    let at = 15;
    const next = () => { const n = b.length >= at + 4 ? b.readUInt32BE(at) : -1; if (n < 0 || at + 4 + n > b.length) throw new Error("cut short"); const v = b.subarray(at + 4, at + 4 + n); at += 4 + n; return v; };
    try {
      const cipher = next().toString();
      next();
      next();
      if (b.readUInt32BE(at) !== 1) return null;
      at += 4;
      return { id: fingerprint(next()), locked: cipher !== "none" };
    } catch {
      return null;
    }
  }
  try {
    const id = keyId(createPrivateKey(m[0]));
    return id ? { id, locked: false } : null;
  } catch {
    return null; // needs a passphrase, and doesn't show its public half without it
  }
}

export interface Allowed { id: string; /** The options in front of the key: where it may come from, or the one command it may run. */ from: boolean; command: boolean }

/** The keys an authorized_keys file lets in. */
export function allowedKeys(file: string): Allowed[] {
  return file.split(/\r?\n/).flatMap((l) => {
    const m = /^\s*(?!#)(.*?)(?:^|\s)((?:ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp\d+))\s+([A-Za-z0-9+/]+=*)/.exec(l);
    if (!m) return [];
    const options = m[1].replace(/\\"/g, "");
    return [{ id: fingerprint(Buffer.from(m[3], "base64")), from: /(?:^|,)from="/i.test(options), command: /(?:^|,)(?:command="|restrict\b|no-pty\b)/i.test(options) }];
  });
}
