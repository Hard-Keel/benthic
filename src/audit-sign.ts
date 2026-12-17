// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Signs an audit run with this install's own key, so a later change to any file in the run shows.
// Ed25519 always, and ML-DSA-65 (FIPS 204) where this Node.js has it. The private keys stay in
// Benthic's config folder and never leave the machine. These are signed findings from the owner's
// machine: not Hard Keel's attestation and not a certification.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { settingsPath } from "./share-config.ts";

export const SIGNATURE_FILE = "signature.json";
export const MANIFEST_FILE = "manifest.sha256";
export const SIGNATURE_FORMAT = "hardkeel-benthic-audit-signature/v1";
/** Hard Keel's signature on the manifest, written after it (audit-service.ts). Not part of the manifest. */
export const ATTESTATION_FILE = "hardkeel-attestation.json";
/** Mixed into every key id, so a key id names a Benthic audit key and nothing else. */
const KEY_SALT = "hk-audit-v1|0x51c7|";

export type SigAlg = "ed25519" | "ml-dsa-65";

export interface AuditKeys {
  keys: { alg: SigAlg; priv: KeyObject; pub: KeyObject }[];
}

export interface SignatureFile {
  format: string;
  manifestSha256: string;
  signedAt: string;
  note: string;
  signatures: { alg: SigAlg; keyId: string; publicKey: string; signature: string }[];
}

const sha256 = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");

/** A short, stable name for a public key: the first 16 hex characters of a salted SHA-256 of its DER form. */
export function keyId(pub: KeyObject): string {
  return sha256(Buffer.concat([Buffer.from(KEY_SALT), pub.export({ type: "spki", format: "der" })])).slice(0, 16);
}

/** Where this install keeps its audit keys: next to Benthic's settings. */
export function keyDir(): string {
  return join(dirname(settingsPath()), "audit-keys");
}

/** Whether this Node.js can make ML-DSA-65 keys (Node 24.7 and later). */
export function hasMlDsa(): boolean {
  try {
    generateKeyPairSync("ml-dsa-65" as "ed25519");
    return true;
  } catch {
    return false;
  }
}

/** This install's signing keys, made on first use. The private halves are written readable by the owner only. */
export function loadOrCreateKeys(dir = keyDir(), mlDsa = hasMlDsa()): AuditKeys {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const algs: SigAlg[] = mlDsa ? ["ed25519", "ml-dsa-65"] : ["ed25519"];
  const keys: AuditKeys["keys"] = [];
  for (const alg of algs) {
    const file = join(dir, `${alg}.pem`);
    let priv: KeyObject;
    if (existsSync(file)) priv = createPrivateKey(readFileSync(file));
    else {
      priv = generateKeyPairSync(alg as "ed25519").privateKey;
      writeFileSync(file, priv.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
      try {
        chmodSync(file, 0o600);
      } catch {
        // Windows: file modes don't apply; the profile folder's own permissions do.
      }
    }
    keys.push({ alg, priv, pub: createPublicKey(priv) });
  }
  return { keys };
}

/** The public half of each key, as the owner would publish or pin it. */
export function publicKeysText(k: AuditKeys): string {
  return k.keys.map((x) => `${x.alg} key ${keyId(x.pub)}\n${x.pub.export({ type: "spki", format: "pem" }).toString().trim()}`).join("\n\n") + "\n";
}

/** Every file in a run folder except the manifest and signature, as sorted relative paths. */
export function runFiles(folder: string): string[] {
  const out: string[] = [];
  const visit = (dir: string) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      const st = statSync(full);
      if (st.isDirectory()) visit(full);
      else if (st.isFile()) {
        const rel = relative(folder, full).split("\\").join("/");
        if (rel !== MANIFEST_FILE && rel !== SIGNATURE_FILE && rel !== ATTESTATION_FILE) out.push(rel);
      }
    }
  };
  visit(folder);
  return out;
}

/** The manifest of a run folder, in the format sha256sum reads. */
export function manifestOf(folder: string): string {
  return runFiles(folder).map((f) => `${sha256(readFileSync(join(folder, f)))}  ${f}`).join("\n") + "\n";
}

/** Writes manifest.sha256 and signature.json into a finished run folder. */
export function signRun(folder: string, keys: AuditKeys, now = new Date()): SignatureFile {
  const manifest = manifestOf(folder);
  writeFileSync(join(folder, MANIFEST_FILE), manifest);
  const data = Buffer.from(manifest);
  const sig: SignatureFile = {
    format: SIGNATURE_FORMAT,
    manifestSha256: sha256(data),
    signedAt: now.toISOString(),
    note: "Signed by this install's own key to show the run wasn't changed after it was written. Not a certification.",
    signatures: keys.keys.map((k) => ({
      alg: k.alg,
      keyId: keyId(k.pub),
      publicKey: k.pub.export({ type: "spki", format: "pem" }).toString(),
      signature: sign(null, data, k.priv).toString("base64"),
    })),
  };
  writeFileSync(join(folder, SIGNATURE_FILE), JSON.stringify(sig, null, 2) + "\n");
  return sig;
}

export interface VerifyResult {
  ok: boolean;
  keyIds: string[];
  problems: string[];
}

/**
 * Checks a run folder: every file matches the manifest, no file was added or removed, and every
 * signature is good. When expected key ids are given, the run must be signed by one of them, since
 * anyone can re-sign an edited run with a key of their own.
 */
export function verifyRun(folder: string, expectKeyIds: string[] = []): VerifyResult {
  const problems: string[] = [];
  const mPath = join(folder, MANIFEST_FILE);
  const sPath = join(folder, SIGNATURE_FILE);
  if (!existsSync(mPath) || !existsSync(sPath)) return { ok: false, keyIds: [], problems: [`${folder} has no ${MANIFEST_FILE} or ${SIGNATURE_FILE}.`] };
  const manifest = readFileSync(mPath);
  const listed = new Map<string, string>();
  for (const line of manifest.toString("utf8").split("\n")) {
    const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (m) listed.set(m[2], m[1]);
  }
  const present = runFiles(folder);
  for (const f of present) {
    const want = listed.get(f);
    if (!want) problems.push(`${f} was added after signing.`);
    else if (sha256(readFileSync(join(folder, f))) !== want) problems.push(`${f} was changed after signing.`);
  }
  for (const f of listed.keys()) if (!present.includes(f)) problems.push(`${f} was removed after signing.`);
  let sig: SignatureFile;
  try {
    sig = JSON.parse(readFileSync(sPath, "utf8")) as SignatureFile;
  } catch {
    return { ok: false, keyIds: [], problems: [...problems, `${SIGNATURE_FILE} isn't readable JSON.`] };
  }
  if (sig.format !== SIGNATURE_FORMAT) problems.push(`${SIGNATURE_FILE} isn't a Benthic audit signature.`);
  if (sig.manifestSha256 !== sha256(manifest)) problems.push(`${MANIFEST_FILE} was changed after signing.`);
  const keyIds: string[] = [];
  if (!Array.isArray(sig.signatures) || !sig.signatures.length) problems.push("The run has no signatures.");
  for (const s of sig.signatures ?? []) {
    try {
      const pub = createPublicKey(s.publicKey);
      const id = keyId(pub);
      if (id !== s.keyId) problems.push(`The ${s.alg} key id doesn't match its key.`);
      else if (!verify(null, manifest, pub, Buffer.from(s.signature, "base64"))) problems.push(`The ${s.alg} signature doesn't match.`);
      else keyIds.push(id);
    } catch {
      problems.push(`The ${s.alg} signature can't be checked with this Node.js.`);
    }
  }
  if (expectKeyIds.length && !keyIds.some((k) => expectKeyIds.includes(k))) problems.push(`Signed by ${keyIds.join(", ") || "no good key"}, not by the expected key ${expectKeyIds.join(" or ")}.`);
  return { ok: problems.length === 0, keyIds, problems };
}
