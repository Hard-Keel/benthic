// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Shared types for the Hard Keel quantum-readiness scanner.

import type { InventoryItem } from "./inventory.ts";
import type { ProtocolUse } from "./protocols.ts";
import type { PqcSignal } from "./pqc.ts";
import type { Library } from "./deps.ts";

export type Risk =
  | "quantum-vulnerable" // safe today, broken by a large quantum computer (Shor)
  | "weak-now" // already broken or deprecated today
  | "secret" // a leaked credential
  | "exposed"; // an infrastructure setting that exposes data: encryption off, open to the internet

export type Severity = "critical" | "high" | "medium" | "low";

export type SignaturePart = "signs" | "checks" | "names" | "unclear";

export type Primitive =
  | "key-agreement"
  | "public-key-encryption"
  | "signature"
  | "hash"
  | "block-cipher"
  | "stream-cipher"
  | "protocol"
  | "credential"
  | "setting";

export interface Finding {
  kind: "crypto" | "secret" | "config";
  ruleId: string;
  title: string;
  algorithm: string; // e.g. "RSA", "ECDSA", "MD5", "AWS access key"
  primitive: Primitive;
  risk: Risk;
  severity: Severity;
  file: string;
  line: number; // 1-based
  snippet: string; // trimmed source line, secrets masked
  /** For a signature: whether the line makes signatures, only checks them, or only names a method (score.ts). Read from the line when absent. */
  part?: SignaturePart;
  /** Set when the same file also uses a post-quantum method for the same job, so this is one half of a pair. */
  paired?: boolean;
  fix: string; // what to migrate to
  keySize?: number;
  /** Named elliptic curve, where the code, key or certificate says: "P-256", "secp256k1". */
  curve?: string;
  /** The hash a signature is made over, where the code fixes it: ES256 and SHA256withECDSA sign over SHA-256. */
  hash?: string;
  /** Set when the finding is a certificate or public key read from the file itself (PEM). */
  material?: KeyMaterial;
  /**
   * Where the value behind it came from, when it isn't on the line itself: a constant set in this
   * file or another, a call that passes the algorithm or key size into the function. First the place
   * the value is written, then each call it passes through.
   */
  via?: { file: string; line: number; note: string }[];
}

/** A certificate, certificate request, public key or parameter block found in a file. */
export interface KeyMaterial {
  type: "certificate" | "certificate-request" | "public-key" | "parameters";
  subject?: string;
  issuer?: string;
  notBefore?: string; // ISO 8601
  notAfter?: string; // ISO 8601
  /** The signature algorithm, as its OID name: "sha256WithRSAEncryption". */
  signatureAlgorithm?: string;
  signatureOid?: string;
  keyOid?: string;
}

export interface ScanResult {
  findings: Finding[];
  filesScanned: number;
  pqc: PqcSignal[]; // post-quantum encryption already in use, for the readiness score
  inventory: InventoryItem[]; // every other algorithm in use (AES, SHA-2, ...), for the CBOM; never scored
  libraries?: Library[]; // encryption libraries named in package manifests, for the CBOM; never scored
  protocols?: ProtocolUse[]; // every TLS version, TLS suite and SSH algorithm a config turns on, strong or weak; never scored
}
