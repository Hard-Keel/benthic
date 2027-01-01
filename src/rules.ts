// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Detection rules for quantum-vulnerable and already-weak cryptography.
// Each rule is a line-level regex scoped to a set of file languages.

import type { Primitive, Risk, Severity } from "./types.ts";
import { sshKeyDetail } from "./der.ts";
import { groupsLackMlkem, weakCiphers } from "./infra.ts";

export type Lang = "python" | "js" | "go" | "java" | "config" | "any";

export interface CryptoRule {
  id: string;
  langs: Lang[];
  pattern: RegExp;
  // Optional: text one of which every match contains, exactly as written. Lets a line without any be skipped cheaply.
  needs?: string[];
  // Either a fixed algorithm, or a function that maps the regex match to one.
  // The file's lines and where the match is, for a line that means nothing without the ones around it.
  algorithm: string | ((m: RegExpMatchArray, at?: { lines: string[]; idx: number }) => string | null);
  // Optional regex (run on the same line) whose first group is a key size in bits.
  keySize?: RegExp;
  // Optional key size or curve worked out from the match, when a regex can't say it.
  detail?: (m: RegExpMatchArray) => { keySize?: number; curve?: string; hash?: string };
}

export interface AlgorithmInfo {
  primitive: Primitive;
  risk: Risk;
  severity: Severity;
  fix: string;
}

const KEM_FIX = "Move key exchange to ML-KEM (FIPS 203), or hybrid X25519 + ML-KEM-768 for TLS.";
const SIG_FIX = "Move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) signatures.";
const HASH_FIX = "Switch to SHA-256 or SHA-3, unless it is only a non-security checksum.";
const CIPHER_FIX = "Switch to AES-256-GCM.";
const TLS_FIX = "Require TLS 1.2 or later, ideally TLS 1.3.";

/**
 * What happened to SIKE and to SIDH, the exchange under it. Castryck and Decru published the attack on July 30, 2022
 * (eprint.iacr.org/2022/975). Checked there December 23, 2026.
 */
export const SIKE_BROKEN = "SIKE and SIDH, the method under it, were broken in 2022: one ordinary computer works out the secret key, in about ten minutes at the smallest size.";

/**
 * SIKE and SIDH by their parameter sets, which nothing else is named after: SIKEp434, "SIKE-p751-compressed",
 * OQS_KEM_alg_sike_p610, sidh.Fp503, SIKE_LEVEL1. The bare words are left alone: "sike" is slang and Sidh a surname.
 * CSIDH is a different method that this attack doesn't reach, so a c in front rules it out.
 */
export const SIKE_NAME = /(?<![Cc])(?:SIKE|SIDH)(?:[-_.]?(?:R[1-4][-_])?F?p[-_]?(?:434|503|587|610|751|964)(?![0-9])|[-_]LEVEL[-_]?[1235](?![0-9]))/i;

/** SIKE by itself, or paired with a classical exchange in one name: X25519SIKEp434, p256_sikep434, ecdh-nistp256-sike-p434-sha256. */
export function sikeKind(m: RegExpMatchArray): "SIKE" | "SIKE hybrid" {
  const before = (m.input ?? "").slice(0, m.index ?? 0);
  return /(?:X25519|X448|(?:sec|nist)?P[-_]?(?:256|384|521)(?:r1)?)[-_]?$/i.test(before) ? "SIKE hybrid" : "SIKE";
}

// Classification of every algorithm the rules can emit.
export const ALGORITHMS: Record<string, AlgorithmInfo> = {
  RSA: { primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", fix: `${KEM_FIX} For signatures, use ML-DSA (FIPS 204).` },
  "RSA signature": { primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: SIG_FIX },
  "RSA encryption": { primitive: "public-key-encryption", risk: "quantum-vulnerable", severity: "high", fix: KEM_FIX },
  ECDSA: { primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: SIG_FIX },
  EC: { primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: `${SIG_FIX} For key exchange, use ML-KEM (FIPS 203).` },
  ECDH: { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: KEM_FIX },
  DH: { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: KEM_FIX },
  "Pairing-based curve": { primitive: "signature", risk: "weak-now", severity: "high", fix: "Curves made for pairings, such as BLS12-381 and BN254, are on the short list US agencies asked on December 30, 2026 to be replaced at once, after new mathematics from AI labs. Plan the move now, with whoever sets the format: ML-DSA for signatures. Until then, don't let this be the only thing that protects something valuable." },
  "DH group 22 to 24": { primitive: "key-agreement", risk: "weak-now", severity: "high", fix: "Diffie-Hellman groups 22, 23 and 24 are no longer approved, and US agencies asked on December 30, 2026 for them to be replaced at once. Use group 20 (P-384) or 16 (4096-bit) now, and add ML-KEM to the exchange (RFC 9370) once both ends of the connection have it." },
  X25519: { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: KEM_FIX },
  X448: { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: KEM_FIX },
  Ed25519: { primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: SIG_FIX },
  Ed448: { primitive: "signature", risk: "quantum-vulnerable", severity: "medium", fix: SIG_FIX },
  DSA: { primitive: "signature", risk: "weak-now", severity: "high", fix: `DSA is no longer approved. ${SIG_FIX}` },
  MD5: { primitive: "hash", risk: "weak-now", severity: "medium", fix: HASH_FIX },
  "SHA-1": { primitive: "hash", risk: "weak-now", severity: "medium", fix: HASH_FIX },
  DES: { primitive: "block-cipher", risk: "weak-now", severity: "high", fix: CIPHER_FIX },
  "3DES": { primitive: "block-cipher", risk: "weak-now", severity: "high", fix: CIPHER_FIX },
  RC4: { primitive: "stream-cipher", risk: "weak-now", severity: "high", fix: CIPHER_FIX },
  "ECB mode": { primitive: "block-cipher", risk: "weak-now", severity: "high", fix: CIPHER_FIX },
  "TLS 1.0/1.1": { primitive: "protocol", risk: "weak-now", severity: "high", fix: TLS_FIX },
  "Weak TLS ciphers": { primitive: "protocol", risk: "weak-now", severity: "high", fix: "Allow only AES-GCM and ChaCha20 cipher suites." },
  "SSH key exchange": { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: "Offer mlkem768x25519-sha256 first (OpenSSH 9.9+, Go x/crypto 0.31+), or sntrup761x25519-sha512, keeping the classical methods after it." },
  SIKE: { primitive: "key-agreement", risk: "weak-now", severity: "high", fix: `${SIKE_BROKEN} Replace it with ML-KEM-768 (FIPS 203), ideally as the hybrid X25519MLKEM768, and treat anything sent under it as readable.` },
  "SIKE hybrid": { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: `${SIKE_BROKEN} Only the classical half of this pair still protects anything, so it has no protection against quantum computers. Replace it with the hybrid X25519MLKEM768.` },
  "TLS key exchange": { primitive: "key-agreement", risk: "quantum-vulnerable", severity: "high", fix: "Put the hybrid group X25519MLKEM768 first in the list (OpenSSL 3.5+, BoringSSL, Go 1.24+), keeping the classical groups after it for older clients." },
};

// Maps a key-type word used by many APIs to an algorithm name.
function keyType(word: string): string | null {
  const w = word.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (w.startsWith("rsa")) return "RSA";
  if (w === "ec" || w === "ecdsa") return "ECDSA";
  if (w === "ecdh") return "ECDH";
  if (w === "dsa") return "DSA";
  if (w === "dh" || w === "diffiehellman") return "DH";
  if (w === "ed25519") return "Ed25519";
  if (w === "ed448") return "Ed448";
  if (w === "x25519") return "X25519";
  if (w === "x448") return "X448";
  if (w === "xdh") return "X25519";
  return null;
}

function hashOrCipher(word: string): string | null {
  const w = word.toLowerCase();
  if (w === "md5") return "MD5";
  if (w === "sha1" || w === "sha-1") return "SHA-1";
  if (w.startsWith("des-ede") || w === "desede" || w.startsWith("des3") || w === "3des") return "3DES";
  if (w.startsWith("des")) return "DES";
  if (w.startsWith("rc4") || w === "arc4" || w === "arcfour") return "RC4";
  if (/ecb/.test(w)) return "ECB mode";
  return null;
}


/** The named curve a line mentions, in its standard name: ec.SECP256R1(), "prime256v1", elliptic.P384(). */
export function curveIn(line: string): string | undefined {
  const m = line.match(/(?<![A-Za-z0-9])(?:secp256k1|SECP256K1|(?:secp|SECP|prime|nistp|P|p|Curve|curve)[-_]?(192|224|256|384|521)(?:r1|R1|v1|r2)?|brainpool[Pp](256|384|512)r1)(?![A-Za-z0-9])/);
  if (!m) return undefined;
  if (/^secp256k1$/i.test(m[0])) return "secp256k1";
  if (m[2]) return `brainpoolP${m[2]}r1`;
  return `P-${m[1]}`;
}

/** A JSON Web Key by its kty, using its crv, use and alg on the same line where present. */
function jwkAlgorithm(kty: string, line: string): string | null {
  const crv = line.match(/["']?crv["']?\s*:\s*["'](Ed25519|Ed448|X25519|X448)["']/)?.[1];
  const enc = /["']?use["']?\s*:\s*["']enc["']|["']?alg["']?\s*:\s*["'](?:RSA-OAEP|RSA1_5|ECDH-ES)/.test(line);
  if (kty === "RSA") return enc ? "RSA encryption" : "RSA signature";
  if (kty === "EC") return enc ? "ECDH" : "EC";
  if (kty === "OKP") return crv ?? (enc ? "X25519" : "Ed25519");
  return null;
}

/**
 * Whether a line only names an old protocol constant without choosing it: a comparison, a membership
 * test, a lookup of whether the constant exists, or a warning about it.
 */
function onlyNamesProtocol(m: RegExpMatchArray): boolean {
  const line = m.input ?? "";
  const before = line.slice(0, m.index ?? 0);
  if (/(?:[=!]=|\bis(?:\s+not)?|\bin)\s*[(\[{]?\s*(?:[\w.]+\.)?$/.test(before)) return true;
  if (/\bin\s*[(\[{][^)\]}]*$/.test(before)) return true; // a later name in the same membership test
  return /\b(?:hasattr|getattr|warn|deprecat)/i.test(line);
}

/**
 * Groups 22 to 24 of RFC 5114 by the names VPN and TLS settings use: strongSwan's modp2048s256, OpenSSL's dh_2048_256,
 * Azure's DHGroup24 and PFS24, AWS's lists of numbers, Libreswan's aes256-sha2;dh24, Cisco's pfs group24, FortiGate's
 * dhgrp 24 and Juniper's dh-group group24. A line that names many groups is a list of what exists, not a choice.
 */
export const OLD_DH = /\b(?:modp(?:1024s160|2048s(?:224|256))|dh_(?:1024_160|2048_(?:224|256))|(?:DHGroup|PFS)2[234])\b|\b(?:tunnel[12]_)?(?:phase[12]_)?dh_group_numbers["']?\s*[:=]\s*\[[\d\s,]*\b2[234]\b|\b(?:aes|3des|sha|md5|chacha)[\w+,-]*[;-]dh2[234]\b|^\s*(?:set\s+(?:pfs\s+group|dhgrp\s+(?:\d+\s+)*)|(?:set\s[^#]*\s)?dh-group\s+group)2[234]\b/;
/** From how many groups on one line it reads as a list of what exists. */
export const DH_LIST = 5;
/** A bare "group 24", as Cisco writes it inside a key exchange policy. Alone it could be a group of anything. */
export const CISCO_GROUP = /^\s+group\s+(?:\d+\s+)*2[234](?:\s+\d+)*\s*$/;
const CISCO_POLICY = /^\s*crypto\s+(?:ikev[12]|isakmp)\s+(?:proposal|policy)\b/;
/** How far above a "group" line its policy may open: a policy holds a handful of settings. */
const POLICY_REACH = 11;
const inCiscoPolicy = (_: RegExpMatchArray, at?: { lines: string[]; idx: number }) => {
  for (let i = (at?.idx ?? 0) - 1, end = (at?.idx ?? 0) - POLICY_REACH; at && i >= 0 && i >= end; i--) {
    if (CISCO_POLICY.test(at.lines[i])) return "DH group 22 to 24";
    if (/^\S/.test(at.lines[i]) && at.lines[i].trim() !== "!") return null; // another section began
  }
  return null;
};

/** The bits in a classic Diffie-Hellman group too small to hold today, by its modp name. */
const MODP_BITS: Record<string, number> = { modp1: 768, modp2: 1024, modp5: 1536 };

const choosesOldDh = (m: RegExpMatchArray) => !/dh_group_numbers/i.test(m[0]) && ((m.input ?? "").match(/\b(?:modp\d+(?:s\d+)?|DHGroup\d+|PFS\d+|dh_\d+_\d+)\b/gi)?.length ?? 0) >= DH_LIST ? null : "DH group 22 to 24";

/** Curves made for pairings, by the names libraries give them: bls12_381, BLS12-377, bn254, alt_bn128, bn256.G1. */
export const PAIRING = /(?<![A-Za-z0-9])(?:bls[-_]?12[-_]?(?:377|381)|bls48[-_]?581|bw6[-_]?761|(?:alt_?)?bn[-_]?(?:254|128)|bn256\.(?:G[12T]|Pair|Random\w*|ScalarBaseMult))(?![0-9])/i;

const ETH = { curve: "secp256k1" };
const CODE_AND_CONFIG: Lang[] = ["js", "python", "go", "java", "config"];

/** The hash and curve a JOSE signature name fixes: ES256 signs over SHA-256 on P-256, and so on. */
function joseHash(alg: string): { hash?: string; curve?: string } {
  const m = alg.toUpperCase().match(/^ES(256|384|512)(K?)$/);
  if (!m) return {};
  // RFC 7518 and RFC 8812 tie each ES name to one curve: ES256 is P-256, ES384 P-384, ES512 P-521, ES256K secp256k1.
  const curve = m[2] ? "secp256k1" : ({ "256": "P-256", "384": "P-384", "512": "P-521" } as Record<string, string>)[m[1]];
  return { hash: `SHA-${m[1]}`, curve };
}

/** The hash a signature name like SHA256withECDSA fixes. */
function hashIn(text: string): { hash?: string } {
  const m = text.match(/\bSHA-?(1|224|256|384|512)with/i);
  return m ? { hash: m[1] === "1" ? "SHA-1" : `SHA-${m[1]}` } : {};
}

export const CRYPTO_RULES: CryptoRule[] = [
  // ---------- Python ----------
  { id: "py-rsa-generate", langs: ["python"], pattern: /\brsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(/, algorithm: "RSA", keySize: /(?:key_size\s*=\s*|RSA\.generate\s*\(\s*)(\d{3,5})/ },
  { id: "py-rsa-padding", langs: ["python"], pattern: /\bPKCS1_OAEP\b|\bpadding\.OAEP\s*\(/, algorithm: "RSA encryption" },
  { id: "py-rsa-sign", langs: ["python"], pattern: /\bpadding\.PSS\s*\(|\bpadding\.PKCS1v15\s*\(|\bpkcs1_15\.new\s*\(/, algorithm: "RSA signature" },
  { id: "py-ec-generate", langs: ["python"], pattern: /\bec\.generate_private_key\s*\(|\bECC\.generate\s*\(|\bSigningKey\.generate\s*\(/, algorithm: "ECDSA" },
  { id: "py-ecdh", langs: ["python"], pattern: /\bec\.ECDH\s*\(/, algorithm: "ECDH" },
  { id: "py-dsa", langs: ["python"], pattern: /\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(/, algorithm: "DSA" },
  { id: "py-dh", langs: ["python"], pattern: /\bdh\.generate_parameters\s*\(/, algorithm: "DH", keySize: /\bkey_size\s*=\s*(\d{3,5})/ },
  { id: "py-ed25519", langs: ["python"], pattern: /\bEd25519PrivateKey\b/, algorithm: "Ed25519" },
  { id: "py-x25519", langs: ["python"], pattern: /\bX25519PrivateKey\b/, algorithm: "X25519" },
  { id: "py-ecdsa-sign", langs: ["python"], pattern: /\bec\.ECDSA\s*\(/, algorithm: "ECDSA" },
  { id: "py-rsa-lib", langs: ["python"], pattern: /\brsa\.newkeys\s*\(|\bRSAKey\.generate\s*\(/, algorithm: "RSA", keySize: /(?:newkeys\s*\(\s*|RSAKey\.generate\s*\(\s*(?:bits\s*=\s*)?)(\d{3,5})/ },
  // pyOpenSSL: key.generate_key(crypto.TYPE_RSA, 2048).
  { id: "py-openssl-key", langs: ["python"], pattern: /\.generate_key\s*\(\s*(?:\w+\.)?TYPE_(RSA|DSA)\b/, algorithm: (m) => m[1], keySize: /TYPE_RSA\s*,\s*(\d{3,5})/ },
  { id: "py-weak-hash", langs: ["python"], pattern: /\bhashlib\.(md5|sha1)\s*\((?!\s*\)\s*\.(?:digest_size|block_size|name)\b)|\bhashes\.(MD5|SHA1)\s*\(|hashlib\.new\s*\(\s*['"](md5|sha1)['"]/, algorithm: (m) => hashOrCipher(m[1] ?? m[2] ?? m[3] ?? "") },
  { id: "py-weak-cipher", langs: ["python"], pattern: /\balgorithms\.(TripleDES|ARC4)\s*\(|\b(DES3|DES|ARC4)\.new\s*\(/, algorithm: (m) => hashOrCipher((m[1] ?? m[2] ?? "").replace("TripleDES", "3des")) },
  // PyCryptodome hash objects: MD5.new(data), SHA1.new(), SHA.new() (the old name for SHA-1).
  { id: "py-pycryptodome-hash", langs: ["python"], needs: [".new"], pattern: /(?<![\w.])(MD5|SHA1|SHA)\.new\s*\(/, algorithm: (m) => (m[1] === "MD5" ? "MD5" : "SHA-1") },
  // An HMAC keyed with MD5: hmac.new(key, msg, hashlib.md5), digestmod="md5".
  { id: "py-hmac-md5", langs: ["python"], needs: ["hmac.", "HMAC."], pattern: /\bhmac\.(?:new|digest)\s*\([^)]*(?:\bhashlib\.md5\b(?!\s*\()|['"]md5['"])/i, algorithm: "MD5" },
  // The ssl module and pyOpenSSL pinned to an old protocol: ssl.PROTOCOL_TLSv1, minimum_version = ssl.TLSVersion.TLSv1, SSL.TLSv1_METHOD.
  { id: "py-tls-old", langs: ["python"], needs: ["PROTOCOL_", "_version", "_METHOD"], pattern: /\bPROTOCOL_(?:SSLv2|SSLv3|TLSv1(?:_1)?)\b|\b(?:minimum|maximum)_version\s*=\s*(?:ssl\.)?TLSVersion\.(?:SSLv3|TLSv1(?:_1)?)\b|\b(?:SSLv2|SSLv3|TLSv1(?:_1)?)_METHOD\b/, algorithm: (m) => (onlyNamesProtocol(m) ? null : "TLS 1.0/1.1") },
  { id: "py-tls-ciphers", langs: ["python"], needs: ["set_ciphers"], pattern: /\bset_ciphers\s*\(\s*['"]([^'"]+)['"]/, algorithm: (m) => (weakCiphers(m[1]).length ? "Weak TLS ciphers" : null) },
  { id: "py-ecb", langs: ["python"], pattern: /\bmodes\.ECB\s*\(|\bMODE_ECB\b/, algorithm: "ECB mode" },

  // ---------- JavaScript / TypeScript ----------
  { id: "js-generate-keypair", langs: ["js"], pattern: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`]([a-z0-9-]+)['"`]/i, algorithm: (m) => keyType(m[1]), keySize: /modulusLength\s*:\s*(\d{3,5})/ },
  { id: "js-ecdh", langs: ["js"], pattern: /\bcreateECDH\s*\(/, algorithm: "ECDH" },
  { id: "js-dh", langs: ["js"], pattern: /\b(?:create|get)DiffieHellman(?:Group)?\s*\((?:\s*(?:['"`](modp\d+)['"`]|(\d{3,5})(?=\s*[,)])))?/, algorithm: "DH", detail: (m) => ({ keySize: m[1] ? MODP_BITS[m[1]] : m[2] ? Number(m[2]) : undefined }) },
  { id: "js-webcrypto", langs: ["js"], pattern: /name\s*:\s*['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"`]/, algorithm: (m) => ({ "RSA-OAEP": "RSA encryption", "RSASSA-PKCS1-v1_5": "RSA signature", "RSA-PSS": "RSA signature" } as Record<string, string>)[m[1]] ?? keyType(m[1]), keySize: /modulusLength\s*:\s*(\d{3,5})/ },
  { id: "js-jwt-alg", langs: ["js"], pattern: /\balgorithms?\s*:\s*\[?\s*['"`]((?:RS|PS|ES)(?:256|384|512)|EdDSA)['"`]/, algorithm: (m) => (m[1].startsWith("ES") ? "ECDSA" : m[1] === "EdDSA" ? "Ed25519" : "RSA signature"), detail: (m) => joseHash(m[1]) },
  // Signing and key encryption by name, as JWT, JOSE and signing libraries spell them.
  { id: "js-sign-rsa", langs: ["js"], pattern: /\b(?:createSign|createVerify)\s*\(\s*['"`](?:RSA-SHA|sha\d+WithRSAEncryption)/i, algorithm: "RSA signature" },
  { id: "js-sign-ecdsa", langs: ["js"], pattern: /\b(?:createSign|createVerify)\s*\(\s*['"`]ecdsa-with-SHA/i, algorithm: "ECDSA" },
  { id: "js-sign-dsa", langs: ["js"], pattern: /\b(?:createSign|createVerify)\s*\(\s*['"`](?:id-)?dsa(?:['"`]|-sha|-with-sha|WithSHA)/i, algorithm: "DSA" },
  { id: "js-rsa-encrypt", langs: ["js"], pattern: /\b(?:publicEncrypt|privateDecrypt)\s*\(|\bRSA_PKCS1_OAEP_PADDING\b/, algorithm: "RSA encryption" },
  { id: "js-jwk-kty", langs: ["js"], pattern: /\bkty\s*:\s*['"`](RSA|EC|OKP)['"`]/, algorithm: (m) => jwkAlgorithm(m[1], m.input ?? ""), detail: (m) => ({ curve: curveIn(m.input ?? "") }) },
  { id: "js-jwk-crv", langs: ["js"], pattern: /\bcrv\s*:\s*['"`](P-256|P-384|P-521|secp256k1|Ed25519|Ed448|X25519|X448)['"`]/, algorithm: (m) => (/^(Ed|X)/.test(m[1]) ? m[1] : "EC"), detail: (m) => ({ curve: curveIn(m[1]) }) },
  { id: "js-elliptic", langs: ["js"], pattern: /\bnew\s+(?:elliptic\.)?(?:EC|ec|eddsa)\s*\(\s*['"`](secp256k1|p256|p384|p521|curve25519|ed25519)['"`]/, algorithm: (m) => (m[1] === "ed25519" ? "Ed25519" : m[1] === "curve25519" ? "X25519" : "ECDSA") },
  { id: "js-noble-curves", langs: ["js"], pattern: /['"`]@noble\/curves\/(secp256k1|p256|p384|p521|nist|ed25519|ed448)(?:\.js)?['"`]/, algorithm: (m) => (m[1] === "ed25519" ? (/\bx25519\b/.test(m.input ?? "") ? "X25519" : "Ed25519") : m[1] === "ed448" ? (/\bx448\b/.test(m.input ?? "") ? "X448" : "Ed448") : "ECDSA") },
  // The same library's key exchange, which the import line can't show for the P curves and secp256k1.
  { id: "js-noble-exchange", langs: ["js"], pattern: /\b(secp256k1|p256|p384|p521|x25519|x448)\.getSharedSecret\s*\(/, algorithm: (m) => (m[1] === "x25519" ? "X25519" : m[1] === "x448" ? "X448" : "ECDH"), detail: (m) => ({ curve: curveIn(m[1]) }) },
  { id: "js-tweetnacl", langs: ["js"], pattern: /\bnacl\.(sign|box)(?:\.keyPair)?\s*\(/, algorithm: (m) => (m[1] === "sign" ? "Ed25519" : "X25519") },
  { id: "jwt-alg-name", langs: ["js", "python", "java", "go"], pattern: /['"`]((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA)['"`]/, algorithm: (m) => (m[1].startsWith("ES") ? "ECDSA" : m[1] === "EdDSA" ? "Ed25519" : "RSA signature"), detail: (m) => joseHash(m[1]) },
  { id: "jose-key-encryption", langs: ["js", "python", "java", "go"], pattern: /['"`](RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)['"`]/, algorithm: (m) => (m[1].startsWith("ECDH") ? "ECDH" : "RSA encryption") },
  // A TLS group list in code replaces the library default, which in current Node.js includes hybrid ML-KEM.
  { id: "js-tls-ecdh-curve", langs: ["js"], pattern: /\becdhCurve\s*:\s*['"`]([^'"`]+)['"`]/, algorithm: (m) => (groupsLackMlkem(m[1]) ? "TLS key exchange" : null) },
  { id: "js-forge-rsa", langs: ["js"], pattern: /\bpki\.rsa\.(?:generateKeyPair|createKeyPairAsync)\s*\(/, algorithm: "RSA", keySize: /generateKeyPair\s*\(\s*(?:\{\s*bits\s*:\s*)?(\d{3,5})/ },
  { id: "js-node-rsa", langs: ["js"], pattern: /\bnew\s+NodeRSA\s*\(/, algorithm: "RSA", keySize: /\bb\s*:\s*(\d{3,5})/ },
  { id: "js-weak-hash", langs: ["js"], pattern: /\bcreateHash\s*\(\s*['"`](md5|sha1)['"`]|\bcreateHmac\s*\(\s*['"`](md5|sha1)['"`]|\bsubtle\.digest\s*\(\s*['"`](SHA-1)['"`]/i, algorithm: (m) => hashOrCipher(m[1] ?? m[2] ?? m[3]) },
  { id: "js-weak-cipher", langs: ["js"], pattern: /\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*['"`]((?:des[a-z0-9-]*)|(?:rc4[a-z0-9-]*)|(?:aes-\d+-ecb))['"`]/i, algorithm: (m) => hashOrCipher(m[1]) },
  // crypto-js: CryptoJS.MD5(x), CryptoJS.TripleDES.encrypt(...), mode: CryptoJS.mode.ECB.
  { id: "js-cryptojs-hash", langs: ["js"], needs: ["CryptoJS."], pattern: /\bCryptoJS\.(MD5|SHA1|HmacMD5)\s*\(/, algorithm: (m) => (m[1] === "SHA1" ? "SHA-1" : "MD5") },
  { id: "js-cryptojs-cipher", langs: ["js"], needs: ["CryptoJS."], pattern: /\bCryptoJS\.(TripleDES|DES|RC4Drop|RC4)\.(?:en|de)crypt\s*\(|\bCryptoJS\.mode\.(ECB)\b/, algorithm: (m) => (m[2] ? "ECB mode" : m[1] === "TripleDES" ? "3DES" : m[1] === "DES" ? "DES" : "RC4") },
  // The md5 and sha1 packages, called as plain functions: md5(password). A function of that name being defined is not a use.
  { id: "js-hash-package", langs: ["js"], needs: ["md5", "sha1"], pattern: /(?<![\w$.])(md5|sha1)\s*\((?!\s*\))/, algorithm: (m) => (/\bfunction\s+(?:md5|sha1)\b|^\s*(?:export\s+)?(?:async\s+)?(?:md5|sha1)\s*\([^)]*\)\s*(?::\s*[\w<>\[\]]+\s*)?\{/.test(m.input ?? "") ? null : hashOrCipher(m[1])) },
  // Node's TLS options pinned to an old protocol: minVersion: "TLSv1", secureProtocol: "TLSv1_method".
  { id: "js-tls-old", langs: ["js"], needs: ["Version", "secureProtocol", "DEFAULT_MIN_VERSION"], pattern: /\b(?:minVersion|maxVersion)\s*[:=]\s*['"`]TLSv1(?:\.1)?['"`]|\bsecureProtocol\s*[:=]\s*['"`](?:SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method['"`]|\bDEFAULT_MIN_VERSION\s*=\s*['"`]TLSv1(?:\.1)?['"`]/, algorithm: "TLS 1.0/1.1" },
  { id: "js-tls-ciphers", langs: ["js"], needs: ["ciphers"], pattern: /\bciphers\s*:\s*['"`]([A-Za-z0-9_:!+@=-]+)['"`]/, algorithm: (m) => (weakCiphers(m[1]).length ? "Weak TLS ciphers" : null) },

  // ---------- Go ----------
  { id: "go-rsa", langs: ["go"], pattern: /\brsa\.GenerateKey\s*\(/, algorithm: "RSA", keySize: /GenerateKey\s*\([^,]+,\s*(\d{3,5})/ },
  { id: "go-rsa-encrypt", langs: ["go"], pattern: /\brsa\.(?:En|De)crypt(?:OAEP|PKCS1v15)\s*\(/, algorithm: "RSA encryption" },
  { id: "go-rsa-sign", langs: ["go"], pattern: /\brsa\.(?:Sign|Verify)(?:PSS|PKCS1v15)\s*\(/, algorithm: "RSA signature" },
  // Reading or writing a key in a fixed format says which algorithm it is.
  { id: "go-x509-key", langs: ["go"], pattern: /\bx509\.(?:Parse|Marshal)(PKCS1|EC)(?:Private|Public)Key\s*\(/, algorithm: (m) => (m[1] === "EC" ? "ECDSA" : "RSA") },
  { id: "go-x509-sigalg", langs: ["go"], pattern: /\bx509\.(?:(?:MD5|SHA1|SHA256|SHA384|SHA512)With(RSA)(?:PSS)?|(ECDSA)WithSHA\d+|Pure(Ed25519)|(DSA)WithSHA\d+)\b/, algorithm: (m) => (m[1] ? "RSA signature" : m[2] ? "ECDSA" : m[3] ? "Ed25519" : "DSA") },
  { id: "go-ssh-hostkey", langs: ["go"], pattern: /\bssh\.(?:KeyAlgo|SigAlgo)(RSA|DSA|ED25519|SKED25519|ECDSA\d+|SKECDSA\d+)\w*\b/, algorithm: (m) => (m[1] === "RSA" ? "RSA signature" : m[1] === "DSA" ? "DSA" : /ED25519/.test(m[1]) ? "Ed25519" : "ECDSA") },
  // An SSH key exchange list in code replaces the library default; without a hybrid method it has no quantum-safe option.
  { id: "go-ssh-kex", langs: ["go"], pattern: /\bKeyExchanges\s*:\s*\[\]string\s*\{([^}]*)\}/, algorithm: (m) => (/mlkem|sntrup/i.test(m[1]) || !m[1].trim() ? null : "SSH key exchange") },
  { id: "go-ecdsa", langs: ["go"], pattern: /\becdsa\.(?:GenerateKey|Sign|SignASN1)\s*\(/, algorithm: "ECDSA" },
  { id: "go-ecdh", langs: ["go"], pattern: /\becdh\.(P256|P384|P521|X25519)\s*\(/, algorithm: (m) => (m[1] === "X25519" ? "X25519" : "ECDH") },
  { id: "go-ed25519", langs: ["go"], pattern: /\bed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\s*\(/, algorithm: "Ed25519" },
  { id: "go-jwt-method", langs: ["go"], pattern: /\bjwt\.SigningMethod(RS|PS|ES)(?:256|384|512)\b|\bjwt\.SigningMethod(EdDSA|Ed25519)\b/, algorithm: (m) => (m[2] ? "Ed25519" : m[1] === "ES" ? "ECDSA" : "RSA signature") },
  { id: "go-dsa", langs: ["go"], pattern: /\bdsa\.(?:GenerateKey|GenerateParameters|Sign|Verify)\s*\(/, algorithm: "DSA" },
  { id: "go-weak-hash", langs: ["go"], pattern: /\b(md5|sha1)\.(?:New|Sum)\s*\(|\bhmac\.New\s*\(\s*(md5)\.New\b/, algorithm: (m) => hashOrCipher(m[1] ?? m[2]) },
  { id: "go-weak-cipher", langs: ["go"], pattern: /\bdes\.(NewCipher|NewTripleDESCipher)\s*\(|\brc4\.NewCipher\s*\(/, algorithm: (m) => (m[1] === "NewTripleDESCipher" ? "3DES" : m[1] ? "DES" : "RC4") },
  // A TLS curve list that leaves out the hybrid ML-KEM group turns off Go's post-quantum default (Go 1.24+).
  { id: "go-tls-curves", langs: ["go"], pattern: /(?<!MLKEM.*)\btls\.(X25519|CurveP256|CurveP384|CurveP521)\b(?!.*MLKEM)/, algorithm: "TLS key exchange" },
  { id: "go-tls-weak-cipher", langs: ["go"], pattern: /\btls\.TLS_\w*?_WITH_(?:RC4|3DES|DES|NULL)_\w*/, algorithm: "Weak TLS ciphers" },
  { id: "go-tls-old", langs: ["go"], pattern: /\b(?:MinVersion|MaxVersion)\s*[:=]\s*tls\.Version(?:SSL30|TLS1[01])\b/, algorithm: "TLS 1.0/1.1" },

  // ---------- Java / Kotlin ----------
  { id: "java-keypairgen", langs: ["java"], pattern: /KeyPairGenerator\.getInstance\s*\(\s*"([A-Za-z0-9]+)"/, algorithm: (m) => keyType(m[1]) },
  // KeyFactory turns encoded bytes into a key of that type (SecretKeyFactory is symmetric and stays out).
  { id: "java-keyfactory", langs: ["java"], pattern: /(?<![A-Za-z])KeyFactory\.getInstance\s*\(\s*"([A-Za-z0-9]+)"/, algorithm: (m) => keyType(m[1]) },
  // A signature or key name handed back or stored for later, like return "SHA256withECDSA"; getInstance lines have their own rules.
  { id: "java-signature-name", langs: ["java"], pattern: /(?<!getInstance\s*\(\s*)"[A-Za-z0-9]*with(RSA|ECDSA|DSA)(?:andMGF1)?"/, algorithm: (m) => (m[1] === "RSA" ? "RSA signature" : m[1]), detail: (m) => hashIn(m[0]) },
  { id: "java-eddsa-name", langs: ["java"], pattern: /(?<!getInstance\s*\(\s*)"(Ed25519|Ed448)"/, algorithm: (m) => m[1] },
  { id: "java-keyagreement", langs: ["java"], pattern: /KeyAgreement\.getInstance\s*\(\s*"([A-Za-z0-9]+)"/, algorithm: (m) => (keyType(m[1]) === "ECDSA" ? "ECDH" : keyType(m[1])) },
  { id: "java-signature", langs: ["java"], pattern: /Signature\.getInstance\s*\(\s*"[A-Za-z0-9]*with(RSA|ECDSA|DSA)[A-Za-z0-9/]*"/, algorithm: (m) => (m[1] === "RSA" ? "RSA signature" : m[1]), detail: (m) => hashIn(m[0]) },
  { id: "java-signature-ed", langs: ["java"], pattern: /Signature\.getInstance\s*\(\s*"(Ed25519|Ed448|EdDSA)"/, algorithm: (m) => (m[1] === "Ed448" ? "Ed448" : "Ed25519") },
  { id: "java-cipher-rsa", langs: ["java"], pattern: /Cipher\.getInstance\s*\(\s*"RSA[^"]*"/, algorithm: "RSA encryption" },
  { id: "java-weak-cipher", langs: ["java"], pattern: /Cipher\.getInstance\s*\(\s*"((?:DESede|DES|RC4|ARCFOUR)[^"]*|AES\/ECB[^"]*|AES")/, algorithm: (m) => (m[1] === 'AES"' || m[1] === "AES" ? "ECB mode" : hashOrCipher(m[1].split("/")[0]) ?? hashOrCipher(m[1])) },
  { id: "java-jwt-alg", langs: ["java"], pattern: /\b(?:SignatureAlgorithm|JWSAlgorithm|Jwts\.SIG)\.(RS|PS|ES)(?:256|384|512)\b|\bAlgorithm\.(RSA|ECDSA)(?:256|384|512)\s*\(/, algorithm: (m) => (m[1] === "ES" || m[2] === "ECDSA" ? "ECDSA" : "RSA signature") },
  { id: "java-tls-old", langs: ["java"], pattern: /\bSSLContext\.getInstance\s*\(\s*"(?:SSLv3|TLSv1|TLSv1\.1)"|\bsetEnabledProtocols\s*\(.*"(?:SSLv3|TLSv1|TLSv1\.1)"/, algorithm: "TLS 1.0/1.1" },
  // Old protocols switched on for the whole JVM: System.setProperty("https.protocols", "TLSv1,TLSv1.1").
  { id: "java-tls-property", langs: ["java"], needs: ["protocols"], pattern: /"(?:https\.protocols|jdk\.tls\.(?:client|server)\.protocols)"\s*,\s*"[^"]*\b(?:SSLv3|TLSv1(?:\.1)?)(?![.\d])/, algorithm: "TLS 1.0/1.1" },
  { id: "java-tls-groups", langs: ["java"], pattern: /["']jdk\.tls\.namedGroups["']\s*,\s*["']([^"']+)["']/, algorithm: (m) => (groupsLackMlkem(m[1]) ? "TLS key exchange" : null) },
  { id: "java-weak-hash", langs: ["java"], pattern: /MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)"/, algorithm: (m) => hashOrCipher(m[1]) },
  // Commons Codec, Spring and Guava helpers, and an HMAC keyed with MD5.
  { id: "java-digestutils", langs: ["java"], needs: ["DigestUtils."], pattern: /\bDigestUtils\.(?:get)?(md5|sha1|sha)(?![0-9])\w*\s*\(/i, algorithm: (m) => (m[1].toLowerCase() === "md5" ? "MD5" : "SHA-1") },
  { id: "java-guava-hash", langs: ["java"], needs: ["Hashing."], pattern: /\bHashing\.(md5|sha1)\s*\(\s*\)/, algorithm: (m) => hashOrCipher(m[1]) },
  { id: "java-hmac-md5", langs: ["java"], needs: ["Mac.getInstance"], pattern: /Mac\.getInstance\s*\(\s*"HmacMD5"/i, algorithm: "MD5" },
  // A DES, 3DES or RC4 key made or loaded, wherever the cipher itself is named.
  { id: "java-weak-key", langs: ["java"], needs: [".getInstance"], pattern: /\b(?:SecretKeyFactory|KeyGenerator)\.getInstance\s*\(\s*"(DESede|DES|RC4|ARCFOUR)"/, algorithm: (m) => hashOrCipher(m[1]) },
  { id: "java-keysize", langs: ["java"], pattern: /\.initialize\s*\(\s*(\d{3,4})\s*(?:\)|,(?!\s*\d))/, algorithm: (m) => (Number(m[1]) < 2048 && Number(m[1]) >= 512 ? "RSA" : null), keySize: /\.initialize\s*\(\s*(\d{3,4})/ },

  { id: "old-dh-group", langs: ["js", "python", "go", "java", "config"], needs: ["modp1024s160", "modp2048s2", "dh_1024_160", "dh_2048_2", "DHGroup2", "PFS2", "dh_group_numbers", "dh2", "pfs", "dhgrp", "dh-group"], pattern: OLD_DH, algorithm: choosesOldDh },
  { id: "old-dh-group-cisco", langs: ["config"], needs: ["group"], pattern: CISCO_GROUP, algorithm: inCiscoPolicy },

  // ---------- JSON Web Keys, JOSE and JWT settings in data and config ----------
  // A JWKS or a single JWK as JSON: in a .json file, a config file, or a string in code.
  { id: "jwk-kty", langs: CODE_AND_CONFIG, pattern: /["']kty["']\s*:\s*["'](RSA|EC|OKP)["']/, algorithm: (m) => jwkAlgorithm(m[1], m.input ?? ""), detail: (m) => ({ curve: curveIn(m.input?.match(/["']crv["']\s*:\s*["']([^"']+)["']/)?.[1] ?? "") }) },
  { id: "jwk-crv", langs: CODE_AND_CONFIG, pattern: /["']crv["']\s*:\s*["'](P-256|P-384|P-521|secp256k1|Ed25519|Ed448|X25519|X448)["']/, algorithm: (m) => (/^(Ed|X)/.test(m[1]) ? m[1] : "EC"), detail: (m) => ({ curve: curveIn(m[1]) }) },
  // Signing algorithms named in settings: alg, algorithms, JWT_ALGORITHM, id_token_signing_alg_values_supported.
  { id: "config-jose-alg", langs: ["config"], pattern: /(?:^|[\s"'{,])(?:alg|algorithms?|[A-Za-z_]*(?:jwt|jws|token|signing)[_-]?alg(?:orithms?)?(?:_values_supported)?)["']?\s*[:=]\s*\[?\s*["']?((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA)(?![A-Za-z0-9])/i, algorithm: (m) => (m[1].toUpperCase().startsWith("ES") ? "ECDSA" : m[1] === "EdDSA" ? "Ed25519" : "RSA signature"), detail: (m) => (/^ES/i.test(m[1]) ? { curve: { "256": "P-256", "384": "P-384", "512": "P-521", "256K": "secp256k1" }[m[1].slice(2).toUpperCase()], ...joseHash(m[1]) } : {}) },
  { id: "config-jose-enc", langs: ["config"], pattern: /(?:^|[\s"'{,])(?:alg|[A-Za-z_]*(?:key[_-]?management|encryption)[_-]?alg(?:orithms?)?(?:_values_supported)?)["']?\s*[:=]\s*\[?\s*["']?(RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)(?![A-Za-z0-9-])/i, algorithm: (m) => (m[1].startsWith("ECDH") ? "ECDH" : "RSA encryption") },

  // ---------- Ethereum-style signatures: EIP-712, EIP-3009, EIP-2612, eth_sign (all ECDSA over secp256k1) ----------
  { id: "eth-eip712", langs: CODE_AND_CONFIG, pattern: /\beth_signTypedData(?:_v[134])?\b|\b_?signTypedData(?:_v4)?\s*\(|\b(?:verify|recover)TypedData(?:Address)?\s*\(|\brecoverTypedSignature(?:_v4)?\s*\(|\bhashTypedData(?:V4)?\s*\(|\bEIP712Domain\b|\b(?:encode|sign)_typed_data\s*\(/, algorithm: "ECDSA", detail: () => ETH },
  { id: "eth-eip3009", langs: CODE_AND_CONFIG, pattern: /\b(?:[Tt]ransfer|[Rr]eceive)WithAuthorization\b/, algorithm: "ECDSA", detail: () => ETH },
  { id: "eth-eip2612", langs: CODE_AND_CONFIG, pattern: /\bPERMIT_TYPEHASH\b|\bsignERC2612Permit\s*\(|["']Permit\(address owner,address spender/, algorithm: "ECDSA", detail: () => ETH },
  // eth_account (Python). Account.create alone is also how ORMs add a row, so only its own forms count.
  { id: "eth-account", langs: ["python"], pattern: /\bAccount\.(?:sign_message|recover_message|sign_transaction|from_key)\s*\(|\bAccount\.create\s*\(\s*(?:\)|['"]|extra_entropy\s*=)|\beth\.account\.(?:sign_message|sign_transaction|recover_message)\s*\(/, algorithm: "ECDSA", detail: () => ETH },
  { id: "eth-sign", langs: ["js", "python", "java"], pattern: /\beth_sign\b|\bpersonal_sign\b|\b(?:wallet|signer|account)\.sign(?:Message|Transaction)\s*\(|\b(?:ethers|utils)\.(?:verifyMessage|recoverAddress)\s*\(|\brecover(?:Message)?Address\s*\(|\becrecover\s*\(|\bSign\.(?:signMessage|signPrefixedMessage|signedMessageToKey|signedPrefixedMessageToKey)\s*\(|\bKeys\.createEcKeyPair\s*\(/, algorithm: "ECDSA", detail: () => ETH },
  { id: "eth-go", langs: ["go"], pattern: /\bcrypto\.(?:Sign|Ecrecover|SigToPub|VerifySignature|HexToECDSA|GenerateKey)\s*\(/, algorithm: (m) => (/crypto\.GenerateKey/.test(m[0]) && !/ethereum|secp256k1/i.test(m.input ?? "") ? null : "ECDSA"), detail: () => ETH },
  { id: "secp256k1-lib", langs: ["js", "python", "go", "java"], pattern: /\bsecp256k1\.(?:sign|verify|ecdsaSign|ecdsaVerify|ecdsaRecover|getPublicKey|recoverPublicKey|publicKeyCreate|schnorr)\b|\bec\.SECP256K1\s*\(|\bcoincurve\.PrivateKey\s*\(|\bSECP256k1\b|\bbtcec\.(?:NewPrivateKey|PrivKeyFromBytes|ParsePubKey)\s*\(/, algorithm: "ECDSA", detail: () => ETH },

  // ---------- Pairing-based curves, on the agencies' list of December 30, 2026 to replace at once ----------
  { id: "pairing-curve", langs: CODE_AND_CONFIG, pattern: PAIRING, algorithm: "Pairing-based curve" },
  // Libraries whose calls don't name the curve. SM9 is built on pairings throughout, and blst does BLS12-381 only.
  { id: "pairing-library", langs: ["js", "python", "go", "java"], needs: ["sm9.", "blst.", "SM9"], pattern: /\bsm9\.(?:Generate|Sign|Verify|Encrypt|Decrypt|Wrap|Unwrap|Encapsulate|Decapsulate)\w*\s*\(|\bblst\.(?:SecretKey|P[12](?:_Affine|Affine|Aggregate)?|Pairing|KeyGen)\b|\bnew\s+SM9(?:Signer|Engine|KeyPairGenerator)\s*\(/, algorithm: "Pairing-based curve" },
  // Python's py_ecc names its curve on the import line, so the calls count only in a file that has one.
  { id: "pairing-py-ecc", langs: ["python"], needs: ["pairing", ".Sign", "Verify", "SkToPk", ".Aggregate"], pattern: /(?<!\w)(?:pairing|G2(?:ProofOfPossession|Basic|MessageAugmentation)\.(?:Sign|Verify|SkToPk|Aggregate|AggregateVerify|FastAggregateVerify)|bls\w*\.(?:Sign|Verify|SkToPk|AggregateVerify|FastAggregateVerify))\s*\(/, algorithm: (_, at) => (at?.lines.some((l) => /^\s*(?:from|import)\s+py_ecc\b/.test(l)) ? "Pairing-based curve" : null) },

  // ---------- SIKE and SIDH, post-quantum methods broken in 2022 ----------
  { id: "sike-name", langs: CODE_AND_CONFIG, pattern: SIKE_NAME, algorithm: sikeKind },
  { id: "sike-java", langs: ["java"], pattern: /\bSIKE(?:Parameter(?:s|Spec)|KeyPairGenerator|KeyGenerationParameters|KEM(?:Generator|Extractor)|PublicKey|PrivateKey|KeyGenParameterSpec)\b|\bgetInstance\s*\(\s*"SIKE"/, needs: ["SIKE"], algorithm: "SIKE" },
  // Import lines aren't findings for any method, so these are the calls the two libraries are used through.
  { id: "sike-go", langs: ["go"], pattern: /\bsidh\.New(?:Sike(?:434|503|751)|PrivateKey|PublicKey)\s*\(/, needs: ["sidh."], algorithm: "SIKE" },
  { id: "sike-js", langs: ["js"], pattern: /\bsidh\.(?:keyPair|encrypt|decrypt)\s*\(/, needs: ["sidh."], algorithm: "SIKE" },

  // ---------- Config, keys, certificates (any file) ----------
  { id: "ssh-public-key", langs: ["any"], pattern: /\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+|ssh-ed25519) (AAAA[0-9A-Za-z+/]{20,}={0,2})/, algorithm: (m) => ({ "ssh-rsa": "RSA signature", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519" } as Record<string, string>)[m[1]] ?? "ECDSA", detail: (m) => sshKeyDetail(m[1], m[2]) },
  // DSA as a host or sign-in key in SSH's own settings. A list that starts with "-" takes methods away.
  { id: "ssh-dsa-setting", langs: ["any"], needs: ["ssh-dss"], pattern: /^\s*(?:HostKeyAlgorithms|PubkeyAccepted(?:Algorithms|KeyTypes)|HostbasedAccepted(?:Algorithms|KeyTypes)|CASignatureAlgorithms)[\s=]+(?!-)\S*\bssh-dss\b/i, algorithm: "DSA" },
];

export function langFor(path: string): Lang | null {
  const p = path.toLowerCase();
  if (/\.(py|pyw)$/.test(p)) return "python";
  if (/\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/.test(p)) return "js";
  if (/\.go$/.test(p)) return "go";
  if (/\.(java|kt|kts|scala)$/.test(p)) return "java";
  if (/(\.conf|\.cfg|\.ini|\.ya?ml|\.toml|\.tf|\.json|\.env|nginx[^/]*|httpd[^/]*|dockerfile[^/]*|containerfile[^/]*|\.hcl|\.tfvars|\.template|\.properties)$/.test(p)) return "config";
  if (/\.(pem|key|crt|cer|pub|txt|sh|md)$/.test(p) || /(^|\/)(authorized_keys|known_hosts|id_[a-z0-9]+|sshd?_config)$/.test(p) || /(^|\/)sshd?_config\.d\/[^/]+$/.test(p)) return "any";
  return null;
}
