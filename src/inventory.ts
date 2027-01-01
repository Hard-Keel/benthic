// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The full encryption inventory: every algorithm the code uses, not only the ones to fix.
// Findings cover what quantum computers will break or what is weak now. This records the rest
// (AES, ChaCha20, SHA-2, SHA-3, HMAC, key derivation, and post-quantum algorithms) with key length,
// mode and what it's used for, so the CBOM is a complete list. Nothing here changes the grade.

import { langFor, SIKE_BROKEN, SIKE_NAME, sikeKind, type Lang } from "./rules.ts";
import { COMMENT_LINE, stripTrailingComment } from "./comments.ts";
import { inDetectionTable, inProse, isTranslationFile } from "./prose.ts";
import { latticeLevelCaution } from "./agility.ts";
import { couldMatch, runEnd } from "./prefilter.ts";

export type InventoryPrimitive = "block-cipher" | "ae" | "hash" | "mac" | "kdf" | "kem" | "signature";
/** CycloneDX 1.6 cryptoFunctions. */
export type CryptoFunction = "encrypt" | "decrypt" | "digest" | "tag" | "keyderive" | "encapsulate" | "decapsulate" | "sign" | "verify" | "keygen";

export interface InventoryItem {
  algorithm: string; // "AES-256-GCM", "SHA-256", "HMAC-SHA256", "PBKDF2-SHA256", "ML-KEM-768"
  family: string; // "AES", "SHA-2", "HMAC", "PBKDF2", "ML-KEM"
  primitive: InventoryPrimitive;
  functions: CryptoFunction[];
  keySize?: number; // key length in bits (ciphers), or output length (hashes), when the code says
  mode?: string; // "gcm", "cbc", "ctr", "ccm"
  /** NIST post-quantum security category (1-5) where one is defined for this algorithm and size. */
  nistQuantumLevel?: number;
  note?: string;
  /** Something worth a look that doesn't change the grade, like a parameter set with a thinner margin. */
  caution?: string;
  /** How the CBOM marks it. Unset means "ok", or "quantum-safe" for post-quantum families. */
  risk?: "check" | "quantum-safe" | "quantum-vulnerable";
  file: string;
  line: number; // 1-based
}

interface InvRule {
  id: string;
  langs: Lang[];
  /** Also run on code in other languages (C, C++, Rust, C#, Swift): for names that read the same in every language. */
  native?: boolean;
  pattern: RegExp;
  item: (m: RegExpMatchArray, line: string) => Omit<InventoryItem, "file" | "line"> | null;
}

const CIPHER_FNS: CryptoFunction[] = ["encrypt", "decrypt"];

/** AES with a known key size and mode. */
function aes(bits: number | undefined, mode: string | undefined): Omit<InventoryItem, "file" | "line"> | null {
  const m = mode?.toLowerCase();
  if (m === "ecb") return null; // a finding already covers ECB
  const ae = m === "gcm" || m === "ccm" || m === "siv" || m === "ocb" || m === "gcm-siv";
  const name = `AES${bits ? `-${bits}` : ""}${m ? `-${m.toUpperCase()}` : ""}`;
  return {
    algorithm: name,
    family: "AES",
    primitive: ae ? "ae" : "block-cipher",
    functions: CIPHER_FNS,
    ...(bits ? { keySize: bits, nistQuantumLevel: bits === 128 ? 1 : bits === 192 ? 3 : bits === 256 ? 5 : undefined } : {}),
    ...(m ? { mode: m } : {}),
    ...(bits === 128 ? { note: "Fine today. Prefer AES-256 for data that must stay secret for decades." } : {}),
    ...(!ae && m === "cbc" ? { note: "CBC has no built-in integrity check. Prefer GCM, or add an HMAC." } : {}),
  };
}

/** SHA-2 and SHA-3 by any common spelling: sha256, SHA-384, sha3_256, SHA3-512. */
function sha(word: string): Omit<InventoryItem, "file" | "line"> | null {
  const w = word.toLowerCase().replace(/[^a-z0-9]/g, "");
  const s3 = w.match(/^sha3(224|256|384|512)$/);
  if (s3) {
    const bits = Number(s3[1]);
    return { algorithm: `SHA3-${bits}`, family: "SHA-3", primitive: "hash", functions: ["digest"], keySize: bits, ...level(bits) };
  }
  const s2 = w.match(/^sha(224|256|384|512)(?:224|256)?$/);
  if (s2) {
    const bits = Number(s2[1]);
    const name = /^sha512(224|256)$/.test(w) ? `SHA-512/${w.slice(6)}` : `SHA-${bits}`;
    return { algorithm: name, family: "SHA-2", primitive: "hash", functions: ["digest"], keySize: bits, ...level(bits) };
  }
  if (/^blake2[bs]/.test(w)) return { algorithm: w.startsWith("blake2b") ? "BLAKE2b" : "BLAKE2s", family: "BLAKE2", primitive: "hash", functions: ["digest"] };
  if (w === "blake3") return { algorithm: "BLAKE3", family: "BLAKE3", primitive: "hash", functions: ["digest"] };
  return null;
}

/** NIST defines categories 2 and 4 by SHA-256 and SHA-384 collision search. */
function level(bits: number): { nistQuantumLevel?: number } {
  return bits === 256 ? { nistQuantumLevel: 2 } : bits === 384 ? { nistQuantumLevel: 4 } : {};
}

/** "SHA-256" -> "SHA256" as HMAC and PBKDF2 names spell it; "SHA3-256" stays. */
const short = (alg: string) => alg.replace(/^SHA-/, "SHA");

function hmac(hashWord: string): Omit<InventoryItem, "file" | "line"> | null {
  const h = sha(hashWord);
  if (!h) return null; // HMAC-MD5 and HMAC-SHA1 are findings already
  return { algorithm: `HMAC-${short(h.algorithm)}`, family: "HMAC", primitive: "mac", functions: ["tag"] };
}

function kdf(name: string, hashWord?: string): Omit<InventoryItem, "file" | "line"> {
  const h = hashWord ? sha(hashWord) : null;
  return { algorithm: h ? `${name}-${short(h.algorithm)}` : name, family: name, primitive: "kdf", functions: ["keyderive"] };
}

const CHACHA: Omit<InventoryItem, "file" | "line"> = { algorithm: "ChaCha20-Poly1305", family: "ChaCha20", primitive: "ae", functions: CIPHER_FNS, keySize: 256 };

/** "aes-256-gcm", "aes256", "aes-128-cbc", "id-aes256-GCM" */
function aesName(s: string): Omit<InventoryItem, "file" | "line"> | null {
  const m = s.toLowerCase().match(/aes[-_]?(128|192|256)?(?:[-_/](gcm-siv|gcm|cbc|ctr|ccm|cfb|ofb|ecb|siv|ocb|wrap))?/);
  if (!m) return null;
  return aes(m[1] ? Number(m[1]) : undefined, m[2]);
}

const NUM = (s: string | undefined) => (s ? Number(s) : undefined);

// ---------- Stateful hash-based signatures (LMS/HSS and XMSS/XMSS^MT, NIST SP 800-208) ----------

const STATEFUL_NOTE = "Stateful: each one-time key signs once. Never restore the signing state from a backup or share it between machines.";
const SHA2_MARGIN =
  "The SHA-256 parameter sets have a thinner margin than their nominal level against multi-target attacks, as discussed on the IETF CFRG and NIST pqc-forum lists. Experts there call this certificational, not a practical break. Prefer the SHAKE256 sets in new designs; existing ones need no rush.";
const PREHASH = "For long messages, sign a fixed-length hash of the message (such as SHA-512), not the message itself.";

function hashSet(h: string): "sha2" | "shake256" | "shake128" {
  const w = h.toUpperCase();
  if (w.startsWith("SHA")) return w.startsWith("SHAKE") ? (w === "SHAKE256" ? "shake256" : "shake128") : "sha2";
  return "sha2";
}

/** LMS_SHA256_M32_H10, lms_shake256_n24_h15 (Bouncy Castle), LMS-SHAKE-M24-H20. */
function lms(hash: string, n: string, h: string): Omit<InventoryItem, "file" | "line"> {
  const shake = /shake/i.test(hash);
  return {
    algorithm: `LMS-${shake ? "SHAKE" : "SHA256"}-M${n}-H${h}`,
    family: "LMS",
    primitive: "signature",
    functions: ["sign", "verify"],
    note: `${STATEFUL_NOTE} Up to 2^${h} signatures per key.`,
    ...(shake ? { risk: "quantum-safe" as const } : { risk: "check" as const, caution: SHA2_MARGIN }),
  };
}

function lmots(hash: string, n: string, w: string): Omit<InventoryItem, "file" | "line"> {
  const shake = /shake/i.test(hash);
  return {
    algorithm: `LM-OTS-${shake ? "SHAKE" : "SHA256"}-N${n}-W${w}`,
    family: "LMS",
    primitive: "signature",
    functions: ["sign", "verify"],
    note: STATEFUL_NOTE,
    ...(shake ? { risk: "quantum-safe" as const } : { risk: "check" as const, caution: SHA2_MARGIN }),
  };
}

/** XMSS-SHA2_10_256, XMSSMT-SHA2_20/2_256, XMSS-SHAKE256_16_192 (SP 800-208), XMSS-SHAKE_10_256 (RFC 8391, SHAKE128). */
function xmss(mt: string | undefined, hash: string, height: string, layers: string | undefined, n: string): Omit<InventoryItem, "file" | "line"> {
  const set = hashSet(hash);
  const name = `XMSS${mt ? "MT" : ""}-${set === "sha2" ? "SHA2" : set === "shake256" ? "SHAKE256" : "SHAKE"}_${height}${layers ? `/${layers}` : ""}_${n}`;
  const base = { algorithm: name, family: mt ? "XMSS^MT" : "XMSS", primitive: "signature" as const, functions: ["sign", "verify"] as CryptoFunction[], note: `${STATEFUL_NOTE} Up to 2^${height} signatures per key.` };
  if (n === "512" || set === "shake128") {
    const why = set === "shake128" ? "uses SHAKE128 and" : "uses 64-byte hashes and";
    return { ...base, risk: "check", caution: `${name} is defined in RFC 8391 but ${why} is not one of the parameter sets NIST SP 800-208 approves. Move to an approved set such as XMSS${mt ? "MT" : ""}-SHAKE256_${height}${layers ? `/${layers}` : ""}_256.` };
  }
  if (set === "sha2") return { ...base, risk: "check", caution: `${SHA2_MARGIN} ${PREHASH}` };
  return { ...base, risk: "quantum-safe" };
}

// ---------- Isogeny-based methods still under study (SQIsign, MIKE) ----------

// Checked December 22, 2026 at NIST's round 3 page, the paper's own record and NIST's pqc-forum. Read those again before
// changing or releasing this text: it says what was known that day.
const SQISIGN =
  "SQIsign is a candidate NIST is still studying, not a standard, so its parameters can change. A paper posted on December 21, 2026 claims a much cheaper quantum attack on the math it rests on. No outside expert had confirmed it a day later, and by its own figures the attack still needs a far larger quantum computer than any that exists. Use ML-DSA-65 for new work, or SLH-DSA for keys that must last.";
const MIKE =
  "MIKE is a 2026 research proposal, not a standard. A paper posted on December 21, 2026 claims a much cheaper quantum attack on the math it rests on, and its authors say MIKE is affected but gave no figures for it. No outside expert had confirmed it a day later. Use ML-KEM-768, ideally as a hybrid such as X25519MLKEM768.";

/** SQIsign and MIKE: listed as worth a look, never credited as post-quantum and never counted in the grade. */
function isogeny(name: string): Omit<InventoryItem, "file" | "line"> {
  return name !== "RigorousMIKE"
    ? { algorithm: "SQIsign", family: "SQIsign", primitive: "signature", functions: ["sign", "verify"], risk: "check", caution: SQISIGN }
    : { algorithm: "MIKE", family: "MIKE", primitive: "kem", functions: ["keygen", "keyderive"], risk: "check", caution: MIKE };
}

/**
 * SIKE in the languages the finding rules don't read (C, C++, Rust, C#, Swift). Listed as worth a look with the
 * reason, so a use there isn't dropped without a trace. In Python, JavaScript, Go, Java and settings it is a finding.
 */
function sike(name: "SIKE" | "SIKE hybrid"): Omit<InventoryItem, "file" | "line"> {
  const half = name === "SIKE hybrid" ? " Only the classical half of this pair still protects anything." : "";
  return { algorithm: name, family: "SIKE", primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], nistQuantumLevel: 0, risk: "check", caution: `${SIKE_BROKEN}${half} Replace it with ML-KEM-768, ideally as the hybrid X25519MLKEM768.` };
}

export const INVENTORY_RULES: InvRule[] = [
  // ---------- Python ----------
  { id: "py-hash", langs: ["python"], pattern: /\bhashlib\.(sha224|sha256|sha384|sha512|sha3_\d{3}|blake2[bs])\s*\(|hashlib\.new\s*\(\s*['"](sha\d{3}|sha3_\d{3}|sha512_\d{3})['"]|\bhashes\.(SHA224|SHA256|SHA384|SHA512|SHA3_\d{3}|BLAKE2[bs])\s*\(/, item: (m) => sha(m[1] ?? m[2] ?? m[3]) },
  { id: "py-hmac", langs: ["python"], pattern: /\bhmac\.(?:new|digest)\s*\([^)]*(?:hashlib\.|['"])(sha\d{3}|sha3_\d{3})/, item: (m) => hmac(m[1]) },
  { id: "py-aesgcm", langs: ["python"], pattern: /\bAESGCM\s*\(|\bAESCCM\s*\(|\bAESGCMSIV\s*\(|\bAESSIV\s*\(|\bAESOCB3\s*\(/, item: (m) => aes(undefined, m[0].match(/AES(GCMSIV|GCM|CCM|SIV|OCB3)/)![1].replace("GCMSIV", "gcm-siv").replace("OCB3", "ocb")) },
  { id: "py-aes-modes", langs: ["python"], pattern: /\balgorithms\.AES(?:128|256)?\s*\(.*\bmodes\.(GCM|CBC|CTR|CFB|OFB)\s*\(|\bAES\.new\s*\(.*\bAES\.MODE_(GCM|CBC|CTR|CCM|EAX|SIV|OCB|CFB|OFB)\b/, item: (m, line) => aes(NUM(line.match(/AES(128|256)\s*\(/)?.[1]), (m[1] ?? m[2]).toLowerCase()) },
  { id: "py-chacha", langs: ["python"], pattern: /\bChaCha20Poly1305\s*\(|\bChaCha20_Poly1305\.new\s*\(/, item: () => CHACHA },
  { id: "py-kdf", langs: ["python"], pattern: /\bPBKDF2HMAC\s*\(|\bhashlib\.pbkdf2_hmac\s*\(\s*['"](sha\d{3})['"]|\bScrypt\s*\(|\bhashlib\.scrypt\s*\(|\bHKDF\s*\(|\bargon2\.|\bPasswordHasher\s*\(|\bbcrypt\.(?:hashpw|gensalt|kdf)\s*\(/, item: (m, line) => {
    const t = m[0];
    if (/PBKDF2HMAC|pbkdf2_hmac/.test(t)) return kdf("PBKDF2", m[1] ?? line.match(/hashes\.(SHA\d{3})\s*\(/)?.[1]);
    if (/[Ss]crypt/.test(t)) return kdf("scrypt");
    if (/HKDF/.test(t)) return kdf("HKDF", line.match(/hashes\.(SHA\d{3})\s*\(/)?.[1]);
    if (/bcrypt/.test(t)) return kdf("bcrypt");
    return kdf("Argon2");
  } },

  // ---------- JavaScript / TypeScript ----------
  { id: "js-hash", langs: ["js"], pattern: /\bcreateHash\s*\(\s*['"`](sha224|sha256|sha384|sha512|sha3-\d{3}|sha512-\d{3}|blake2[bs]\d*)['"`]/i, item: (m) => sha(m[1]) },
  { id: "js-hmac", langs: ["js"], pattern: /\bcreateHmac\s*\(\s*['"`](sha\d{3}|sha3-\d{3})['"`]/i, item: (m) => hmac(m[1]) },
  { id: "js-cipher", langs: ["js"], pattern: /\bcreate(?:Cipher|Decipher)iv\s*\(\s*['"`](aes[-_a-z0-9]*|chacha20-poly1305)['"`]/i, item: (m) => (/chacha/i.test(m[1]) ? CHACHA : aesName(m[1])) },
  { id: "js-subtle-digest", langs: ["js"], pattern: /\bdigest\s*\(\s*['"`](SHA-256|SHA-384|SHA-512)['"`]/, item: (m) => sha(m[1]) },
  { id: "js-webcrypto-aes", langs: ["js"], pattern: /name\s*:\s*['"`](AES-GCM|AES-CBC|AES-CTR|AES-KW)['"`]/, item: (m, line) => aes(NUM(line.match(/length\s*:\s*(128|192|256)\b/)?.[1]), m[1].slice(4).toLowerCase().replace("kw", "wrap")) },
  { id: "js-webcrypto-hmac", langs: ["js"], pattern: /name\s*:\s*['"`]HMAC['"`].*hash\s*:\s*(?:\{\s*name\s*:\s*)?['"`](SHA-256|SHA-384|SHA-512)['"`]/, item: (m) => hmac(m[1]) },
  { id: "js-kdf", langs: ["js"], pattern: /\bpbkdf2(?:Sync)?\s*\([^)]*['"`](sha\d{3})['"`]|\bscrypt(?:Sync)?\s*\(|\bhkdf(?:Sync)?\s*\(\s*['"`](sha\d{3})['"`]|\bargon2\.hash\s*\(|\bbcrypt\.(?:hash|genSalt)(?:Sync)?\s*\(|name\s*:\s*['"`](PBKDF2|HKDF)['"`]/, item: (m) => {
    const t = m[0];
    if (/pbkdf2|PBKDF2/.test(t)) return kdf("PBKDF2", m[1]);
    if (/hkdf|HKDF/.test(t)) return kdf("HKDF", m[2]);
    if (/scrypt/.test(t)) return kdf("scrypt");
    if (/bcrypt/.test(t)) return kdf("bcrypt");
    return kdf("Argon2");
  } },

  // ---------- Go ----------
  { id: "go-hash", langs: ["go"], pattern: /\b(sha256|sha512|sha3)\.(New|New224|New384|New512_224|New512_256|Sum256|Sum224|Sum384|Sum512|Sum512_256|New256)\s*\(/, item: (m) => {
    if (m[1] === "sha3") return sha(`sha3${m[2].match(/\d{3}/)?.[0] ?? "256"}`);
    const d = m[2].match(/\d{3}(?:_\d{3})?/)?.[0];
    if (m[1] === "sha256") return sha(d === "224" ? "sha224" : "sha256");
    return sha(d ? `sha${d.replace("_", "")}` : "sha512");
  } },
  { id: "go-hmac", langs: ["go"], pattern: /\bhmac\.New\s*\(\s*(sha256|sha512|sha3)\.(New\w*)/, item: (m) => hmac(m[1] === "sha3" ? "sha3256" : m[1] === "sha512" && /384/.test(m[2]) ? "sha384" : m[1]) },
  { id: "go-aes", langs: ["go"], pattern: /\baes\.NewCipher\s*\(/, item: () => aes(undefined, undefined) },
  { id: "go-gcm", langs: ["go"], pattern: /\bcipher\.NewGCM(?:WithNonceSize|WithTagSize|WithRandomNonce)?\s*\(/, item: () => aes(undefined, "gcm") },
  { id: "go-chacha", langs: ["go"], pattern: /\bchacha20poly1305\.NewX?\s*\(/, item: () => CHACHA },
  { id: "go-kdf", langs: ["go"], pattern: /\bpbkdf2\.Key\s*\([^)]*\b(sha256|sha512)\.New|\bscrypt\.Key\s*\(|\bargon2\.I?D?Key\s*\(|\bbcrypt\.GenerateFromPassword\s*\(|\bhkdf\.(?:New|Key|Extract)\s*\(\s*(sha256|sha512)\.New/, item: (m) => {
    const t = m[0];
    if (t.startsWith("pbkdf2")) return kdf("PBKDF2", m[1]);
    if (t.startsWith("hkdf")) return kdf("HKDF", m[2]);
    if (t.startsWith("scrypt")) return kdf("scrypt");
    if (t.startsWith("bcrypt")) return kdf("bcrypt");
    return kdf("Argon2");
  } },

  // ---------- Java / Kotlin ----------
  { id: "java-hash", langs: ["java"], pattern: /MessageDigest\.getInstance\s*\(\s*"(SHA-?224|SHA-?256|SHA-?384|SHA-?512|SHA3-\d{3})"/, item: (m) => sha(m[1]) },
  { id: "java-hmac", langs: ["java"], pattern: /Mac\.getInstance\s*\(\s*"Hmac(SHA\d{3}|SHA3-\d{3})"/, item: (m) => hmac(m[1]) },
  { id: "java-cipher", langs: ["java"], pattern: /Cipher\.getInstance\s*\(\s*"(AES(?:_(?:128|256))?\/(?:GCM|CBC|CTR|CCM)[^"]*|ChaCha20-Poly1305)"/, item: (m) => (/ChaCha/.test(m[1]) ? CHACHA : aes(NUM(m[1].match(/AES_(128|256)/)?.[1]), m[1].split("/")[1].toLowerCase())) },
  { id: "java-kdf", langs: ["java"], pattern: /SecretKeyFactory\.getInstance\s*\(\s*"PBKDF2WithHmac(SHA\d{3})"|\bBCrypt\.(?:hashpw|gensalt)\s*\(|\bArgon2PasswordEncoder\b|\bSCryptPasswordEncoder\b|\bBCryptPasswordEncoder\b/, item: (m) => (m[1] ? kdf("PBKDF2", m[1]) : /Argon2/.test(m[0]) ? kdf("Argon2") : /SCrypt/.test(m[0]) ? kdf("scrypt") : kdf("bcrypt")) },
  { id: "java-aes-keygen", langs: ["java"], pattern: /KeyGenerator\.getInstance\s*\(\s*"AES"/, item: () => aes(undefined, undefined) },
  { id: "java-aes-keysize", langs: ["java"], pattern: /\b\w*(?:keyGen|KeyGen|generator|Generator)\w*\.init\s*\(\s*(128|192|256)\s*\)/, item: (m) => aes(Number(m[1]), undefined) },

  // ---------- Post-quantum (any of the languages above, and config) ----------
  { id: "pqc-mlkem", langs: ["python", "js", "go", "java", "config"], pattern: /\b(?:ML[-_]?KEM|MLKEM)[-_]?(512|768|1024)\b|\bKyber(512|768|1024)\b/i, item: (m, line) => (/(?:X25519|SecP256r1|SecP384r1)[-_]?MLKEM/i.test(line) ? null : { algorithm: `ML-KEM-${m[1] ?? m[2]}`, family: "ML-KEM", primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], nistQuantumLevel: { 512: 1, 768: 3, 1024: 5 }[Number(m[1] ?? m[2])], ...latticeLevelCaution(`ML-KEM-${m[1] ?? m[2]}`) }) },
  { id: "pqc-hybrid", langs: ["python", "js", "go", "java", "config"], pattern: /\b(X25519|SecP256r1|SecP384r1)[-_]?MLKEM[-_]?(768|1024)\b/i, item: (m) => ({ algorithm: `${m[1]}MLKEM${m[2]}`, family: "ML-KEM", primitive: "kem", functions: ["keygen", "encapsulate", "decapsulate"], nistQuantumLevel: m[2] === "1024" ? 5 : 3, note: "Hybrid: classical and ML-KEM together." }) },
  { id: "pqc-mldsa", langs: ["python", "js", "go", "java", "config"], pattern: /\b(?:ML[-_]?DSA|MLDSA)[-_]?(44|65|87)\b|\bDilithium([235])\b/i, item: (m) => {
    const p = m[1] ?? { "2": "44", "3": "65", "5": "87" }[m[2]];
    return { algorithm: `ML-DSA-${p}`, family: "ML-DSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: { "44": 2, "65": 3, "87": 5 }[p as "44"], ...latticeLevelCaution(`ML-DSA-${p}`) };
  } },
  { id: "pqc-slhdsa", langs: ["python", "js", "go", "java", "config"], pattern: /\bSLH[-_]?DSA(?:[-_](SHA2|SHAKE)[-_](128|192|256)[sf])?\b|\bSPHINCS\+/i, item: (m) => ({ algorithm: m[2] ? `SLH-DSA-${m[1].toUpperCase()}-${m[2]}` : "SLH-DSA", family: "SLH-DSA", primitive: "signature", functions: ["sign", "verify"], ...(m[2] ? { nistQuantumLevel: { 128: 1, 192: 3, 256: 5 }[Number(m[2])] } : {}) }) },
  // MIKE on its own is too common a word to match, so only its RigorousMIKE parameter sets are.
  { id: "pqc-isogeny", langs: ["python", "js", "go", "java", "config"], native: true, pattern: /(?<![A-Za-z0-9])((?:SQI|Sqi|sqi)[-_]?(?:SIGN|Sign|sign)|RigorousMIKE)(?![a-z])/, item: (m) => isogeny(m[1]) },
  { id: "pqc-sike", langs: [], native: true, pattern: SIKE_NAME, item: (m) => sike(sikeKind(m)) },
  { id: "eth-address", langs: ["python", "js", "go", "java", "config"], native: true, pattern: /(?<![0-9A-Za-z])0x([0-9a-fA-F]{40})(?![0-9A-Za-z])/, item: (m, line) => ethAddress(m[1], line) },
  { id: "pqc-lms", langs: ["python", "js", "go", "java", "config"], native: true, pattern: /(?<![A-Za-z0-9])LMS[-_]?(SHA256|SHAKE(?:256)?)[-_]?[MN](32|24)[-_]?H(5|10|15|20|25)(?![0-9])/i, item: (m) => lms(m[1], m[2], m[3]) },
  { id: "pqc-lmots", langs: ["python", "js", "go", "java", "config"], native: true, pattern: /(?<![A-Za-z0-9])LM[-_]?OTS[-_]?(SHA256|SHAKE(?:256)?)[-_]?N(32|24)[-_]?W(1|2|4|8)(?![0-9])/i, item: (m) => lmots(m[1], m[2], m[3]) },
  { id: "pqc-xmss", langs: ["python", "js", "go", "java", "config"], native: true, pattern: /(?<![A-Za-z0-9])XMSS(MT)?[-_](SHA2|SHAKE256|SHAKE)_(\d{1,2})(?:\/(\d{1,2}))?_(192|256|512)(?![0-9])/i, item: (m) => xmss(m[1], m[2], m[3], m[4], m[5]) },
];

const CODE_OR_CONFIG_LANGS = new Set<Lang>(["python", "js", "go", "java", "config"]);
const OTHER_CODE = /\.(c|cc|cpp|cxx|h|hh|hpp|rs|cs|swift|m|mm|rb|php|ex|exs|zig|sol|vy)$/i;

// An account address in code or settings: a wallet, signer, owner or treasury.
const ADDRESS_CONTEXT = /address|wallet|account|signer|owner|treasury|recipient|admin|operator|deployer|multisig|beneficiary|payee|payout/i;
const NOT_ADDRESS_CONTEXT = /hash|\btx|commit|topic|selector|salt|nonce|checksum|sha1|digest/i;
const ADDRESS_NOTE =
  "If this is an account someone holds a key for (not a contract), a secp256k1 key controls it. A quantum computer could work out that key from the public key, which an account reveals the first time it signs a transaction. Contract addresses aren't controlled by a key.";

function ethAddress(hex: string, line: string): Omit<InventoryItem, "file" | "line"> | null {
  if (!ADDRESS_CONTEXT.test(line) || NOT_ADDRESS_CONTEXT.test(line)) return null;
  // The zero address and burn addresses belong to no one.
  if (/^0{40}$/.test(hex) || /^0+dead$/i.test(hex) || /^dead0*$/i.test(hex)) return null;
  return { algorithm: "Ethereum address (secp256k1)", family: "ECDSA", primitive: "signature", functions: ["sign", "verify"], nistQuantumLevel: 0, risk: "check", caution: ADDRESS_NOTE };
}

const HASH_CHECKSUM_NOTE = "Used as a checksum, cache key or the like, going by the code around it, so it isn't counted as a problem.";
const HASH_UNCLEAR =
  "Nothing near this call says what the hash protects, so it isn't counted as a problem. If it guards a password, token, signature or session, replace it with SHA-256 or SHA-3. A checksum or cache key can stay.";

/**
 * An MD5 or SHA-1 use the scan doesn't count as a problem. It still belongs in the inventory: as a
 * checksum where the code says so, or marked worth a look where nothing says what it is for.
 */
export function uncountedHash(algorithm: "MD5" | "SHA-1", use: "checksum" | "unclear", file: string, line: number): InventoryItem {
  const base = { family: algorithm, primitive: "hash" as const, functions: ["digest"] as CryptoFunction[], keySize: algorithm === "MD5" ? 128 : 160, nistQuantumLevel: 0, file, line };
  return use === "checksum" ? { ...base, algorithm: `${algorithm} checksum`, note: HASH_CHECKSUM_NOTE } : { ...base, algorithm: `Unclassified ${algorithm}`, risk: "check", caution: HASH_UNCLEAR };
}

/** Every non-weak algorithm used in one file. Comments and documentation are ignored. */
export function findInventory(path: string, content: string): InventoryItem[] {
  const lang = langFor(path);
  const native = !lang && OTHER_CODE.test(path);
  if ((!native && (!lang || !CODE_OR_CONFIG_LANGS.has(lang))) || content.includes("\u0000")) return [];
  const rules = INVENTORY_RULES.filter((r) => (native ? r.native : r.langs.includes(lang!)));
  const out: InventoryItem[] = [];
  const lines = content.split(/\r?\n/);
  // Translation catalogs and detection tables name algorithms; they don't use them.
  if (isTranslationFile(path, lines)) return [];
  // The rules worth trying on the lines up to runStop.
  const texts = lines.map((l) => (l.length > 2000 || COMMENT_LINE.test(l) ? "" : stripTrailingComment(l, path)));
  let runStop = 0;
  let here = rules;
  for (let i = 0; i < lines.length; i++) {
    if (i >= runStop) here = couldMatch(rules, texts.slice(i, (runStop = runEnd(texts, i))).join("\n"));
    const text = texts[i];
    if (!text || !here.length || inDetectionTable(lines, i)) continue;
    const seen = new Set<string>();
    for (const r of here) {
      const m = text.match(r.pattern);
      if (!m) continue;
      if (inProse(text, m.index ?? 0, (m.index ?? 0) + m[0].length, path)) continue;
      const item = r.item(m, text);
      if (!item || seen.has(item.algorithm)) continue;
      // A rule that only knows the family (AES with no size) adds nothing next to a fuller one on the same line.
      if ([...seen].some((s) => s.startsWith(item.algorithm + "-"))) continue;
      seen.add(item.algorithm);
      out.push({ ...item, file: path, line: i + 1 });
    }
  }
  // Drop a bare "AES" or "AES-GCM" when the same line also named the full one.
  // Likewise a bare hash that is part of an HMAC or key derivation named on the same line.
  return out.filter(
    (x) =>
      !out.some(
        (y) =>
          y !== x &&
          y.line === x.line &&
          (y.algorithm.startsWith(x.algorithm + "-") || (x.primitive === "hash" && (y.primitive === "mac" || y.primitive === "kdf") && y.algorithm.endsWith("-" + short(x.algorithm)))),
      ),
  );
}

/** One line per algorithm that has a caution, for the text summary. */
export function inventoryCautions(items: InventoryItem[]): { algorithm: string; at: string; caution: string; more: number }[] {
  // Grouped by what the caution says, so LMS and its LM-OTS setting on one line read as one note.
  const by = new Map<string, InventoryItem[]>();
  for (const i of items) if (i.caution) by.set(i.caution, [...(by.get(i.caution) ?? []), i]);
  return [...by.values()].map((list) => {
    const names = [...new Set(list.map((i) => i.algorithm))];
    return { algorithm: names.slice(0, 3).join(", ") + (names.length > 3 ? ` and ${names.length - 3} more` : ""), at: `${list[0].file}:${list[0].line}`, caution: list[0].caution!, more: list.length - 1 };
  });
}

/** Counts by algorithm, for the text summary. */
export function inventoryCounts(items: InventoryItem[]): [string, number][] {
  const c = new Map<string, number>();
  for (const i of items) c.set(i.algorithm, (c.get(i.algorithm) ?? 0) + 1);
  return [...c.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}
