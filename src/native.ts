// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Encryption built into compiled programs and Java keystores, read from their bytes. Nothing is run.
//
//   - Programs and shared libraries (ELF, PE, Mach-O) that carry their own copy of an encryption
//     library: statically linked OpenSSL, BoringSSL, AWS-LC, LibreSSL, Mbed TLS, wolfSSL, Libgcrypt,
//     libsodium, liboqs, and Rust's ring. Found by the version text each library compiles in.
//   - Java keystores (JKS, JCEKS, PKCS #12): which entries hold private keys, and the certificates
//     stored in the clear next to them, so their key type and size can be judged.

import { parseCertificate, type Parsed } from "./der.ts";

export type BinaryFormat = "elf" | "pe" | "mach-o";

/** Whether the bytes start like a compiled program or shared library. */
export function binaryFormat(b: Buffer): BinaryFormat | null {
  if (b.length < 4) return null;
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return "elf";
  if (b[0] === 0x4d && b[1] === 0x5a) return "pe";
  const m = b.readUInt32BE(0);
  if (m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe || m === 0xcafebabe) return m === 0xcafebabe && b.readUInt32BE(4) > 30 ? null : "mach-o"; // 0xcafebabe is also a Java class
  return null;
}

export interface EmbeddedLibrary {
  /** The name judgePackage knows it by. */
  package: string;
  product: string;
  version?: string;
  /** The text in the program that shows it is there. */
  evidence: string;
}

interface Marker {
  package: string;
  product: string;
  /** Plain text that every match starts with, found with a byte search before the pattern is tried. */
  anchor: string;
  /** Tried on the text from each place the anchor is found. */
  pattern: RegExp;
  version?: (m: RegExpExecArray) => string | undefined;
  /**
   * The shared library a program links to when it uses this one from the system instead. A program
   * linked that way can still hold the version text, compiled in from the library's headers (nginx
   * does, to print it), so it doesn't count as a copy of its own.
   */
  shared?: RegExp;
  /** Text only the library's own code holds, never its headers. */
  requires?: string;
}

const LIBSSL = /^lib(crypto|ssl)\.so/;

// Order matters: forks report themselves before the OpenSSL text some of them also carry.
const MARKERS: Marker[] = [
  { package: "aws-lc", product: "AWS-LC", anchor: "AWS-LC ", pattern: /^AWS-LC (\d+\.\d+\.\d+)/, version: (m) => m[1], shared: LIBSSL },
  { package: "boringssl", product: "BoringSSL", anchor: "BoringSSL", pattern: /^BoringSSL/, shared: LIBSSL },
  { package: "libressl", product: "LibreSSL", anchor: "LibreSSL ", pattern: /^LibreSSL (\d+\.\d+\.\d+)/, version: (m) => m[1], shared: LIBSSL, requires: "OPENSSLDIR: " },
  { package: "openssl", product: "OpenSSL", anchor: "OpenSSL ", pattern: /^OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-[\w.]+)?\s+\d{1,2} [A-Z][a-z]{2} \d{4}/, version: (m) => m[1], shared: LIBSSL, requires: "OPENSSLDIR: " },
  { package: "mbedtls", product: "Mbed TLS", anchor: "bed TLS ", pattern: /^bed TLS (\d+\.\d+\.\d+)/, version: (m) => m[1], shared: /^libmbed(tls|crypto|x509)\.so/ },
  { package: "wolfssl", product: "wolfSSL", anchor: "wolfSSL_CTX_new", pattern: /^wolfSSL_CTX_new/, shared: /^libwolfssl\.so/ },
  { package: "libgcrypt", product: "Libgcrypt", anchor: "This is Libgcrypt ", pattern: /^This is Libgcrypt (\d+\.\d+\.\d+)/, version: (m) => m[1] },
  { package: "libsodium", product: "libsodium", anchor: "sodium_init", pattern: /^sodium_init/, shared: /^libsodium\.so/ },
  { package: "liboqs", product: "liboqs", anchor: "OQS_KEM_new", pattern: /^OQS_KEM_new/, shared: /^liboqs\.so/ },
  { package: "ring", product: "ring (Rust)", anchor: "ring_core_", pattern: /^ring_core_(\d+)_(\d+)_(\d+)_/, version: (m) => `${m[1]}.${m[2]}.${m[3]}` },
];

const WINDOW = 96;
const MAX_TRIES = 4096; // places an anchor is tried, per library

/** The shared libraries a program names, which is how an ELF or Mach-O program asks for them. */
function namedLibraries(b: Buffer): Set<string> {
  const names = new Set<string>();
  for (const stem of ["libcrypto.so", "libssl.so", "libmbedtls.so", "libmbedcrypto.so", "libmbedx509.so", "libwolfssl.so", "libsodium.so", "liboqs.so", "libcrypto.", "libssl."]) {
    if (b.indexOf(stem) >= 0) names.add(stem.endsWith(".") ? stem + "so" : stem); // libcrypto.3.dylib counts as libcrypto
  }
  return names;
}

/**
 * Encryption libraries compiled into a program or shared library, not linked from the system. Each
 * library is reported once. fileName is the program's own name, so libcrypto.so itself counts.
 */
export function embeddedLibraries(b: Buffer, fileName = ""): EmbeddedLibrary[] {
  const out: EmbeddedLibrary[] = [];
  const named = namedLibraries(b);
  const self = fileName.split("/").pop() ?? "";
  let fork = false;
  for (const m of MARKERS) {
    if (m.package === "openssl" && fork) continue; // a fork that also prints an OpenSSL-style version
    if (m.shared && !m.shared.test(self) && [...named].some((n) => m.shared!.test(n))) continue;
    if (m.requires && b.indexOf(m.requires) < 0) continue;
    const anchor = Buffer.from(m.anchor, "latin1");
    let hit: RegExpExecArray | null = null;
    for (let at = b.indexOf(anchor), tries = 0; at >= 0 && tries < MAX_TRIES && !hit; at = b.indexOf(anchor, at + 1), tries++) {
      hit = m.pattern.exec(b.toString("latin1", at, Math.min(b.length, at + WINDOW)));
    }
    if (!hit) continue;
    if (m.package === "aws-lc" || m.package === "boringssl" || m.package === "libressl") fork = true;
    const version = m.version?.(hit);
    const evidence = (m.package === "mbedtls" ? "M" : "") + hit[0].replace(/\s+/g, " ");
    out.push({ package: m.package, product: m.product, ...(version ? { version } : {}), evidence });
  }
  return out;
}

// ---------- Java keystores ----------

export interface KeystoreEntry {
  alias: string;
  kind: "private-key" | "trusted-certificate" | "secret-key";
  /** Certificates stored in the clear: a private key's chain, or a trusted certificate. */
  certificates: Parsed[];
}

export interface Keystore {
  format: "JKS" | "JCEKS" | "PKCS12";
  entries: KeystoreEntry[];
  /** True when the entries couldn't all be read (PKCS #12 keeps them behind its password). */
  sealed: boolean;
}

const JKS = 0xfeedfeed;
const JCEKS = 0xcececece;

/** Read a JKS or JCEKS keystore's structure, or recognize a PKCS #12 one. Passwords are never tried. */
export function readKeystore(b: Buffer): Keystore | null {
  if (b.length >= 12 && (b.readUInt32BE(0) === JKS || b.readUInt32BE(0) === JCEKS)) return readJks(b);
  if (looksLikePkcs12(b)) return { format: "PKCS12", entries: [], sealed: true };
  return null;
}

function readJks(b: Buffer): Keystore {
  const format = b.readUInt32BE(0) === JKS ? "JKS" : "JCEKS";
  const entries: KeystoreEntry[] = [];
  let at = 8;
  const count = b.readUInt32BE(at);
  at += 4;
  const need = (n: number) => {
    if (at + n > b.length) throw new RangeError("short keystore");
  };
  const utf = () => {
    need(2);
    const n = b.readUInt16BE(at);
    need(2 + n);
    const s = b.toString("utf8", at + 2, at + 2 + n);
    at += 2 + n;
    return s;
  };
  const u32 = () => {
    need(4);
    const v = b.readUInt32BE(at);
    at += 4;
    return v;
  };
  const cert = (): Parsed | null => {
    utf(); // "X.509"
    const n = u32();
    need(n);
    const p = parseCertificate(b.subarray(at, at + n));
    at += n;
    return p;
  };
  try {
    for (let i = 0; i < Math.min(count, 10_000); i++) {
      const tag = u32();
      const alias = utf();
      need(8);
      at += 8; // when it was added
      if (tag === 1) {
        const keyLen = u32();
        need(keyLen);
        at += keyLen; // the private key, encrypted with the keystore's password: not read
        const chain = u32();
        const certificates: Parsed[] = [];
        for (let c = 0; c < Math.min(chain, 32); c++) {
          const p = cert();
          if (p) certificates.push(p);
        }
        entries.push({ alias, kind: "private-key", certificates });
      } else if (tag === 2) {
        const p = cert();
        entries.push({ alias, kind: "trusted-certificate", certificates: p ? [p] : [] });
      } else {
        // A JCEKS secret key is a serialized Java object with no length in front; stop here.
        entries.push({ alias, kind: "secret-key", certificates: [] });
        return { format, entries, sealed: i + 1 < count };
      }
    }
  } catch {
    return { format, entries, sealed: true };
  }
  return { format, entries, sealed: false };
}

/** PKCS #12: SEQUENCE { INTEGER 3, ContentInfo { OID pkcs7-data ... } ... }. */
function looksLikePkcs12(b: Buffer): boolean {
  if (b.length < 32 || b[0] !== 0x30) return false;
  let at = 1;
  const len = b[at];
  at += len & 0x80 ? 1 + (len & 0x7f) : 1;
  if (b[at] !== 0x02 || b[at + 1] !== 0x01 || b[at + 2] !== 0x03) return false;
  // pkcs7-data, 1.2.840.113549.1.7.1, within the next few bytes
  return b.subarray(at + 3, at + 40).includes(Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]));
}
