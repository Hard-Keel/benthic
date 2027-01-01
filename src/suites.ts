// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// TLS cipher suites and protocol versions: a maintained table of the suites in common use, an
// expander for OpenSSL cipher strings ("HIGH:!aNULL:!MD5"), and the suite lists of named cloud
// load balancer policies. Turns one config line into the list of suites it actually enables, so the
// inventory can list every suite in use, the good ones as well as the ones to fix.

import { NIST_DATES } from "./deadlines.ts";

export type Kx = "ECDHE" | "DHE" | "RSA" | "PSK" | "any"; // "any": TLS 1.3, where the group is negotiated separately
export type Au = "ECDSA" | "RSA" | "DSS" | "none" | "any";
export type Enc = "AES128-GCM" | "AES256-GCM" | "AES128-CBC" | "AES256-CBC" | "AES128-CCM" | "AES256-CCM" | "AES128-CCM8" | "AES256-CCM8" | "CHACHA20" | "CAMELLIA128" | "CAMELLIA256" | "3DES" | "RC4" | "SEED" | "IDEA" | "NULL";
export type Mac = "AEAD" | "SHA1" | "SHA256" | "SHA384" | "MD5";

export interface Suite {
  iana: string; // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  openssl: string; // ECDHE-RSA-AES128-GCM-SHA256
  code: number; // 0xC02F
  kx: Kx;
  au: Au;
  enc: Enc;
  bits: number; // symmetric key length (3DES counts its 112-bit strength)
  mac: Mac;
  /** Lowest TLS version that can use it: "1.0" for SSLv3-era suites, "1.2" for SHA-256 and AEAD suites, "1.3". */
  min: "1.0" | "1.2" | "1.3";
}

// iana | openssl | code | kx | au | enc | bits | mac | min
const RAW = `
TLS_AES_128_GCM_SHA256|TLS_AES_128_GCM_SHA256|1301|any|any|AES128-GCM|128|AEAD|1.3
TLS_AES_256_GCM_SHA384|TLS_AES_256_GCM_SHA384|1302|any|any|AES256-GCM|256|AEAD|1.3
TLS_CHACHA20_POLY1305_SHA256|TLS_CHACHA20_POLY1305_SHA256|1303|any|any|CHACHA20|256|AEAD|1.3
TLS_AES_128_CCM_SHA256|TLS_AES_128_CCM_SHA256|1304|any|any|AES128-CCM|128|AEAD|1.3
TLS_AES_128_CCM_8_SHA256|TLS_AES_128_CCM_8_SHA256|1305|any|any|AES128-CCM8|128|AEAD|1.3
TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384|ECDHE-ECDSA-AES256-GCM-SHA384|C02C|ECDHE|ECDSA|AES256-GCM|256|AEAD|1.2
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384|ECDHE-RSA-AES256-GCM-SHA384|C030|ECDHE|RSA|AES256-GCM|256|AEAD|1.2
TLS_DHE_DSS_WITH_AES_256_GCM_SHA384|DHE-DSS-AES256-GCM-SHA384|00A3|DHE|DSS|AES256-GCM|256|AEAD|1.2
TLS_DHE_RSA_WITH_AES_256_GCM_SHA384|DHE-RSA-AES256-GCM-SHA384|009F|DHE|RSA|AES256-GCM|256|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256|ECDHE-ECDSA-CHACHA20-POLY1305|CCA9|ECDHE|ECDSA|CHACHA20|256|AEAD|1.2
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256|ECDHE-RSA-CHACHA20-POLY1305|CCA8|ECDHE|RSA|CHACHA20|256|AEAD|1.2
TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256|DHE-RSA-CHACHA20-POLY1305|CCAA|DHE|RSA|CHACHA20|256|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_AES_256_CCM|ECDHE-ECDSA-AES256-CCM|C0AD|ECDHE|ECDSA|AES256-CCM|256|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8|ECDHE-ECDSA-AES256-CCM8|C0AF|ECDHE|ECDSA|AES256-CCM8|256|AEAD|1.2
TLS_DHE_RSA_WITH_AES_256_CCM|DHE-RSA-AES256-CCM|C09F|DHE|RSA|AES256-CCM|256|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256|ECDHE-ECDSA-AES128-GCM-SHA256|C02B|ECDHE|ECDSA|AES128-GCM|128|AEAD|1.2
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256|ECDHE-RSA-AES128-GCM-SHA256|C02F|ECDHE|RSA|AES128-GCM|128|AEAD|1.2
TLS_DHE_DSS_WITH_AES_128_GCM_SHA256|DHE-DSS-AES128-GCM-SHA256|00A2|DHE|DSS|AES128-GCM|128|AEAD|1.2
TLS_DHE_RSA_WITH_AES_128_GCM_SHA256|DHE-RSA-AES128-GCM-SHA256|009E|DHE|RSA|AES128-GCM|128|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_AES_128_CCM|ECDHE-ECDSA-AES128-CCM|C0AC|ECDHE|ECDSA|AES128-CCM|128|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8|ECDHE-ECDSA-AES128-CCM8|C0AE|ECDHE|ECDSA|AES128-CCM8|128|AEAD|1.2
TLS_DHE_RSA_WITH_AES_128_CCM|DHE-RSA-AES128-CCM|C09E|DHE|RSA|AES128-CCM|128|AEAD|1.2
TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384|ECDHE-ECDSA-AES256-SHA384|C024|ECDHE|ECDSA|AES256-CBC|256|SHA384|1.2
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384|ECDHE-RSA-AES256-SHA384|C028|ECDHE|RSA|AES256-CBC|256|SHA384|1.2
TLS_DHE_RSA_WITH_AES_256_CBC_SHA256|DHE-RSA-AES256-SHA256|006B|DHE|RSA|AES256-CBC|256|SHA256|1.2
TLS_DHE_DSS_WITH_AES_256_CBC_SHA256|DHE-DSS-AES256-SHA256|006A|DHE|DSS|AES256-CBC|256|SHA256|1.2
TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256|ECDHE-ECDSA-AES128-SHA256|C023|ECDHE|ECDSA|AES128-CBC|128|SHA256|1.2
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256|ECDHE-RSA-AES128-SHA256|C027|ECDHE|RSA|AES128-CBC|128|SHA256|1.2
TLS_DHE_RSA_WITH_AES_128_CBC_SHA256|DHE-RSA-AES128-SHA256|0067|DHE|RSA|AES128-CBC|128|SHA256|1.2
TLS_DHE_DSS_WITH_AES_128_CBC_SHA256|DHE-DSS-AES128-SHA256|0040|DHE|DSS|AES128-CBC|128|SHA256|1.2
TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA|ECDHE-ECDSA-AES256-SHA|C00A|ECDHE|ECDSA|AES256-CBC|256|SHA1|1.0
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA|ECDHE-RSA-AES256-SHA|C014|ECDHE|RSA|AES256-CBC|256|SHA1|1.0
TLS_DHE_RSA_WITH_AES_256_CBC_SHA|DHE-RSA-AES256-SHA|0039|DHE|RSA|AES256-CBC|256|SHA1|1.0
TLS_DHE_DSS_WITH_AES_256_CBC_SHA|DHE-DSS-AES256-SHA|0038|DHE|DSS|AES256-CBC|256|SHA1|1.0
TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA|ECDHE-ECDSA-AES128-SHA|C009|ECDHE|ECDSA|AES128-CBC|128|SHA1|1.0
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA|ECDHE-RSA-AES128-SHA|C013|ECDHE|RSA|AES128-CBC|128|SHA1|1.0
TLS_DHE_RSA_WITH_AES_128_CBC_SHA|DHE-RSA-AES128-SHA|0033|DHE|RSA|AES128-CBC|128|SHA1|1.0
TLS_DHE_DSS_WITH_AES_128_CBC_SHA|DHE-DSS-AES128-SHA|0032|DHE|DSS|AES128-CBC|128|SHA1|1.0
TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA|DHE-RSA-CAMELLIA256-SHA|0088|DHE|RSA|CAMELLIA256|256|SHA1|1.0
TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA|DHE-RSA-CAMELLIA128-SHA|0045|DHE|RSA|CAMELLIA128|128|SHA1|1.0
TLS_RSA_WITH_AES_256_GCM_SHA384|AES256-GCM-SHA384|009D|RSA|RSA|AES256-GCM|256|AEAD|1.2
TLS_RSA_WITH_AES_128_GCM_SHA256|AES128-GCM-SHA256|009C|RSA|RSA|AES128-GCM|128|AEAD|1.2
TLS_RSA_WITH_AES_256_CCM|AES256-CCM|C09D|RSA|RSA|AES256-CCM|256|AEAD|1.2
TLS_RSA_WITH_AES_128_CCM|AES128-CCM|C09C|RSA|RSA|AES128-CCM|128|AEAD|1.2
TLS_RSA_WITH_AES_256_CBC_SHA256|AES256-SHA256|003D|RSA|RSA|AES256-CBC|256|SHA256|1.2
TLS_RSA_WITH_AES_128_CBC_SHA256|AES128-SHA256|003C|RSA|RSA|AES128-CBC|128|SHA256|1.2
TLS_RSA_WITH_AES_256_CBC_SHA|AES256-SHA|0035|RSA|RSA|AES256-CBC|256|SHA1|1.0
TLS_RSA_WITH_AES_128_CBC_SHA|AES128-SHA|002F|RSA|RSA|AES128-CBC|128|SHA1|1.0
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA|CAMELLIA256-SHA|0084|RSA|RSA|CAMELLIA256|256|SHA1|1.0
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA|CAMELLIA128-SHA|0041|RSA|RSA|CAMELLIA128|128|SHA1|1.0
TLS_RSA_WITH_SEED_CBC_SHA|SEED-SHA|0096|RSA|RSA|SEED|128|SHA1|1.0
TLS_RSA_WITH_IDEA_CBC_SHA|IDEA-CBC-SHA|0007|RSA|RSA|IDEA|128|SHA1|1.0
TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA|ECDHE-ECDSA-DES-CBC3-SHA|C008|ECDHE|ECDSA|3DES|112|SHA1|1.0
TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA|ECDHE-RSA-DES-CBC3-SHA|C012|ECDHE|RSA|3DES|112|SHA1|1.0
TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA|EDH-RSA-DES-CBC3-SHA|0016|DHE|RSA|3DES|112|SHA1|1.0
TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA|EDH-DSS-DES-CBC3-SHA|0013|DHE|DSS|3DES|112|SHA1|1.0
TLS_RSA_WITH_3DES_EDE_CBC_SHA|DES-CBC3-SHA|000A|RSA|RSA|3DES|112|SHA1|1.0
TLS_ECDHE_ECDSA_WITH_RC4_128_SHA|ECDHE-ECDSA-RC4-SHA|C007|ECDHE|ECDSA|RC4|128|SHA1|1.0
TLS_ECDHE_RSA_WITH_RC4_128_SHA|ECDHE-RSA-RC4-SHA|C011|ECDHE|RSA|RC4|128|SHA1|1.0
TLS_RSA_WITH_RC4_128_SHA|RC4-SHA|0005|RSA|RSA|RC4|128|SHA1|1.0
TLS_RSA_WITH_RC4_128_MD5|RC4-MD5|0004|RSA|RSA|RC4|128|MD5|1.0
TLS_DH_anon_WITH_AES_256_GCM_SHA384|ADH-AES256-GCM-SHA384|00A7|DHE|none|AES256-GCM|256|AEAD|1.2
TLS_DH_anon_WITH_AES_128_GCM_SHA256|ADH-AES128-GCM-SHA256|00A6|DHE|none|AES128-GCM|128|AEAD|1.2
TLS_DH_anon_WITH_AES_256_CBC_SHA|ADH-AES256-SHA|003A|DHE|none|AES256-CBC|256|SHA1|1.0
TLS_DH_anon_WITH_AES_128_CBC_SHA|ADH-AES128-SHA|0034|DHE|none|AES128-CBC|128|SHA1|1.0
TLS_ECDH_anon_WITH_AES_256_CBC_SHA|AECDH-AES256-SHA|C019|ECDHE|none|AES256-CBC|256|SHA1|1.0
TLS_ECDH_anon_WITH_AES_128_CBC_SHA|AECDH-AES128-SHA|C018|ECDHE|none|AES128-CBC|128|SHA1|1.0
TLS_DH_anon_WITH_3DES_EDE_CBC_SHA|ADH-DES-CBC3-SHA|001B|DHE|none|3DES|112|SHA1|1.0
TLS_DH_anon_WITH_RC4_128_MD5|ADH-RC4-MD5|0018|DHE|none|RC4|128|MD5|1.0
TLS_PSK_WITH_AES_256_GCM_SHA384|PSK-AES256-GCM-SHA384|00A9|PSK|none|AES256-GCM|256|AEAD|1.2
TLS_PSK_WITH_AES_128_GCM_SHA256|PSK-AES128-GCM-SHA256|00A8|PSK|none|AES128-GCM|128|AEAD|1.2
TLS_RSA_WITH_NULL_SHA256|NULL-SHA256|003B|RSA|RSA|NULL|0|SHA256|1.2
TLS_RSA_WITH_NULL_SHA|NULL-SHA|0002|RSA|RSA|NULL|0|SHA1|1.0
TLS_RSA_WITH_NULL_MD5|NULL-MD5|0001|RSA|RSA|NULL|0|MD5|1.0
`;

export const SUITES: Suite[] = RAW.trim()
  .split("\n")
  .map((l) => {
    const [iana, openssl, code, kx, au, enc, bits, mac, min] = l.split("|");
    return { iana, openssl, code: parseInt(code, 16), kx: kx as Kx, au: au as Au, enc: enc as Enc, bits: Number(bits), mac: mac as Mac, min: min as Suite["min"] };
  });

const BY_NAME = new Map<string, Suite>();
for (const s of SUITES) {
  BY_NAME.set(s.openssl.toUpperCase(), s);
  BY_NAME.set(s.iana.toUpperCase(), s);
}
// Other spellings in common use: SSL_ prefixes (Java), and OpenSSL's own aliases.
for (const [alias, name] of [
  ["DHE-RSA-DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA"],
  ["DHE-DSS-DES-CBC3-SHA", "EDH-DSS-DES-CBC3-SHA"],
] as const)
  BY_NAME.set(alias, BY_NAME.get(name)!);

/** A suite by its OpenSSL name, IANA name, Java SSL_ name or hex code ("0xC02F"). */
export function suiteByName(name: string): Suite | undefined {
  const n = name.trim().toUpperCase();
  if (/^0X[0-9A-F]{4}$/.test(n)) return SUITES.find((s) => s.code === parseInt(n.slice(2), 16));
  return BY_NAME.get(n) ?? BY_NAME.get(n.replace(/^SSL_/, "TLS_"));
}

export const TLS13_DEFAULT = ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"];

// ---------- OpenSSL cipher strings ----------

const strength = (s: Suite): "HIGH" | "MEDIUM" | "LOW" | "NONE" => (s.enc === "NULL" ? "NONE" : s.enc === "3DES" || s.enc === "RC4" || s.enc === "SEED" || s.enc === "IDEA" ? "MEDIUM" : "HIGH");

/** What one OpenSSL cipher-list word selects. TLS 1.3 suites are configured apart (Ciphersuites) and never match. */
function aliasMatch(word: string): ((s: Suite) => boolean) | null {
  const w = word.toUpperCase();
  const tls12 = (f: (s: Suite) => boolean) => (s: Suite) => s.min !== "1.3" && f(s);
  const table: Record<string, (s: Suite) => boolean> = {
    ALL: (s) => s.enc !== "NULL" && s.kx !== "PSK",
    DEFAULT: (s) => s.enc !== "NULL" && s.au !== "none" && s.kx !== "PSK" && strength(s) === "HIGH",
    COMPLEMENTOFDEFAULT: (s) => s.enc !== "NULL" && (s.au === "none" || strength(s) !== "HIGH"),
    COMPLEMENTOFALL: (s) => s.enc === "NULL",
    // OpenSSL counts PSK suites as HIGH, but a server negotiates them only with a pre-shared key set up, so a
    // plain HIGH list doesn't put them in use. Name PSK or kPSK to list them.
    HIGH: (s) => strength(s) === "HIGH" && s.kx !== "PSK",
    MEDIUM: (s) => strength(s) === "MEDIUM" && s.kx !== "PSK",
    LOW: () => false,
    EXPORT: () => false,
    EXP: () => false,
    EXPORT40: () => false,
    EXPORT56: () => false,
    ENULL: (s) => s.enc === "NULL",
    NULL: (s) => s.enc === "NULL",
    ANULL: (s) => s.au === "none" && s.kx !== "PSK",
    KRSA: (s) => s.kx === "RSA",
    RSA: (s) => s.kx === "RSA",
    ARSA: (s) => s.au === "RSA",
    KEECDH: (s) => s.kx === "ECDHE",
    KECDHE: (s) => s.kx === "ECDHE",
    ECDHE: (s) => s.kx === "ECDHE" && s.au !== "none",
    EECDH: (s) => s.kx === "ECDHE" && s.au !== "none",
    ECDH: (s) => s.kx === "ECDHE",
    AECDH: (s) => s.kx === "ECDHE" && s.au === "none",
    KEDH: (s) => s.kx === "DHE",
    KDHE: (s) => s.kx === "DHE",
    DHE: (s) => s.kx === "DHE" && s.au !== "none",
    EDH: (s) => s.kx === "DHE" && s.au !== "none",
    DH: (s) => s.kx === "DHE",
    ADH: (s) => s.kx === "DHE" && s.au === "none",
    AECDSA: (s) => s.au === "ECDSA",
    ECDSA: (s) => s.au === "ECDSA",
    ADSS: (s) => s.au === "DSS",
    DSS: (s) => s.au === "DSS",
    KPSK: (s) => s.kx === "PSK",
    PSK: (s) => s.kx === "PSK",
    SRP: () => false,
    AES: (s) => s.enc.startsWith("AES"),
    AES128: (s) => s.enc.startsWith("AES128"),
    AES256: (s) => s.enc.startsWith("AES256"),
    AESGCM: (s) => s.enc.endsWith("-GCM"),
    AESCCM: (s) => /-CCM8?$/.test(s.enc),
    AESCCM8: (s) => s.enc.endsWith("-CCM8"),
    CHACHA20: (s) => s.enc === "CHACHA20",
    CAMELLIA: (s) => s.enc.startsWith("CAMELLIA"),
    CAMELLIA128: (s) => s.enc === "CAMELLIA128",
    CAMELLIA256: (s) => s.enc === "CAMELLIA256",
    "3DES": (s) => s.enc === "3DES",
    DES: () => false,
    RC4: (s) => s.enc === "RC4",
    SEED: (s) => s.enc === "SEED",
    IDEA: (s) => s.enc === "IDEA",
    MD5: (s) => s.mac === "MD5",
    SHA1: (s) => s.mac === "SHA1",
    SHA: (s) => s.mac === "SHA1",
    SHA256: (s) => s.mac === "SHA256" || (s.mac === "AEAD" && !/SHA384$/.test(s.iana)),
    SHA384: (s) => s.mac === "SHA384" || /SHA384$/.test(s.iana),
    "TLSV1.2": (s) => s.min === "1.2",
    TLSV1: (s) => s.min === "1.0",
    SSLV3: (s) => s.min === "1.0",
    FIPS: (s) => s.enc.startsWith("AES") && s.au !== "none" && s.mac !== "MD5",
  };
  const f = table[w];
  if (f) return tls12(f);
  const one = suiteByName(word);
  if (one && one.min !== "1.3") return (s) => s === one;
  return null;
}

export interface CipherExpansion {
  suites: Suite[];
  /** Words OpenSSL would not recognize; they select nothing. */
  unknown: string[];
  secLevel?: number;
}

/**
 * The TLS 1.2 and earlier suites an OpenSSL cipher string enables, in the order OpenSSL would list them,
 * following its rules: plain words add, "-" removes, "!" removes for good, "+" moves to the end, words
 * joined with "+" must all match, @STRENGTH sorts by key length, @SECLEVEL drops what a level forbids.
 * Weak suites a string asks for are kept even though OpenSSL 1.1.0 and later builds leave RC4 and some
 * 3DES suites out: the string still asks for them, and an older library will serve them.
 */
export function expandCipherString(str: string): CipherExpansion {
  let list: Suite[] = [];
  const killed = new Set<Suite>();
  const unknown: string[] = [];
  let secLevel: number | undefined;
  const words = str.replace(/["']/g, "").split(/[:,\s]+/).filter(Boolean);
  for (const raw of words) {
    const op = /^[!+-]/.test(raw) ? raw[0] : "";
    const word = op ? raw.slice(1) : raw;
    const up = word.toUpperCase();
    // @STRENGHT is a common slip for @STRENGTH; OpenSSL rejects the whole string over it, which leaves the
    // server on its defaults. Read it the way the person meant it.
    if (up === "@STRENGTH" || up === "@STRENGHT") {
      list = [...list].sort((a, b) => b.bits - a.bits);
      continue;
    }
    const sl = up.match(/^@SECLEVEL=(\d)$/);
    if (sl) {
      secLevel = Number(sl[1]);
      continue;
    }
    const parts = word.split("+").filter(Boolean);
    const tests = parts.map(aliasMatch);
    if (tests.some((t) => t === null)) {
      unknown.push(raw);
      continue;
    }
    const sel = SUITES.filter((s) => tests.every((t) => t!(s)));
    if (op === "!") {
      sel.forEach((s) => killed.add(s));
      list = list.filter((s) => !killed.has(s));
    } else if (op === "-") {
      const drop = new Set(sel);
      list = list.filter((s) => !drop.has(s));
    } else if (op === "+") {
      const move = new Set(sel);
      list = [...list.filter((s) => !move.has(s)), ...list.filter((s) => move.has(s))];
    } else {
      for (const s of sel) if (!killed.has(s) && !list.includes(s)) list.push(s);
    }
  }
  // Level 2 forbids RC4; level 3 also forbids key exchange without forward secrecy (OpenSSL SSL_CTX_set_security_level).
  if (secLevel !== undefined && secLevel >= 2) list = list.filter((s) => s.enc !== "RC4");
  if (secLevel !== undefined && secLevel >= 3) list = list.filter((s) => s.kx !== "RSA" && s.kx !== "PSK");
  return { suites: list, unknown, ...(secLevel !== undefined ? { secLevel } : {}) };
}

// ---------- named cloud policies ----------

export interface NamedPolicy {
  provider: "AWS" | "Azure" | "Google Cloud";
  protocols: string[]; // "1.0", "1.1", "1.2", "1.3"
  /** Suites by OpenSSL or IANA name. Empty: the provider doesn't publish a fixed list; read it from the account. */
  suites: string[];
  /** Offers hybrid ML-KEM key exchange in TLS 1.3. */
  pq?: boolean;
  source: string;
}

const AWS_SRC = "AWS Elastic Load Balancing security policy table";
const T13 = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];
const T13_FIPS = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"];
const E_GCM = ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384"];
const E_SHA2 = ["ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES128-SHA256", "ECDHE-ECDSA-AES256-SHA384", "ECDHE-RSA-AES256-SHA384"];
const E_SHA1 = ["ECDHE-ECDSA-AES128-SHA", "ECDHE-RSA-AES128-SHA", "ECDHE-ECDSA-AES256-SHA", "ECDHE-RSA-AES256-SHA"];
const R_SHA2 = ["AES128-GCM-SHA256", "AES128-SHA256", "AES256-GCM-SHA384", "AES256-SHA256"];
const R_SHA1 = ["AES128-SHA", "AES256-SHA"];
const P = (protocols: string[], suites: string[], pq = false): NamedPolicy => ({ provider: "AWS", protocols, suites, ...(pq ? { pq } : {}), source: AWS_SRC });
const V13 = ["1.3"];
const V12 = ["1.2", "1.3"];

const AWS: Record<string, NamedPolicy> = {
  "TLS13-1-3-2021-06": P(V13, T13),
  "TLS13-1-2-2021-06": P(V12, [...T13, ...E_GCM, ...E_SHA2]),
  "TLS13-1-2-Res-2021-06": P(V12, [...T13, ...E_GCM]),
  "TLS13-1-2-Ext1-2021-06": P(V12, [...T13, ...E_GCM, ...E_SHA2, ...R_SHA2]),
  "TLS13-1-2-Ext2-2021-06": P(V12, [...T13, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS13-1-2-Ext3-2021-06": P(V12, [...T13, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2]),
  "TLS13-1-1-2021-06": P(["1.1", ...V12], [...T13, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS13-1-0-2021-06": P(["1.0", "1.1", ...V12], [...T13, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS-1-2-Ext-2018-06": P(["1.2"], [...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS-1-2-2017-01": P(["1.2"], [...E_GCM, ...E_SHA2, ...R_SHA2]),
  "TLS-1-1-2017-01": P(["1.1", "1.2"], [...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "2016-08": P(["1.0", "1.1", "1.2"], [...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS13-1-3-FIPS-2023-04": P(V13, T13_FIPS),
  "TLS13-1-2-FIPS-2023-04": P(V12, [...T13_FIPS, ...E_GCM, ...E_SHA2]),
  "TLS13-1-2-Res-FIPS-2023-04": P(V12, [...T13_FIPS, ...E_GCM]),
  "TLS13-1-2-Ext0-FIPS-2023-04": P(V12, [...T13_FIPS, ...E_GCM, ...E_SHA2, ...E_SHA1]),
  "TLS13-1-2-Ext1-FIPS-2023-04": P(V12, [...T13_FIPS, ...E_GCM, ...E_SHA2, ...R_SHA2]),
  "TLS13-1-2-Ext2-FIPS-2023-04": P(V12, [...T13_FIPS, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS13-1-1-FIPS-2023-04": P(["1.1", ...V12], [...T13_FIPS, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
  "TLS13-1-0-FIPS-2023-04": P(["1.0", "1.1", ...V12], [...T13_FIPS, ...E_GCM, ...E_SHA2, ...E_SHA1, ...R_SHA2, ...R_SHA1]),
};
// The post-quantum policies keep the suites of the policy they are named after and add hybrid ML-KEM groups.
for (const [base, pq] of [
  ["TLS13-1-3-2021-06", "TLS13-1-3-PQ-2025-09"],
  ["TLS13-1-2-2021-06", "TLS13-1-2-PQ-2025-09"],
  ["TLS13-1-2-Res-2021-06", "TLS13-1-2-Res-PQ-2025-09"],
  ["TLS13-1-2-Ext1-2021-06", "TLS13-1-2-Ext1-PQ-2025-09"],
  ["TLS13-1-2-Ext2-2021-06", "TLS13-1-2-Ext2-PQ-2025-09"],
  ["TLS13-1-0-2021-06", "TLS13-1-0-PQ-2025-09"],
  ["TLS13-1-3-FIPS-2023-04", "TLS13-1-3-FIPS-PQ-2025-09"],
  ["TLS13-1-2-FIPS-2023-04", "TLS13-1-2-FIPS-PQ-2025-09"],
  ["TLS13-1-2-Res-FIPS-2023-04", "TLS13-1-2-Res-FIPS-PQ-2025-09"],
  ["TLS13-1-2-Ext0-FIPS-2023-04", "TLS13-1-2-Ext0-FIPS-PQ-2025-09"],
  ["TLS13-1-2-Ext1-FIPS-2023-04", "TLS13-1-2-Ext1-FIPS-PQ-2025-09"],
  ["TLS13-1-2-Ext2-FIPS-2023-04", "TLS13-1-2-Ext2-FIPS-PQ-2025-09"],
  ["TLS13-1-0-FIPS-2023-04", "TLS13-1-0-FIPS-PQ-2025-09"],
] as const)
  AWS[pq] = { ...AWS[base], pq: true };

const AZ_SRC = "Azure Application Gateway predefined TLS policy table";
const AZ_2015 = ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"];
const AZ_2017 = ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"];
const AZ_2022 = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"];
const AZ_2022S = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"];
const A = (protocols: string[], suites: string[]): NamedPolicy => ({ provider: "Azure", protocols, suites, source: AZ_SRC });

const AZURE: Record<string, NamedPolicy> = {
  AppGwSslPolicy20150501: A(["1.0", "1.1", "1.2"], AZ_2015),
  AppGwSslPolicy20170401: A(["1.1", "1.2"], AZ_2017),
  AppGwSslPolicy20170401S: A(["1.2"], AZ_2017),
  AppGwSslPolicy20220101: A(["1.2", "1.3"], AZ_2022),
  AppGwSslPolicy20220101S: A(["1.2", "1.3"], AZ_2022S),
};

/**
 * Google Cloud profiles: the minimum TLS version is set apart, and the exact suite list depends on it, so
 * the inventory names the profile and asks for the account's own list (benthic cloud reads it).
 */
const GCP: Record<string, NamedPolicy> = {
  COMPATIBLE: { provider: "Google Cloud", protocols: [], suites: [], source: "Google Cloud SSL policy profiles" },
  MODERN: { provider: "Google Cloud", protocols: [], suites: [], source: "Google Cloud SSL policy profiles" },
  RESTRICTED: { provider: "Google Cloud", protocols: [], suites: [], source: "Google Cloud SSL policy profiles" },
  FIPS_202205: { provider: "Google Cloud", protocols: ["1.2", "1.3"], suites: [...T13_FIPS, ...E_GCM], source: "Google Cloud SSL policy profiles" },
};

/** A named load balancer TLS policy: "ELBSecurityPolicy-TLS13-1-2-2021-06", "AppGwSslPolicy20220101", "MODERN". */
export function namedPolicy(name: string): NamedPolicy | undefined {
  const aws = name.match(/^ELBSecurityPolicy-(.+)$/);
  if (aws) return AWS[aws[1]];
  if (AZURE[name]) return AZURE[name];
  return GCP[name.toUpperCase()];
}

// ---------- how strong each one is ----------

export type Strength = "strong" | "legacy" | "weak";

export interface Verdict {
  strength: Strength;
  /** Breakable by a large quantum computer through its key exchange or signature. */
  quantum: "breakable" | "safe" | "depends";
  why: string;
  source: string;
}

const SP800_52 = "NIST SP 800-52 Rev. 2";
const RFC8996 = "RFC 8996";

/** A TLS or SSL version: "1.3", "1.2", "1.1", "1.0", "SSLv3", "SSLv2". */
export function protocolVerdict(version: string): Verdict {
  if (version === "1.3") return { strength: "strong", quantum: "depends", why: "Current version. Quantum safety depends on the key exchange group (hybrid ML-KEM is quantum-safe).", source: SP800_52 };
  if (version === "1.2") return { strength: "strong", quantum: "depends", why: "Acceptable with strong suites. No hybrid ML-KEM key exchange in TLS 1.2, so recorded traffic stays exposed to a future quantum computer.", source: SP800_52 };
  if (version === "1.1" || version === "1.0") return { strength: "weak", quantum: "breakable", why: `TLS ${version} is deprecated and doesn't meet PCI DSS strong cryptography.`, source: `${RFC8996}; ${SP800_52}` };
  return { strength: "weak", quantum: "breakable", why: `${version} is broken and prohibited.`, source: `RFC 7568; ${SP800_52}` };
}

/** One cipher suite. */
export function suiteVerdict(s: Suite): Verdict {
  const weak = (why: string, source = SP800_52): Verdict => ({ strength: "weak", quantum: "breakable", why, source });
  if (s.enc === "NULL") return weak("No encryption at all.");
  if (s.au === "none" && s.kx !== "PSK") return weak("Anonymous: the server is never authenticated, so anyone in the middle can read the traffic.");
  if (s.enc === "RC4") return weak("RC4 is broken and prohibited in TLS.", "RFC 7465");
  if (s.enc === "3DES") return weak("3DES has a 64-bit block (Sweet32) and is disallowed for new encryption.", NIST_DATES);
  if (s.enc === "IDEA" || s.enc === "SEED") return weak(`${s.enc} is not an approved cipher and was removed from TLS 1.2 guidance.`, NIST_DATES);
  if (s.mac === "MD5") return weak("Uses MD5 for integrity.", NIST_DATES);
  if (s.min === "1.3") return { strength: "strong", quantum: "depends", why: "Approved TLS 1.3 suite. The key exchange group is set apart.", source: "NIST SP 800-52 Rev. 2; RFC 8446" };
  const q = s.kx === "PSK" ? ("depends" as const) : ("breakable" as const);
  if (s.kx === "RSA") return { strength: "legacy", quantum: "breakable", why: "Static RSA key exchange: no forward secrecy, so a stolen server key decrypts every recorded session.", source: SP800_52 };
  if (s.enc.startsWith("CAMELLIA")) return { strength: "legacy", quantum: q, why: "Camellia is strong but not NIST-approved; assessors may ask why it's enabled.", source: NIST_DATES };
  if (s.mac === "SHA1") return { strength: "legacy", quantum: q, why: "CBC with SHA-1 HMAC: still acceptable in TLS 1.2, but legacy. Prefer GCM or ChaCha20.", source: SP800_52 };
  if (s.mac !== "AEAD") return { strength: "strong", quantum: q, why: "Forward secret, CBC mode with SHA-2 HMAC. Acceptable; GCM is preferred.", source: SP800_52 };
  return { strength: "strong", quantum: q, why: s.kx === "PSK" ? "Pre-shared key with authenticated encryption." : "Forward secret, authenticated encryption.", source: SP800_52 };
}

// ---------- SSH algorithms ----------

export type SshList = "kex" | "cipher" | "mac" | "hostkey";

const SSH_SRC = "RFC 9142; RFC 8332; RFC 8758";

const SSH_PQ_SRC = "OpenSSH 10.6 release notes; draft-ietf-sshm-composite-sigs; IANA SSH parameters";

/**
 * Whether an SSH key type signs with a quantum-safe method. Most such names also hold the name of the classical half
 * ("ssh-mldsa44-ed25519"), and forging one takes both halves, so this has to be asked before looking for "ed25519".
 *
 * "standard": the names IANA lists, with their certificate forms. OpenSSH turned ssh-mldsa44-ed25519 on in 10.6
 * (October 6, 2026). "trial": keys from test versions, such as OpenSSH 10.4's name ending in @openssh.com, its old
 * XMSS keys and Open Quantum Safe's builds. OpenSSH 10.6 doesn't accept those.
 */
export function sshQuantumSafeKey(name: string): "standard" | "trial" | null {
  const n = name.toLowerCase();
  if (/^ssh-mldsa(?:44-ed25519|87-p384|-(?:44|65|87))(?:-cert(?:-v\d\d@openssh\.com)?)?$/.test(n)) return "standard";
  return /^(?:ssh|sk-ssh)-(?:[a-z0-9]+[-_])*?(?:ml-?dsa|slh-?dsa|dilithium|falcon|sphincs|xmss)/.test(n) ? "trial" : null;
}

export function sshVerdict(list: SshList, name: string): Verdict {
  const n = name.toLowerCase();
  const weak = (why: string): Verdict => ({ strength: "weak", quantum: "breakable", why, source: SSH_SRC });
  if (list === "kex") {
    if (/^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?|mlkem768nistp256-sha256|mlkem1024nistp384-sha384)$/.test(n)) return { strength: "strong", quantum: "safe", why: "Hybrid post-quantum key exchange.", source: "RFC 9142; draft-ietf-sshm-mlkem-hybrid-kex" };
    // Hybrid names carry a curve before sike; the classical half still holds against today's computers.
    if (/(?:^|-)sike-?p?\d{3}/.test(n)) return /^(?:ecdh-|x25519|curve25519)/.test(n)
      ? { strength: "legacy", quantum: "breakable", why: "The SIKE half was broken in 2022; only the classical half still protects the session.", source: "Castryck and Decru, 2022" }
      : { strength: "weak", quantum: "breakable", why: "SIKE was broken in 2022 with one ordinary computer.", source: "Castryck and Decru, 2022" };
    if (/sha1$/.test(n)) return weak("SHA-1 key exchange; RFC 9142 says not to use it.");
    if (/group1-/.test(n)) return weak("1024-bit Diffie-Hellman group.");
    if (/^(ext-info|kex-strict)/.test(n)) return { strength: "strong", quantum: "depends", why: "Protocol extension marker, not a key exchange.", source: SSH_SRC };
    return { strength: "strong", quantum: "breakable", why: "Strong today; breakable by a large quantum computer.", source: SSH_SRC };
  }
  if (list === "cipher") {
    if (/^(3des|arcfour|blowfish|cast128|des)/.test(n)) return weak(`${name} is broken or has a 64-bit block.`);
    if (/-cbc$/.test(n)) return weak("CBC mode in SSH is open to plaintext-recovery attacks; use CTR or GCM.");
    return { strength: "strong", quantum: "safe", why: "Strong symmetric cipher; key length holds against quantum search.", source: SSH_SRC };
  }
  if (list === "mac") {
    if (/md5|sha1|umac-64|ripemd/.test(n)) return weak(`${name} uses a short or weak hash.`);
    return { strength: "strong", quantum: "safe", why: "SHA-2 or UMAC-128 integrity.", source: SSH_SRC };
  }
  const safe = sshQuantumSafeKey(n);
  if (safe === "trial") return { strength: "legacy", quantum: "safe", why: "A quantum-safe key type from a test version. OpenSSH 10.6 and later don't accept it, so make a new key.", source: SSH_PQ_SRC };
  if (safe) {
    const what = /-(?:ed25519|p384)/.test(n) ? `ML-DSA together with ${/p384/.test(n) ? "ECDSA P-384" : "Ed25519"}; forging it takes breaking both.` : "ML-DSA signatures, NIST's quantum-safe standard.";
    return { strength: "strong", quantum: "safe", why: /-cert/.test(n) ? `${what} A certificate is only as safe as the key that signed it.` : what, source: SSH_PQ_SRC };
  }
  if (n === "ssh-rsa") return weak("RSA with SHA-1 signatures; RFC 8332 replaces it with rsa-sha2-256 and rsa-sha2-512.");
  if (n === "ssh-dss") return weak("DSA host keys are 1024-bit and disabled in current OpenSSH.");
  return { strength: "strong", quantum: "breakable", why: "Strong today; breakable by a large quantum computer.", source: SSH_SRC };
}
