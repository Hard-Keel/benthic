// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Encryption libraries a project depends on, read from its package manifests. A dependency is not
// proof the code uses it the risky way, so these are listed in the inventory and the CBOM only.
// They never change the grade.

export type LibraryRisk = "quantum-vulnerable" | "quantum-safe" | "mixed" | "check";

export interface Library {
  name: string;
  version?: string;
  ecosystem: "npm" | "pypi" | "golang" | "maven" | "cargo" | "gem" | "composer" | "nuget" | "deb" | "apk" | "generic";
  /** For system packages: the distribution (debian, ubuntu, alpine). */
  namespace?: string;
  file: string;
  line: number;
  /** What the library offers, in short: "RSA, ECDSA" or "ML-KEM, ML-DSA". */
  provides: string;
  risk: LibraryRisk;
}

interface Known {
  provides: string;
  risk: LibraryRisk;
}

const V = (provides: string): Known => ({ provides, risk: "quantum-vulnerable" });
const S = (provides: string): Known => ({ provides, risk: "quantum-safe" });
const M = (provides: string): Known => ({ provides, risk: "mixed" });
const C = (provides: string): Known => ({ provides, risk: "check" });
/**
 * liboqs and its wrappers carry NIST's standards beside experimental methods, SQIsign among them in
 * newer releases, and Open Quantum Safe calls it a research library. So the name alone doesn't say
 * the encryption in use holds up: which method the code picks does.
 */
export const LIBOQS_PROVIDES = "ML-KEM, ML-DSA and SLH-DSA beside experimental post-quantum methods; check which one is used";
const OQS = C(LIBOQS_PROVIDES);
const SIDH = C("SIDH and SIKE, broken in 2022 with one ordinary computer; replace with ML-KEM");

// Names are matched lower case. "mixed" means it offers both quantum-breakable methods and ones that hold up
// (AES, hashes, or post-quantum); which one is used is in the code. "check" means it depends on how it is set up.
const KNOWN: Record<Exclude<Library["ecosystem"], "deb" | "apk" | "generic">, Record<string, Known>> = {
  npm: {
    sidh: SIDH,
    "node-forge": V("RSA, ECDSA, X.509"),
    "node-rsa": V("RSA"),
    jsrsasign: V("RSA, ECDSA, X.509"),
    jsonwebtoken: V("RS256, ES256 and other JWT signatures"),
    jose: V("JWT and JOSE: RSA, ECDSA, EdDSA, ECDH-ES"),
    "node-jose": V("JOSE: RSA, ECDSA, ECDH-ES"),
    elliptic: V("ECDSA, ECDH"),
    "@noble/curves": V("ECDSA, EdDSA, ECDH"),
    "@noble/secp256k1": V("secp256k1 ECDSA"),
    "@noble/ed25519": V("Ed25519"),
    secp256k1: V("secp256k1 ECDSA"),
    tweetnacl: V("X25519, Ed25519"),
    "libsodium-wrappers": V("X25519, Ed25519"),
    "sodium-native": V("X25519, Ed25519"),
    openpgp: V("RSA, ECC (OpenPGP)"),
    sshpk: V("SSH RSA, ECDSA, Ed25519 keys"),
    ssh2: V("SSH key exchange and host keys"),
    "@peculiar/x509": V("X.509 with RSA, ECDSA"),
    pkijs: V("X.509 with RSA, ECDSA"),
    "x509-tidewater": V("X.509 certificates with RSA and ECDSA keys"),
    ethers: V("secp256k1 ECDSA (Ethereum)"),
    web3: V("secp256k1 ECDSA (Ethereum)"),
    viem: V("secp256k1 ECDSA (Ethereum)"),
    "@openzeppelin/contracts": V("ECDSA recover, EIP-712"),
    "@solana/web3.js": V("Ed25519 (Solana)"),
    "bitcoinjs-lib": V("secp256k1 ECDSA (Bitcoin)"),
    "@noble/post-quantum": S("ML-KEM, ML-DSA, SLH-DSA"),
    mlkem: S("ML-KEM"),
    "crystals-kyber": S("Kyber (pre-standard ML-KEM)"),
    "@openquantumsafe/liboqs": OQS,
    "crypto-js": C("AES, SHA, MD5, HMAC"),
  },
  pypi: {
    cryptography: M("RSA, ECDSA, Ed25519, X25519, AES and more"),
    pycryptodome: V("RSA, ECC, DSA"),
    pycryptodomex: V("RSA, ECC, DSA"),
    rsa: V("RSA"),
    ecdsa: V("ECDSA"),
    pyjwt: V("RS256, ES256 and other JWT signatures"),
    "python-jose": V("JOSE: RSA, ECDSA"),
    jwcrypto: V("JOSE: RSA, ECDSA, ECDH-ES"),
    authlib: V("JOSE: RSA, ECDSA"),
    paramiko: V("SSH RSA, ECDSA, Ed25519"),
    pynacl: V("X25519, Ed25519"),
    pyopenssl: V("RSA, ECDSA, X.509"),
    m2crypto: V("RSA, ECDSA, X.509"),
    "pyx509-anchorage": V("X.509 parsing and signing: RSA, ECDSA"),
    coincurve: V("secp256k1 ECDSA"),
    "eth-account": V("secp256k1 ECDSA (Ethereum)"),
    "eth-keys": V("secp256k1 ECDSA (Ethereum)"),
    web3: V("secp256k1 ECDSA (Ethereum)"),
    fido2: V("ECDSA, RSA (WebAuthn)"),
    "liboqs-python": OQS,
    oqs: OQS,
    pqcrypto: S("post-quantum KEMs and signatures"),
    "kyber-py": S("ML-KEM"),
    "dilithium-py": S("ML-DSA"),
    tink: M("AES, ECDSA, Ed25519 and more"),
  },
  golang: {
    "github.com/cloudflare/sidh": SIDH,
    "github.com/golang-jwt/jwt": V("RS256, ES256 and other JWT signatures"),
    "github.com/golang-jwt/jwt/v4": V("RS256, ES256 and other JWT signatures"),
    "github.com/golang-jwt/jwt/v5": V("RS256, ES256 and other JWT signatures"),
    "github.com/lestrrat-go/jwx": V("JOSE: RSA, ECDSA, EdDSA"),
    "github.com/lestrrat-go/jwx/v2": V("JOSE: RSA, ECDSA, EdDSA"),
    "github.com/go-jose/go-jose/v3": V("JOSE: RSA, ECDSA, ECDH-ES"),
    "github.com/go-jose/go-jose/v4": V("JOSE: RSA, ECDSA, ECDH-ES"),
    "gopkg.in/square/go-jose.v2": V("JOSE: RSA, ECDSA, ECDH-ES"),
    "github.com/ethereum/go-ethereum": V("secp256k1 ECDSA (Ethereum)"),
    "github.com/decred/dcrd/dcrec/secp256k1/v4": V("secp256k1 ECDSA"),
    "github.com/btcsuite/btcd/btcec/v2": V("secp256k1 ECDSA (Bitcoin)"),
    "golang.org/x/crypto": C("SSH, Ed25519, X25519, bcrypt, ChaCha20 and more"),
    "github.com/cloudflare/circl": M("ML-KEM, ML-DSA, hybrids and classical curves"),
    "github.com/open-quantum-safe/liboqs-go": OQS,
    "filippo.io/mlkem768": S("ML-KEM-768"),
  },
  maven: {
    "org.bouncycastle:bcprov-jdk18on": M("RSA, ECDSA and post-quantum algorithms"),
    "org.bouncycastle:bcprov-jdk15on": M("RSA, ECDSA; older releases with few post-quantum algorithms"),
    "org.bouncycastle:bcpkix-jdk18on": V("X.509 and CMS with RSA, ECDSA"),
    "org.bouncycastle:bcpkix-jdk15on": V("X.509 and CMS with RSA, ECDSA"),
    "com.nimbusds:nimbus-jose-jwt": V("JOSE: RSA, ECDSA, EdDSA"),
    "io.jsonwebtoken:jjwt": V("RS256, ES256 and other JWT signatures"),
    "io.jsonwebtoken:jjwt-api": V("RS256, ES256 and other JWT signatures"),
    "io.jsonwebtoken:jjwt-impl": V("RS256, ES256 and other JWT signatures"),
    "com.auth0:java-jwt": V("RS256, ES256 and other JWT signatures"),
    "org.web3j:core": V("secp256k1 ECDSA (Ethereum)"),
    "org.web3j:crypto": V("secp256k1 ECDSA (Ethereum)"),
    "com.google.crypto.tink:tink": M("AES, ECDSA, Ed25519 and more"),
    "org.openquantumsafe:liboqs-java": OQS,
  },
  // The crate named sike is an unrelated language helper, so it isn't here.
  cargo: {
    sidh: SIDH,
    "rust-sike": SIDH,
    rsa: V("RSA"),
    p256: V("ECDSA, ECDH on P-256"),
    p384: V("ECDSA, ECDH on P-384"),
    k256: V("secp256k1 ECDSA"),
    secp256k1: V("secp256k1 ECDSA"),
    "ed25519-dalek": V("Ed25519"),
    "x25519-dalek": V("X25519"),
    "ballast-ecdh": V("ECDH on P-256 and X25519"),
    jsonwebtoken: V("RS256, ES256 and other JWT signatures"),
    ring: M("RSA, ECDSA, Ed25519, X25519, AES"),
    openssl: M("OpenSSL: RSA, ECDSA and more"),
    "aws-lc-rs": M("RSA, ECDSA and ML-KEM"),
    rustls: C("TLS: check the key exchange groups it offers"),
    "ml-kem": S("ML-KEM"),
    "ml-dsa": S("ML-DSA"),
    "slh-dsa": S("SLH-DSA"),
    oqs: OQS,
    "pqcrypto": S("post-quantum KEMs and signatures"),
  },
  gem: {
    jwt: V("RS256, ES256 and other JWT signatures"),
    "json-jwt": V("JOSE: RSA, ECDSA"),
    rbnacl: V("X25519, Ed25519"),
    ed25519: V("Ed25519"),
    "net-ssh": V("SSH RSA, ECDSA, Ed25519"),
    eth: V("secp256k1 ECDSA (Ethereum)"),
    openssl: M("OpenSSL: RSA, ECDSA and more"),
  },
  composer: {
    "firebase/php-jwt": V("RS256, ES256 and other JWT signatures"),
    "lcobucci/jwt": V("RS256, ES256 and other JWT signatures"),
    "web-token/jwt-framework": V("JOSE: RSA, ECDSA, EdDSA"),
    "phpseclib/phpseclib": V("RSA, ECDSA, SSH"),
    "paragonie/sodium_compat": V("X25519, Ed25519"),
    "kornrunner/ethereum-offline-raw-tx": V("secp256k1 ECDSA (Ethereum)"),
  },
  nuget: {
    "bouncycastle.cryptography": M("RSA, ECDSA and post-quantum algorithms"),
    "portable.bouncycastle": V("RSA, ECDSA; an older BouncyCastle"),
    "system.identitymodel.tokens.jwt": V("RS256, ES256 and other JWT signatures"),
    "microsoft.identitymodel.tokens": V("RS256, ES256 and other JWT signatures"),
    "jose-jwt": V("JOSE: RSA, ECDSA"),
    "nethereum.web3": V("secp256k1 ECDSA (Ethereum)"),
    "nsec.cryptography": V("X25519, Ed25519"),
  },
};

const MANIFEST = /(^|\/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile|setup\.cfg|go\.mod|pom\.xml|build\.gradle(\.kts)?|Cargo\.toml|Gemfile|composer\.json|[^/]+\.csproj|packages\.config|Directory\.Packages\.props)$/i;

/** Whether a path is a package manifest this reads. */
export function isManifest(path: string): boolean {
  return MANIFEST.test(path);
}

type Hit = { name: string; version?: string; line: number };

function lineOf(lines: string[], needle: string, from = 0): number {
  for (let i = from; i < lines.length; i++) if (lines[i].includes(needle)) return i + 1;
  return 1;
}

function npm(lines: string[], text: string): Hit[] {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(text);
  } catch {
    return [];
  }
  const out: Hit[] = [];
  // Runtime dependencies only: build tools and test helpers don't ship.
  for (const key of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = doc[key];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, version] of Object.entries(deps as Record<string, unknown>)) {
      out.push({ name, version: typeof version === "string" ? version : undefined, line: lineOf(lines, `"${name}"`) });
    }
  }
  return out;
}

function composer(lines: string[], text: string): Hit[] {
  try {
    const doc = JSON.parse(text) as { require?: Record<string, string> };
    return Object.entries(doc.require ?? {}).map(([name, version]) => ({ name, version, line: lineOf(lines, `"${name}"`) }));
  } catch {
    return [];
  }
}

function pythonReq(lines: string[]): Hit[] {
  const out: Hit[] = [];
  lines.forEach((l, i) => {
    const m = l.replace(/#.*/, "").trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=)\s*([^\s,;]+))?/);
    if (m && !l.trim().startsWith("-")) out.push({ name: m[1], version: m[2] === "==" ? m[3] : undefined, line: i + 1 });
  });
  return out;
}

function pyproject(lines: string[]): Hit[] {
  const out: Hit[] = [];
  let section = "";
  let inArray = false;
  lines.forEach((l, i) => {
    const t = l.replace(/\s#.*$/, "").trim();
    const sec = t.match(/^\[([^\]]+)\]$/);
    if (sec) {
      section = sec[1];
      inArray = false;
      return;
    }
    // PEP 621: dependencies = ["cryptography>=42", ...], possibly over several lines.
    if (section === "project" && /^dependencies\s*=/.test(t)) inArray = true;
    if (inArray || section.startsWith("project.optional-dependencies")) {
      for (const m of t.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==\s*([^"',;\s]+))?[^"']*["']/g)) out.push({ name: m[1], version: m[2], line: i + 1 });
      if (/\]\s*,?$/.test(t)) inArray = false;
      return;
    }
    // Poetry and Pipfile: name = "^1.2" or name = { version = "..." }
    if (/^(tool\.poetry\.(group\.[^.]+\.)?dependencies|packages)$/.test(section)) {
      const m = t.match(/^["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=\s*(?:["']([^"']*)["']|\{)/);
      if (m && m[1].toLowerCase() !== "python") out.push({ name: m[1], version: m[2] && /^\d/.test(m[2]) ? m[2] : undefined, line: i + 1 });
    }
  });
  return out;
}

function gomod(lines: string[]): Hit[] {
  const out: Hit[] = [];
  let block = false;
  lines.forEach((l, i) => {
    const t = l.replace(/\/\/.*$/, "").trim();
    if (/^require\s*\($/.test(t)) return void (block = true);
    if (block && t === ")") return void (block = false);
    const m = (block ? t : t.replace(/^require\s+/, "")).match(/^([a-z0-9.-]+\.[a-z]{2,}\/[^\s]+)\s+(v[^\s]+)$/i);
    if (m && (block || /^require\s/.test(t))) out.push({ name: m[1], version: m[2], line: i + 1 });
  });
  return out;
}

function cargo(lines: string[]): Hit[] {
  const out: Hit[] = [];
  let deps = false;
  lines.forEach((l, i) => {
    const t = l.replace(/\s#.*$/, "").trim();
    const sec = t.match(/^\[([^\]]+)\]$/);
    if (sec) {
      const s = sec[1];
      deps = /(^|\.)dependencies$/.test(s) && !/dev-dependencies|build-dependencies/.test(s);
      const one = s.match(/^dependencies\.([A-Za-z0-9_-]+)$/);
      if (one) out.push({ name: one[1], line: i + 1 });
      return;
    }
    if (!deps) return;
    const m = t.match(/^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|\{[^}]*?version\s*=\s*"([^"]*)")?/);
    if (m) out.push({ name: m[1], version: m[2] ?? m[3], line: i + 1 });
  });
  return out;
}

function gemfile(lines: string[]): Hit[] {
  const out: Hit[] = [];
  lines.forEach((l, i) => {
    const m = l.match(/^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?/);
    if (m) out.push({ name: m[1], version: m[2], line: i + 1 });
  });
  return out;
}

function maven(lines: string[], text: string): Hit[] {
  const out: Hit[] = [];
  // Only <dependency> blocks, so the project's own groupId and plugins don't count.
  for (const m of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const g = m[1].match(/<groupId>\s*([^<\s]+)\s*<\/groupId>/)?.[1];
    const a = m[1].match(/<artifactId>\s*([^<\s]+)\s*<\/artifactId>/)?.[1];
    if (!g || !a) continue;
    const v = m[1].match(/<version>\s*([^<\s$]+)\s*<\/version>/)?.[1];
    const scope = m[1].match(/<scope>\s*([^<\s]+)\s*<\/scope>/)?.[1];
    if (scope === "test") continue;
    const at = text.slice(0, m.index! + m[0].indexOf(a)).split("\n").length;
    out.push({ name: `${g}:${a}`, version: v, line: at });
  }
  return out;
}

function gradle(lines: string[]): Hit[] {
  const out: Hit[] = [];
  lines.forEach((l, i) => {
    const m = l.match(/^\s*(implementation|api|compile|runtimeOnly|compileOnly)\s*\(?\s*["']([^:"'\s]+):([^:"'\s]+)(?::([^"'\s]+))?["']/);
    if (m) out.push({ name: `${m[2]}:${m[3]}`, version: m[4], line: i + 1 });
  });
  return out;
}

function nuget(lines: string[]): Hit[] {
  const out: Hit[] = [];
  lines.forEach((l, i) => {
    const m = l.match(/<(?:PackageReference|PackageVersion|package)\s[^>]*?(?:Include|id)\s*=\s*"([^"]+)"(?:[^>]*?[Vv]ersion\s*=\s*"([^"]+)")?/);
    if (m) out.push({ name: m[1], version: m[2], line: i + 1 });
  });
  return out;
}

/** What the library list says about a package, or undefined when it isn't an encryption library. */
export function knownLibrary(eco: keyof typeof KNOWN, name: string): Known | undefined {
  const key = norm(eco, name);
  const table = KNOWN[eco] as Record<string, Known>;
  if (Object.hasOwn(table, key)) return table[key];
  const maven = key.replace(/-jdk\d+(on)?$/, "-jdk18on");
  return eco === "maven" && Object.hasOwn(KNOWN.maven, maven) ? (KNOWN.maven as Record<string, Known>)[maven] : undefined;
}

function ecosystemOf(path: string): keyof typeof KNOWN | null {
  const f = path.split("/").pop()!.toLowerCase();
  if (f === "package.json") return "npm";
  if (f === "composer.json") return "composer";
  if (/^requirements.*\.txt$|^pyproject\.toml$|^pipfile$|^setup\.cfg$/.test(f)) return "pypi";
  if (f === "go.mod") return "golang";
  if (f === "pom.xml" || f.startsWith("build.gradle")) return "maven";
  if (f === "cargo.toml") return "cargo";
  if (f === "gemfile") return "gem";
  if (f.endsWith(".csproj") || f === "packages.config" || f === "directory.packages.props") return "nuget";
  return null;
}

/** Normalize a package name the way its registry compares names. */
/** Every library this scanner names, by ecosystem: the list Hard Keel's advisory feed watches. */
export function knownLibraries(): { ecosystem: keyof typeof KNOWN; name: string }[] {
  return (Object.keys(KNOWN) as (keyof typeof KNOWN)[]).flatMap((ecosystem) => Object.keys(KNOWN[ecosystem]).map((name) => ({ ecosystem, name })));
}

function norm(eco: keyof typeof KNOWN, name: string): string {
  const n = name.toLowerCase();
  return eco === "pypi" ? n.replace(/[-_.]+/g, "-") : n;
}

/** Encryption libraries named in one manifest. */
export function findLibraries(path: string, content: string): Library[] {
  if (!isManifest(path) || content.includes("\u0000")) return [];
  const eco = ecosystemOf(path);
  if (!eco) return [];
  const lines = content.split(/\r?\n/);
  const f = path.split("/").pop()!.toLowerCase();
  let hits: Hit[];
  if (eco === "npm") hits = npm(lines, content);
  else if (eco === "composer") hits = composer(lines, content);
  else if (eco === "pypi") hits = f.endsWith(".txt") ? pythonReq(lines) : f === "setup.cfg" ? pythonReq(lines.map((l) => (/^\s+[A-Za-z]/.test(l) ? l.trim() : ""))) : pyproject(lines);
  else if (eco === "golang") hits = gomod(lines);
  else if (eco === "maven") hits = f === "pom.xml" ? maven(lines, content) : gradle(lines);
  else if (eco === "cargo") hits = cargo(lines);
  else if (eco === "gem") hits = gemfile(lines);
  else hits = nuget(lines);
  const out: Library[] = [];
  const seen = new Set<string>();
  for (const h of hits) {
    const key = norm(eco, h.name);
    const k = knownLibrary(eco, h.name);
    if (!k || seen.has(key)) continue;
    seen.add(key);
    out.push({ name: h.name, ...(h.version ? { version: h.version } : {}), ecosystem: eco, file: path, line: h.line, provides: k.provides, risk: k.risk });
  }
  return out;
}

/** A package URL (purl) for the CBOM, with the version only when the manifest pins one exactly. */
export function purlOf(l: Library): string {
  // A system package's version is the one installed, so it always goes in.
  if (l.ecosystem === "deb" || l.ecosystem === "apk") return `pkg:${l.ecosystem}/${encodeURIComponent(l.namespace ?? (l.ecosystem === "apk" ? "alpine" : "debian"))}/${encodeURIComponent(l.name)}${l.version ? `@${encodeURIComponent(l.version)}` : ""}`;
  const exact = l.version && /^v?\d+(\.\d+)*([-+][0-9A-Za-z.-]+)?$/.test(l.version) ? l.version : undefined;
  let name: string;
  if (l.ecosystem === "maven") {
    const [g, a] = l.name.split(":");
    name = `${encodeURIComponent(g)}/${encodeURIComponent(a)}`;
  } else if (l.ecosystem === "npm" && l.name.startsWith("@")) {
    const [scope, pkg] = l.name.split("/");
    name = `${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}`;
  } else if (l.ecosystem === "golang" || l.ecosystem === "composer") {
    name = l.name.split("/").map(encodeURIComponent).join("/");
  } else name = encodeURIComponent(l.ecosystem === "pypi" ? norm("pypi", l.name) : l.name);
  return `pkg:${l.ecosystem}/${name}${exact ? `@${encodeURIComponent(exact)}` : ""}`;
}
