// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Compare two encryption inventories (CycloneDX 1.6 CBOMs): what was added, what went away, and what
// changed, like a key size, a parameter set, a risk or the places it is used. Works on CBOMs from this
// tool and from other tools that write CycloneDX cryptographic assets.
//
//   quantum-scan diff before.cbom.json after.cbom.json [--format text|json] [--fail-on added,new-risk]

export interface Asset {
  key: string; // what makes two components the same asset: its type and name (or package URL)
  name: string;
  assetType: string; // algorithm, protocol, certificate, related-crypto-material, library
  risk?: string;
  version?: string;
  properties: Record<string, string>; // cryptoProperties flattened: algorithmProperties.parameterSetIdentifier = "256"
  places: string[]; // file:line
  /** The tool that wrote the CBOM, from its metadata, when it says. */
  tool?: string;
}

export interface AssetChange {
  name: string;
  /** The name in the first CBOM, when the two name the same asset differently ("ML-DSA (FIPS 204)" and "ML-DSA-65"). */
  formerName?: string;
  assetType: string;
  changes: { field: string; before?: string; after?: string }[];
  placesBefore: number;
  placesAfter: number;
  newFiles: string[];
  goneFiles: string[];
}

export interface CbomDiff {
  added: Asset[];
  removed: Asset[];
  changed: AssetChange[];
  unchanged: number;
}

// Risks that mean something to fix: a new one, or more places using it, is a step back.
const RISKY = new Set(["weak-now", "quantum-vulnerable", "secret", "exposed", "check"]);

function flatten(v: unknown, prefix: string, out: Record<string, string>): void {
  if (v === null || v === undefined) return;
  if (Array.isArray(v)) {
    const simple = v.every((x) => typeof x !== "object" || x === null);
    if (simple) out[prefix] = v.map(String).sort().join(", ");
    else v.forEach((x, i) => flatten(x, `${prefix}[${i}]`, out));
    return;
  }
  if (typeof v === "object") {
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) flatten(x, prefix ? `${prefix}.${k}` : k, out);
    return;
  }
  out[prefix] = String(v);
}

interface Component {
  type?: string;
  name?: string;
  version?: string;
  purl?: string;
  "bom-ref"?: string;
  cryptoProperties?: { assetType?: string; oid?: string } & Record<string, unknown>;
  properties?: { name: string; value: string }[];
  evidence?: { occurrences?: { location?: string; line?: number }[] };
  components?: Component[];
}

/** The assets in a CBOM. Throws a plain-English error when the file isn't one. */
export function readCbom(text: string, label: string): Asset[] {
  let doc: { bomFormat?: string; components?: Component[]; metadata?: { tools?: unknown } };
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error(`${label} isn't JSON. Use a CycloneDX CBOM, like the one --cbom writes.`);
  }
  if (doc.bomFormat !== "CycloneDX" || !Array.isArray(doc.components)) throw new Error(`${label} isn't a CycloneDX document with components.`);
  const tool = toolOf(doc.metadata?.tools);
  const out = new Map<string, Asset>();
  const walk = (list: Component[]) => {
    for (const c of list) {
      if (Array.isArray(c.components)) walk(c.components);
      const crypto = c.type === "cryptographic-asset" || c.cryptoProperties;
      const lib = c.type === "library" || c.type === "framework";
      if (!c.name || (!crypto && !lib)) continue;
      const assetType = crypto ? (c.cryptoProperties?.assetType ?? "unknown") : "library";
      const key = lib ? `library:${(c.purl ?? c.name).replace(/@[^@/]*$/, "").toLowerCase()}` : `${assetType}:${c.name.toLowerCase()}`;
      const properties: Record<string, string> = {};
      if (c.cryptoProperties) {
        const { assetType: _a, ...rest } = c.cryptoProperties;
        flatten(rest, "", properties);
      }
      const risk = c.properties?.find((p) => p.name === "hardkeel:risk")?.value;
      const places = (c.evidence?.occurrences ?? []).filter((o) => o.location).map((o) => `${o.location}${o.line ? `:${o.line}` : ""}`);
      const prev = out.get(key);
      if (prev) {
        prev.places.push(...places);
        continue;
      }
      out.set(key, { key, name: c.name, assetType, ...(risk ? { risk } : {}), ...(c.version ? { version: c.version } : {}), properties, places, ...(tool ? { tool } : {}) });
    }
  };
  walk(doc.components);
  return [...out.values()];
}

/** The name of the tool that wrote a CBOM: CycloneDX 1.5+ (tools.components) or the older list. */
function toolOf(tools: unknown): string | undefined {
  const list = Array.isArray(tools) ? tools : tools && typeof tools === "object" ? (tools as { components?: unknown }).components : undefined;
  const first = Array.isArray(list) ? (list[0] as { name?: unknown; vendor?: unknown } | undefined) : undefined;
  return typeof first?.name === "string" ? first.name : undefined;
}

const fileOf = (place: string) => place.replace(/:\d+$/, "");

// ---------- Which assets are the same, across tools ----------
// Two CBOMs from different tools name things their own way ("Ed25519" and "Ed25519 / Ed448 (EdDSA)",
// "ML-DSA-65" and "ML-DSA (FIPS 204)"). An object identifier plus the parameter set or curve is the
// same in both, so that decides first. Names are the fallback, only when an asset has no identifier.

/** OIDs that name a family, where the key size or curve says which one: RSA, elliptic curve, DH, DSA. */
const FAMILY_OIDS: [RegExp, string][] = [
  [/^1\.2\.840\.113549\.1\.1\.(1|5|11|12|13|14|10)$/, "rsa"], // rsaEncryption and the RSA signature OIDs
  [/^1\.2\.840\.10045\.(2\.1|4(\..+)?)$/, "ec"], // id-ecPublicKey and the ecdsa-with-* signature OIDs
  [/^1\.3\.132\.1\.12$/, "ecdh"],
  [/^1\.2\.840\.10046\.2\.1$|^1\.2\.840\.113549\.1\.3\.1$/, "dh"],
  [/^1\.2\.840\.10040\.4\.[13]$|^2\.16\.840\.1\.101\.3\.4\.3\.2$/, "dsa"],
];

/** Curve names in their common spellings, so P-256, secp256r1, prime256v1 and nistp256 are one. */
const CURVES: Record<string, string> = {
  p256: "p-256", secp256r1: "p-256", prime256v1: "p-256", nistp256: "p-256",
  p384: "p-384", secp384r1: "p-384", nistp384: "p-384",
  p521: "p-521", secp521r1: "p-521", nistp521: "p-521",
  p224: "p-224", secp224r1: "p-224",
  secp256k1: "secp256k1",
};

/** The OID's family and the parameter that tells members apart, or null when the asset has no OID. */
function identity(x: Asset): { family: string; param: string } | null {
  const oid = x.properties.oid?.trim();
  if (!oid) return null;
  const fam = FAMILY_OIDS.find(([re]) => re.test(oid));
  if (!fam) return { family: oid, param: "" }; // the OID pins the algorithm: ML-KEM-768, Ed25519, SHA-256
  const raw = x.properties["algorithmProperties.curve"] ?? x.properties["algorithmProperties.parameterSetIdentifier"] ?? "";
  const w = raw.toLowerCase().replace(/[^a-z0-9]/g, "");
  return { family: fam[1], param: CURVES[w] ?? w };
}

/**
 * Signing or agreeing keys, from the CycloneDX primitive. The same curve does both (ECDSA and ECDH),
 * so a signature never matches a key agreement. Other primitives say less: RSA is signature to one
 * tool and encryption to another.
 */
function useOf(x: Asset): string | undefined {
  const p = x.properties["algorithmProperties.primitive"];
  return p === "signature" ? "sign" : p === "key-agree" || p === "kem" ? "agree" : undefined;
}

/** A name's spellings: "Ed25519 / Ed448 (EdDSA)" is ed25519, ed448 and eddsa. */
function aliases(name: string): string[] {
  const parts = name.split(/\s*[/|,]\s*|\s*\(([^)]*)\)\s*/).filter(Boolean);
  return [...new Set(parts.map((p) => p.toLowerCase().replace(/^fips\s*\d+$/, "").replace(/[^a-z0-9]/g, "")).filter(Boolean))];
}

/** Whether two assets can be the same thing at all: same kind, and not one for signing and one for key agreement. */
function compatible(x: Asset, y: Asset): boolean {
  if (x.assetType !== y.assetType || x.assetType === "library") return false;
  const p = useOf(x);
  const q = useOf(y);
  return !p || !q || p === q;
}

/**
 * Pairs assets of the first CBOM with assets of the second: by name, then by OID with the parameter
 * set or curve, then by OID alone where only one of each is left, then by name spellings for assets
 * with no OID. A pair is only made when it is the one candidate on both sides.
 */
function pairUp(before: Asset[], after: Asset[]): [Asset, Asset][] {
  const pairs: [Asset, Asset][] = [];
  const left = new Set(before);
  const right = new Set(after);
  const take = (y: Asset, x: Asset) => {
    pairs.push([y, x]);
    left.delete(y);
    right.delete(x);
  };
  const byKey = new Map(before.map((y) => [y.key, y]));
  for (const x of after) {
    const y = byKey.get(x.key);
    if (y) take(y, x);
  }
  /** Match each remaining asset where exactly one on the other side fits, and it fits only this one. */
  const unique = (fits: (y: Asset, x: Asset) => boolean) => {
    for (const x of [...right]) {
      const ys = [...left].filter((y) => compatible(y, x) && fits(y, x));
      if (ys.length !== 1) continue;
      const xs = [...right].filter((x2) => compatible(ys[0], x2) && fits(ys[0], x2));
      if (xs.length === 1) take(ys[0], x);
    }
  };
  const ids = new Map([...before, ...after].map((a) => [a, identity(a)]));
  // The OID and the parameter set or curve, both given and equal.
  unique((y, x) => {
    const i = ids.get(y);
    const j = ids.get(x);
    return !!i && !!j && i.family === j.family && i.param === j.param;
  });
  // The same OID, where one side doesn't give the parameter set (or the OID already pins it).
  unique((y, x) => {
    const i = ids.get(y);
    const j = ids.get(x);
    return !!i && !!j && i.family === j.family && (!i.param || !j.param);
  });
  // No OID on one side: the name, in any of its spellings, or a family name for a member of it ("ml-dsa" for "ml-dsa-65").
  unique((y, x) => {
    if (ids.get(y) && ids.get(x)) return false;
    const a = aliases(y.name);
    const b = aliases(x.name);
    return a.some((n) => b.includes(n)) || a.some((n) => b.some((m) => familyOf(n, m)));
  });
  return pairs;
}

/** "mldsa" names the family of "mldsa65": a name plus a parameter set made of digits. */
const familyOf = (a: string, b: string) => (a.length >= 3 && b.startsWith(a) && /^\d+$/.test(b.slice(a.length))) || (b.length >= 3 && a.startsWith(b) && /^\d+$/.test(a.slice(b.length)));

export function diffCbom(before: Asset[], after: Asset[]): CbomDiff {
  const pairs = pairUp(before, after);
  const pairedBefore = new Set(pairs.map(([y]) => y));
  const pairedAfter = new Set(pairs.map(([, x]) => x));
  const added = after.filter((x) => !pairedAfter.has(x));
  const removed = before.filter((y) => !pairedBefore.has(y));
  // Two tools write different fields. A field only one of them writes is how it describes things, not a change.
  const toolsBefore = new Set(before.map((y) => y.tool ?? ""));
  const toolsAfter = new Set(after.map((x) => x.tool ?? ""));
  const sameTool = toolsBefore.size <= 1 && toolsAfter.size <= 1 && [...toolsBefore][0] === [...toolsAfter][0];
  const changed: AssetChange[] = [];
  let unchanged = 0;
  for (const [y, x] of pairs) {
    const changes: AssetChange["changes"] = [];
    const differ = (p?: string, q?: string) => (sameTool ? (p ?? "") !== (q ?? "") : p !== undefined && q !== undefined && p !== q);
    if (differ(y.risk, x.risk)) changes.push({ field: "risk", ...(y.risk ? { before: y.risk } : {}), ...(x.risk ? { after: x.risk } : {}) });
    if (differ(y.version, x.version)) changes.push({ field: "version", ...(y.version ? { before: y.version } : {}), ...(x.version ? { after: x.version } : {}) });
    for (const f of new Set([...Object.keys(y.properties), ...Object.keys(x.properties)])) {
      // An OID inside the same family (a key OID and a signature OID for ECDSA) is a spelling, not a change.
      if (f === "oid" && !sameTool) continue;
      if (differ(y.properties[f], x.properties[f])) changes.push({ field: f, ...(y.properties[f] !== undefined ? { before: y.properties[f] } : {}), ...(x.properties[f] !== undefined ? { after: x.properties[f] } : {}) });
    }
    // Places: by file, since lines move when anything above them changes.
    const fy = new Set(y.places.map(fileOf));
    const fx = new Set(x.places.map(fileOf));
    const newFiles = [...fx].filter((f) => !fy.has(f)).sort();
    const goneFiles = [...fy].filter((f) => !fx.has(f)).sort();
    const formerName = y.name !== x.name ? { formerName: y.name } : {};
    if (changes.length || newFiles.length || goneFiles.length || x.places.length !== y.places.length) changed.push({ name: x.name, ...formerName, assetType: x.assetType, changes, placesBefore: y.places.length, placesAfter: x.places.length, newFiles, goneFiles });
    else unchanged++;
  }
  const byName = (p: { name: string }, q: { name: string }) => p.name.localeCompare(q.name);
  return { added: added.sort(byName), removed: removed.sort(byName), changed: changed.sort(byName), unchanged };
}

/** Steps back: an asset added with a risk to fix, or one that became risky or is used in more places. */
export function newRisk(d: CbomDiff, after: Asset[]): string[] {
  const risk = new Map(after.map((x) => [`${x.assetType}:${x.name}`, x.risk]));
  const out: string[] = [];
  for (const x of d.added) if (x.risk && RISKY.has(x.risk)) out.push(x.name);
  for (const c of d.changed) {
    const r = risk.get(`${c.assetType}:${c.name}`);
    const became = c.changes.find((x) => x.field === "risk" && x.after && RISKY.has(x.after));
    if (became || (r && RISKY.has(r) && c.placesAfter > c.placesBefore)) out.push(c.name);
  }
  return out;
}

export function cbomDiffText(d: CbomDiff): string {
  if (!d.added.length && !d.removed.length && !d.changed.length) return `No change: the same ${d.unchanged} encryption asset${d.unchanged === 1 ? "" : "s"} in both.`;
  const out = [`${d.added.length} added, ${d.removed.length} removed, ${d.changed.length} changed, ${d.unchanged} the same.`];
  const label = (x: Asset) => `${x.name} (${x.assetType}${x.risk ? `, ${x.risk}` : ""})`;
  const where = (places: string[]) => (places.length ? `  ${places.slice(0, 3).join(", ")}${places.length > 3 ? `, and ${places.length - 3} more` : ""}` : "");
  if (d.added.length) {
    out.push("", "Added");
    for (const x of d.added) out.push(`  ${label(x)}${where(x.places)}`);
  }
  if (d.removed.length) {
    out.push("", "Removed");
    for (const x of d.removed) out.push(`  ${label(x)}`);
  }
  if (d.changed.length) {
    out.push("", "Changed");
    for (const c of d.changed) {
      const bits: string[] = [];
      if (c.placesAfter !== c.placesBefore) bits.push(`${c.placesBefore} -> ${c.placesAfter} places`);
      for (const x of c.changes) bits.push(`${x.field} ${x.before ?? "(none)"} -> ${x.after ?? "(none)"}`);
      if (c.newFiles.length) bits.push(`now also in ${c.newFiles.slice(0, 3).join(", ")}${c.newFiles.length > 3 ? ` and ${c.newFiles.length - 3} more` : ""}`);
      if (c.goneFiles.length) bits.push(`no longer in ${c.goneFiles.slice(0, 3).join(", ")}${c.goneFiles.length > 3 ? ` and ${c.goneFiles.length - 3} more` : ""}`);
      out.push(`  ${c.name} (${c.assetType}${c.formerName ? `, was "${c.formerName}"` : ""}): ${bits.join("; ")}`);
    }
  }
  return out.join("\n");
}
