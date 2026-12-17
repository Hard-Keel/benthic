// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Hard Keel's advisory feed: new threats written in Benthic's own terms (a library and version range, an
// algorithm and key size, a cipher suite, a protocol version), matched on this server against the
// inventory its last runs kept. No rescan, and the inventory never leaves.
//
// The feed is one static file, signed by Hard Keel's feed key (Ed25519, plus ML-DSA-65 where this Node
// can check it) and encrypted with a key for its day. The day keys come with the answer to the seat
// check Benthic already makes before each paid run, so a lapsed subscription stops opening new feeds.
// Fetching the file sends nothing about this server. When an advisory matches, Benthic tells Hard Keel
// which advisory and how many items, never which items.

import { createDecipheriv, createPublicKey, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { settingsPath } from "./share-config.ts";
import type { AuditRun, WatchConfig } from "./audit.ts";
import { FEED_KEYS, type FeedKey } from "./feed-keys.ts";

export const FEED_URL = "https://feed.hardkeel.com/benthic/v1/feed.json";
export const FEED_FORMAT = "hardkeel-benthic-feed/v1";
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];
const ADVISORY_ID = /^HKA-\d{4}-\d{4,6}$/;
/** A feed this old is refused even when its signature is good: the job republishes every few hours. */
export const FEED_MAX_AGE = 3 * 86_400_000;
/** Day keys from a seat answer this old are asked for again before the next feed check. */
export const KEYS_MAX_AGE = 12 * 3_600_000;
const MAX_FEED_BYTES = 4_194_304;

export interface Range { introduced?: string; fixed?: string; lastAffected?: string }
export interface Advisory {
  id: string;
  severity: Severity;
  title: string;
  fix: string;
  source: { name: string; id: string; url: string };
  published: string;
  /** Before this time a critical match goes to the inbox only, not to webhooks (the staged rollout). */
  pushAfter?: string;
  match:
    | { library: { ecosystem: string; name: string; namespace?: string; ranges: Range[] } }
    | { algorithm: { names: string[]; keySizeBelow?: number } }
    | { cipherSuite: { names: string[] } }
    | { protocol: { names: string[] } };
}
export interface Feed { version: number; issuedAt: string; advisories: Advisory[]; withdrawn: string[] }

/** What the seat answer carries for the feed. */
export interface FeedAccess { keys: Record<string, string>; version: number; withdrawn: string[]; at: string }

const folder = (env: NodeJS.ProcessEnv) => dirname(settingsPath(env));
export const feedUrl = (env: NodeJS.ProcessEnv = process.env) => env.BENTHIC_FEED || FEED_URL;

// ---------- day keys, from the seat answer ----------

const ACCESS_FILE = "benthic-feed-access.json";

/** Keeps the feed part of a seat answer, or forgets it when the answer had none (a lapsed plan). */
export function saveAccess(feed: unknown, env: NodeJS.ProcessEnv = process.env, now = Date.now()): void {
  const p = join(folder(env), ACCESS_FILE);
  const f = feed as Partial<FeedAccess> | undefined;
  const ok = f && typeof f.keys === "object" && f.keys && Object.entries(f.keys).every(([d, k]) => /^\d{4}-\d{2}-\d{2}$/.test(d) && /^[0-9a-f]{64}$/.test(String(k)))
    && Number.isInteger(f.version) && Array.isArray(f.withdrawn) && f.withdrawn.every((x) => ADVISORY_ID.test(String(x)));
  mkdirSync(folder(env), { recursive: true, mode: 0o700 });
  writeFileSync(p, JSON.stringify(ok ? { keys: f.keys, version: f.version, withdrawn: f.withdrawn, at: new Date(now).toISOString() } : null) + "\n", { mode: 0o600 });
}

export function loadAccess(env: NodeJS.ProcessEnv = process.env): FeedAccess | null {
  try {
    return JSON.parse(readFileSync(join(folder(env), ACCESS_FILE), "utf8"));
  } catch {
    return null;
  }
}

// ---------- the file ----------

export interface Envelope { format: string; version: number; issuedAt: string; day: string; nonce: string; data: string; sig: { keyId: string; ed25519: string; mldsa65?: string } }

export const envelopeBytes = (e: Envelope) => Buffer.from(JSON.stringify({ data: e.data, day: e.day, format: e.format, issuedAt: e.issuedAt, nonce: e.nonce, version: e.version }));

/** ML-DSA-65 needs a Node built with it (24.7 and later). Older ones check Ed25519 alone. */
function mldsaKey(k: FeedKey) {
  if (!k.mldsa65) return null;
  try { return createPublicKey(k.mldsa65); } catch { return null; }
}

/** Checks the envelope's signatures against the keys built into this Benthic. */
export function checkEnvelope(e: Envelope, keys: FeedKey[] = FEED_KEYS): { ok: true; both: boolean } | { ok: false; why: string } {
  if (e?.format !== FEED_FORMAT || !Number.isInteger(e.version) || typeof e.data !== "string" || typeof e.nonce !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(e.day ?? "")) return { ok: false, why: "The advisory feed isn't in a form this Benthic reads. Update Benthic." };
  const k = keys.find((x) => x.keyId === e.sig?.keyId);
  if (!k) return { ok: false, why: `The advisory feed is signed with key ${String(e.sig?.keyId)}, which this Benthic doesn't know. Update Benthic.` };
  const bytes = envelopeBytes(e);
  if (!verify(null, bytes, createPublicKey(k.ed25519), Buffer.from(String(e.sig.ed25519), "base64"))) return { ok: false, why: "The advisory feed's Ed25519 signature doesn't match. It was ignored." };
  const ml = mldsaKey(k);
  if (ml && k.mldsa65) {
    if (!e.sig.mldsa65) return { ok: false, why: "The advisory feed has no ML-DSA-65 signature. It was ignored." };
    let good = false;
    try { good = verify(null, bytes, ml, Buffer.from(e.sig.mldsa65, "base64")); } catch {}
    if (!good) return { ok: false, why: "The advisory feed's ML-DSA-65 signature doesn't match. It was ignored." };
  }
  return { ok: true, both: Boolean(ml) };
}

export function openEnvelope(e: Envelope, dayKeyHex: string): Feed | null {
  try {
    const raw = Buffer.from(e.data, "base64");
    const d = createDecipheriv("aes-256-gcm", Buffer.from(dayKeyHex, "hex"), Buffer.from(e.nonce, "base64"));
    d.setAAD(Buffer.from(`hk-feed|${e.version}|${e.day}`));
    d.setAuthTag(raw.subarray(raw.length - 16));
    const f = JSON.parse(Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]).toString("utf8"));
    return f?.version === e.version && Array.isArray(f.advisories) ? { version: f.version, issuedAt: String(f.issuedAt), advisories: f.advisories.filter(validAdvisory), withdrawn: Array.isArray(f.withdrawn) ? f.withdrawn : [] } : null;
  } catch {
    return null;
  }
}

function validAdvisory(a: any): a is Advisory {
  if (!a || !ADVISORY_ID.test(a.id) || !SEVERITIES.includes(a.severity) || typeof a.title !== "string" || typeof a.fix !== "string" || !a.match) return false;
  const kinds = Object.keys(a.match);
  return kinds.length === 1 && ["library", "algorithm", "cipherSuite", "protocol"].includes(kinds[0]);
}

// ---------- versions ----------

/** Debian's version order (dpkg): epoch, then upstream and revision, with ~ before anything. */
export function compareDeb(a: string, b: string): number {
  const split = (v: string) => {
    const e = /^(\d+):(.*)$/.exec(v);
    const rest = e ? e[2] : v;
    const i = rest.lastIndexOf("-");
    return { epoch: e ? Number(e[1]) : 0, up: i >= 0 ? rest.slice(0, i) : rest, rev: i >= 0 ? rest.slice(i + 1) : "0" };
  };
  const order = (c: string) => (c === "~" ? -1 : c === "" ? 0 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256);
  const part = (x: string, y: string): number => {
    let i = 0;
    let j = 0;
    while (i < x.length || j < y.length) {
      while ((i < x.length && !/\d/.test(x[i])) || (j < y.length && !/\d/.test(y[j]))) {
        const c = order(i < x.length && !/\d/.test(x[i]) ? x[i] : "");
        const d = order(j < y.length && !/\d/.test(y[j]) ? y[j] : "");
        if (c !== d) return c - d;
        if (i < x.length && !/\d/.test(x[i])) i++;
        if (j < y.length && !/\d/.test(y[j])) j++;
      }
      let n = "";
      let m = "";
      while (i < x.length && /\d/.test(x[i])) n += x[i++];
      while (j < y.length && /\d/.test(y[j])) m += y[j++];
      const diff = Number(n || 0) - Number(m || 0);
      if (diff) return diff;
    }
    return 0;
  };
  const A = split(a);
  const B = split(b);
  return A.epoch - B.epoch || part(A.up, B.up) || part(A.rev, B.rev);
}

/** Order for the other ecosystems: dotted numbers, and a pre-release ("-rc1", "a1") before its release. */
export function compareVersion(a: string, b: string): number {
  const norm = (v: string) => {
    const s = v.trim().replace(/^v/i, "").replace(/\+.*$/, "");
    const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(s);
    return { nums: (m ? m[1] : "0").split(".").map(Number), pre: (m ? m[2] : s).replace(/^[-.]/, "") };
  };
  const A = norm(a);
  const B = norm(b);
  for (let i = 0; i < Math.max(A.nums.length, B.nums.length); i++) {
    const d = (A.nums[i] ?? 0) - (B.nums[i] ?? 0);
    if (d) return d;
  }
  if (A.pre === B.pre) return 0;
  if (!A.pre) return 1;
  if (!B.pre) return -1;
  const pa = A.pre.split(/[.-]/);
  const pb = B.pre.split(/[.-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if (pa[i] === undefined) return -1;
    if (pb[i] === undefined) return 1;
    const na = /^\d+$/.test(pa[i]);
    const nb = /^\d+$/.test(pb[i]);
    if (na && nb && Number(pa[i]) !== Number(pb[i])) return Number(pa[i]) - Number(pb[i]);
    if (na !== nb) return na ? -1 : 1;
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

/** Whether a version falls in any of the ranges (OSV's introduced / fixed / last affected). */
export function inRanges(version: string, ranges: Range[], ecosystem: string): boolean {
  const cmp = ecosystem === "deb" ? compareDeb : compareVersion;
  return ranges.some((r) => (!r.introduced || r.introduced === "0" || cmp(version, r.introduced) >= 0)
    && (r.fixed ? cmp(version, r.fixed) < 0 : r.lastAffected ? cmp(version, r.lastAffected) <= 0 : true));
}

// ---------- what this server has, kept after every run ----------

export interface MatchInventory {
  libraries: { ecosystem: string; namespace?: string; name: string; version: string }[];
  algorithms: { name: string; keySize?: number }[];
  suites: string[];
  protocols: string[];
}
const INVENTORY_FILE = "feed-inventory.json";

/** A library from a CBOM component's package URL: pkg:<type>/<namespace>/<name>@<version>. */
export function parsePurl(purl: string): MatchInventory["libraries"][number] | null {
  const m = /^pkg:([a-z]+)\/(.+?)@([^?#]+)/.exec(purl);
  if (!m) return null;
  const parts = m[2].split("/").map(decodeURIComponent);
  const name = parts.pop()!;
  const ns = parts.join("/");
  const ecosystem = m[1] === "pypi" ? "pypi" : m[1];
  if (ecosystem === "deb" || ecosystem === "apk") return { ecosystem, namespace: ns, name, version: decodeURIComponent(m[3]) };
  return { ecosystem, name: ecosystem === "maven" ? `${ns}:${name}` : ns ? `${ns}/${name}` : name, version: decodeURIComponent(m[3]) };
}

function walkCbom(cbom: any, inv: MatchInventory): void {
  for (const c of Array.isArray(cbom?.components) ? cbom.components : []) {
    if (typeof c?.purl === "string") {
      const lib = parsePurl(c.purl);
      if (lib) inv.libraries.push(lib);
    }
    const p = c?.cryptoProperties?.protocolProperties;
    if (p) {
      if (typeof c.name === "string") inv.protocols.push(c.name);
      for (const s of Array.isArray(p.cipherSuites) ? p.cipherSuites : []) if (typeof s?.name === "string") inv.suites.push(s.name);
    }
  }
}

/** The libraries, cipher suites and protocols in one CBOM (Hard Keel's feed job tests entries on these). */
export function inventoryFromCbom(cbom: unknown): MatchInventory {
  const inv: MatchInventory = { libraries: [], algorithms: [], suites: [], protocols: [] };
  walkCbom(cbom, inv);
  for (const c of Array.isArray((cbom as any)?.components) ? (cbom as any).components : []) {
    // "RSA-2048" -> RSA with a 2048-bit key; other names as they stand.
    if (c?.cryptoProperties?.assetType !== "algorithm" || typeof c.name !== "string") continue;
    const m = /^([A-Za-z]+)-(\d{3,5})$/.exec(c.name);
    inv.algorithms.push(m ? { name: m[1], keySize: Number(m[2]) } : { name: c.name });
  }
  return inv;
}

/** Updates this config's kept inventory with the jobs a run covered. Jobs a watch run skipped keep theirs. */
export function keepInventory(cfg: WatchConfig, run: AuditRun): MatchInventory {
  const p = join(cfg.out, INVENTORY_FILE);
  let byJob: Record<string, MatchInventory> = {};
  try { byJob = JSON.parse(readFileSync(p, "utf8")).jobs ?? {}; } catch {}
  for (const r of run.results) {
    if (r.error && !r.findings.length && !r.inventory.length) continue;
    const inv: MatchInventory = { libraries: [], algorithms: [], suites: [], protocols: [] };
    for (const i of r.inventory) inv.algorithms.push({ name: i.algorithm, ...(i.keySize ? { keySize: i.keySize } : {}) });
    for (const f of r.findings) if (f.kind !== "secret" && f.algorithm) inv.algorithms.push({ name: f.algorithm, ...((f as any).keySize ? { keySize: (f as any).keySize } : {}) });
    walkCbom(r.cbom, inv);
    byJob[r.name] = inv;
  }
  for (const name of Object.keys(byJob)) if (!cfg.jobs.some((j) => j.name === name)) delete byJob[name];
  mkdirSync(cfg.out, { recursive: true });
  writeFileSync(p, JSON.stringify({ at: new Date().toISOString(), jobs: byJob }) + "\n");
  return mergeInventory(byJob);
}

export function loadInventory(cfg: WatchConfig): MatchInventory | null {
  try { return mergeInventory(JSON.parse(readFileSync(join(cfg.out, INVENTORY_FILE), "utf8")).jobs ?? {}); } catch { return null; }
}

function mergeInventory(byJob: Record<string, MatchInventory>): MatchInventory {
  const out: MatchInventory = { libraries: [], algorithms: [], suites: [], protocols: [] };
  for (const v of Object.values(byJob)) {
    out.libraries.push(...(v.libraries ?? []));
    out.algorithms.push(...(v.algorithms ?? []));
    out.suites.push(...(v.suites ?? []));
    out.protocols.push(...(v.protocols ?? []));
  }
  return out;
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** How many items in this inventory an advisory matches (0 for none). */
export function matchCount(a: Advisory, inv: MatchInventory): number {
  const m = a.match as any;
  if (m.library) {
    const l = m.library;
    return inv.libraries.filter((x) => x.ecosystem === l.ecosystem && same(x.name, l.name) && (!l.namespace || same(x.namespace ?? "", l.namespace)) && inRanges(x.version, l.ranges ?? [], l.ecosystem)).length;
  }
  if (m.algorithm) {
    const names: string[] = m.algorithm.names ?? [];
    const below: number | undefined = m.algorithm.keySizeBelow;
    return inv.algorithms.filter((x) => names.some((n) => same(n, x.name)) && (below === undefined || (x.keySize !== undefined && x.keySize < below))).length;
  }
  if (m.cipherSuite) return inv.suites.filter((s) => (m.cipherSuite.names as string[]).some((n) => same(n, s))).length;
  if (m.protocol) return inv.protocols.filter((s) => (m.protocol.names as string[]).some((n) => same(n, s))).length;
  return 0;
}

// ---------- the check ----------

const STATE_FILE = "feed-state.json";
const CACHE_FILE = "benthic-feed.json";

export interface FeedMatch { id: string; severity: Severity; items: number; title: string; fix: string; source: Advisory["source"]; pushAfter?: string }
export interface FeedCheck { lines: string[]; matches: FeedMatch[]; fresh: FeedMatch[]; feed?: Feed; withdrawn: string[] }

type Fetch = typeof fetch;

/**
 * Fetches the feed (or uses the copy kept since the last fetch), checks and opens it, and matches it
 * against this config's kept inventory. fresh holds the matches not reported for this config before.
 */
export async function checkFeed(cfg: WatchConfig, opts: { env?: NodeJS.ProcessEnv; fetch?: Fetch; now?: number; keys?: FeedKey[] } = {}): Promise<FeedCheck> {
  const env = opts.env ?? process.env;
  const now = opts.now ?? Date.now();
  const access = loadAccess(env);
  const none: FeedCheck = { lines: [], matches: [], fresh: [], withdrawn: [] };
  if (!access || !Object.keys(access.keys).length) return none;
  if (!(opts.keys ?? FEED_KEYS).length) return none; // no feed key published yet
  const f = opts.fetch ?? fetch;
  const cachePath = join(folder(env), CACHE_FILE);
  let cached: { etag?: string; envelope?: Envelope; highest?: number } = {};
  try { cached = JSON.parse(readFileSync(cachePath, "utf8")); } catch {}
  let envelope = cached.envelope;
  let etag = cached.etag;
  try {
    const res = await f(feedUrl(env), { headers: etag ? { "if-none-match": etag } : {}, signal: AbortSignal.timeout(20_000), redirect: "error" });
    if (res.status === 200) {
      const text = await res.text();
      if (text.length <= MAX_FEED_BYTES) {
        envelope = JSON.parse(text);
        etag = res.headers.get("etag") ?? undefined;
      }
    }
  } catch {
    // Unreachable: the kept copy is still checked below, and the next check tries again.
  }
  if (!envelope) return { ...none, lines: ["Couldn't fetch Hard Keel's advisory feed. The next run tries again."] };
  const checked = checkEnvelope(envelope, opts.keys);
  if (!checked.ok) return { ...none, lines: [checked.why] };
  const highest = Math.max(cached.highest ?? 0, access.version ?? 0);
  if (envelope.version < highest) return { ...none, lines: [`Refused an older advisory feed (version ${envelope.version}; this server has seen ${highest}).`] };
  if (now - Date.parse(envelope.issuedAt) > FEED_MAX_AGE) return { ...none, lines: ["Hard Keel's advisory feed is more than three days old, so it wasn't used. The next run tries again."] };
  const key = access.keys[envelope.day];
  if (!key) return { ...none, lines: ["This server has no key for the current advisory feed. The next paid run gets one."] };
  const feed = openEnvelope(envelope, key);
  if (!feed) return { ...none, lines: ["Hard Keel's advisory feed didn't open with this server's key. The next run tries again."] };
  mkdirSync(folder(env), { recursive: true, mode: 0o700 });
  writeFileSync(cachePath, JSON.stringify({ etag, envelope, highest: Math.max(highest, envelope.version) }) + "\n", { mode: 0o600 });
  const withdrawn = [...new Set([...(access.withdrawn ?? []), ...feed.withdrawn])];
  const inv = loadInventory(cfg);
  if (!inv) return { ...none, feed, withdrawn };
  const matches: FeedMatch[] = [];
  for (const a of feed.advisories) {
    if (withdrawn.includes(a.id)) continue;
    const items = matchCount(a, inv);
    if (items) matches.push({ id: a.id, severity: a.severity, items, title: a.title, fix: a.fix, source: a.source, ...(a.pushAfter ? { pushAfter: a.pushAfter } : {}) });
  }
  const statePath = join(cfg.out, STATE_FILE);
  let state: { reported: Record<string, string> } = { reported: {} };
  try { state = { reported: {}, ...JSON.parse(readFileSync(statePath, "utf8")) }; } catch {}
  const fresh = matches.filter((m) => !state.reported[m.id]);
  // Matches that stopped matching (fixed) can be reported again if they come back.
  for (const id of Object.keys(state.reported)) if (!matches.some((m) => m.id === id)) delete state.reported[id];
  writeFileSync(statePath, JSON.stringify(state) + "\n");
  const lines = fresh.map((m) => `New advisory ${m.id} (${m.severity}): ${m.title}. ${m.items} item${m.items === 1 ? "" : "s"} on this server. Fix: ${m.fix}`);
  return { lines, matches, fresh, feed, withdrawn };
}

/** Marks matches as reported for this config once Hard Keel has them, so they aren't sent again. */
export function markReported(cfg: WatchConfig, ids: string[], now = Date.now()): void {
  const statePath = join(cfg.out, STATE_FILE);
  let state: { reported: Record<string, string> } = { reported: {} };
  try { state = { reported: {}, ...JSON.parse(readFileSync(statePath, "utf8")) }; } catch {}
  for (const id of ids) state.reported[id] = new Date(now).toISOString();
  writeFileSync(statePath, JSON.stringify(state) + "\n");
}

/** The advisories in the kept copy of the feed, for naming them in benthic alerts. */
export function keptAdvisories(env: NodeJS.ProcessEnv = process.env): Map<string, Advisory> {
  const out = new Map<string, Advisory>();
  try {
    const { envelope } = JSON.parse(readFileSync(join(folder(env), CACHE_FILE), "utf8"));
    const access = loadAccess(env);
    const key = access?.keys[envelope.day];
    const feed = key ? openEnvelope(envelope, key) : null;
    for (const a of feed?.advisories ?? []) out.set(a.id, a);
  } catch {}
  return out;
}

export const feedFilesExist = (env: NodeJS.ProcessEnv = process.env) => existsSync(join(folder(env), CACHE_FILE));
