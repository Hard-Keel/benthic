// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Gets the patch lists this machine needs: its own release's list and CISA's. They are static files, the same for
// everyone, so the only thing a download shows is which release was asked for. What is installed never leaves.
//
// The index is signed with the advisory feed's keys and names each file's SHA-256. A list with a bad signature, a
// wrong checksum, or older than one this machine has already seen is refused.

import { createHash, createPublicKey, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { FEED_KEYS, type FeedKey } from "./feed-keys.ts";
import { PATCH_FORMAT, type KevFile, type PatchFile } from "./patches.ts";
import type { WindowsFile } from "./patch-windows.ts";
import { settingsPath } from "./share-config.ts";

export const PATCH_URL = "https://feed.hardkeel.com/benthic/patches/v1";
const DAY = 86_400_000;
/** Older than this, the report says so. */
export const AGE_SAY = 3 * DAY;
/** Older than this, no clean result is given: a flaw under attack could be missing from it. */
export const AGE_LIMIT = 14 * DAY;
const MAX_FILE = 12_582_912;
const MAX_OPEN = 201_326_592;

export interface IndexEntry { path: string; sha256: string; size: number; rows: number; newest: string; issuedAt: string }
export interface PatchIndex { format: string; issuedAt: string; files: Record<string, IndexEntry>; sig: { keyId: string; ed25519: string; mldsa65?: string } }

const sorted = (x: any): any => (Array.isArray(x) ? x.map(sorted) : x && typeof x === "object" ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sorted(x[k])])) : x);
/** The bytes that are signed. The purpose stands in front, so no other signed file of ours can pass for this one. */
export const indexBytes = (i: PatchIndex): Buffer => Buffer.from("hk-patches|" + JSON.stringify(sorted({ files: i.files, format: i.format, issuedAt: i.issuedAt })));

export function checkIndex(i: PatchIndex, keys: FeedKey[] = FEED_KEYS): { ok: true } | { ok: false; why: string } {
  if (i?.format !== PATCH_FORMAT || !i.files || typeof i.files !== "object" || !(Date.parse(i.issuedAt) > 0)) return { ok: false, why: "the patch lists aren't in a form this Benthic reads; update Benthic" };
  for (const e of Object.values(i.files)) if (!/^[a-z0-9.-]+\.json\.gz$/.test(e?.path ?? "") || !/^[0-9a-f]{64}$/.test(e.sha256) || !(Date.parse(e.issuedAt) > 0)) return { ok: false, why: "the patch lists name a file in a form this Benthic doesn't read" };
  const k = keys.find((x) => x.keyId === i.sig?.keyId);
  if (!k) return { ok: false, why: "the patch lists are signed with a key this Benthic doesn't know; update Benthic" };
  const bytes = indexBytes(i);
  try {
    if (!verify(null, bytes, createPublicKey(k.ed25519), Buffer.from(String(i.sig.ed25519), "base64"))) return { ok: false, why: "the patch lists' Ed25519 signature doesn't match, so they were ignored" };
  } catch {
    return { ok: false, why: "the patch lists' signature couldn't be read, so they were ignored" };
  }
  if (!k.mldsa65) return { ok: true };
  let ml;
  try {
    ml = createPublicKey(k.mldsa65);
  } catch {
    return { ok: true }; // this Node can't check ML-DSA (before 24.7)
  }
  let good = false;
  try {
    good = Boolean(i.sig.mldsa65) && verify(null, bytes, ml, Buffer.from(String(i.sig.mldsa65), "base64"));
  } catch {}
  return good ? { ok: true } : { ok: false, why: "the patch lists' ML-DSA-65 signature is missing or doesn't match, so they were ignored" };
}

export interface PatchData {
  kev: KevFile;
  linux?: PatchFile;
  windows?: WindowsFile;
  /** Milliseconds since the oldest of the lists used was made. */
  age: number;
  issuedAt: string;
  from: "download" | "kept copy" | "folder";
}

export interface PatchDataOptions {
  /** A folder with index.json and the lists, carried over by hand. */
  dir?: string;
  /** Use the kept copy and open no connection. */
  offline?: boolean;
  env?: NodeJS.ProcessEnv;
  fetch?: typeof fetch;
  now?: number;
  keys?: FeedKey[];
}

/** Gets the list for one system ("ubuntu-24.04", "windows-all") and CISA's. "none" means there is no list for it. */
export async function loadPatchData(name: string, o: PatchDataOptions = {}): Promise<{ data: PatchData } | { none: true } | { error: string }> {
  const env = o.env ?? process.env;
  const now = o.now ?? Date.now();
  const base = (env.BENTHIC_PATCHES || PATCH_URL).replace(/\/+$/, "");
  const kept = join(dirname(settingsPath(env)), "patches");
  const f = o.fetch ?? fetch;
  const local = (dir: string): PatchIndex | null => {
    try {
      return JSON.parse(readFileSync(join(dir, "index.json"), "utf8"));
    } catch {
      return null;
    }
  };
  let newest = "";
  try {
    newest = String(JSON.parse(readFileSync(join(kept, "seen.json"), "utf8")).issuedAt ?? "");
  } catch {}

  let index: PatchIndex | null = null;
  let from: PatchData["from"] = "download";
  let trouble = "";
  if (o.dir) {
    index = local(o.dir);
    from = "folder";
    if (!index) return { error: `there is no index.json in ${o.dir}` };
  } else {
    if (!o.offline) {
      try {
        const r = await f(`${base}/index.json`, { signal: AbortSignal.timeout(20_000), redirect: "error" });
        if (!r.ok) throw new Error(`the server answered ${r.status}`);
        const got = (await r.json()) as PatchIndex;
        const ok = checkIndex(got, o.keys);
        if (!ok.ok) trouble = ok.why;
        else if (newest && got.issuedAt < newest) trouble = `the patch lists offered are older than ones this machine has already used (${newest.slice(0, 10)}), so they were refused`;
        else index = got;
      } catch (e) {
        trouble = `the patch lists couldn't be downloaded (${e instanceof Error ? e.message : String(e)})`;
      }
    }
    if (!index) {
      index = local(kept);
      from = "kept copy";
      if (!index) return { error: trouble || "no patch lists are kept on this machine yet; run once without --offline" };
    }
  }
  if (from !== "download") {
    const ok = checkIndex(index, o.keys);
    if (!ok.ok) return { error: ok.why };
  }
  if (!index.files.kev) return { error: "the patch lists are missing CISA's list" };
  if (!index.files[name]) return { none: true };

  const read = async (n: string): Promise<any> => {
    const e = index!.files[n];
    let b: Buffer | null = null;
    const good = (x: Buffer) => createHash("sha256").update(x).digest("hex") === e.sha256;
    for (const d of o.dir ? [o.dir] : [kept]) {
      const p = join(d, e.path);
      if (existsSync(p)) {
        const x = readFileSync(p);
        if (good(x)) b = x;
      }
    }
    if (!b && from === "download") {
      const r = await f(`${base}/${e.path}`, { signal: AbortSignal.timeout(60_000), redirect: "error" });
      if (!r.ok) throw new Error(`the server answered ${r.status} for ${n}`);
      const x = Buffer.from(await r.arrayBuffer());
      if (x.length > MAX_FILE) throw new Error(`the list for ${n} is larger than expected`);
      if (!good(x)) throw new Error(`the list for ${n} doesn't match its checksum`);
      b = x;
    }
    if (!b) throw new Error(`the list for ${n} isn't in ${from === "folder" ? o.dir : "the copy kept on this machine"}`);
    const j = JSON.parse(gunzipSync(b, { maxOutputLength: MAX_OPEN }).toString("utf8"));
    if (j.format !== PATCH_FORMAT) throw new Error(`the list for ${n} isn't in a form this Benthic reads`);
    if (from === "download") {
      // Written aside and moved in, so a run that is cut off never leaves half a file.
      mkdirSync(kept, { recursive: true, mode: 0o700 });
      const tmp = join(kept, `${e.path}.${process.pid}`);
      writeFileSync(tmp, b, { mode: 0o600 });
      renameSync(tmp, join(kept, e.path));
    }
    return j;
  };
  try {
    const kev: KevFile = await read("kev");
    const own = await read(name);
    if (from === "download") {
      writeFileSync(join(kept, "index.json"), JSON.stringify(index) + "\n", { mode: 0o600 });
      writeFileSync(join(kept, "seen.json"), JSON.stringify({ issuedAt: index.issuedAt }) + "\n", { mode: 0o600 });
    }
    const made = [index.files.kev.issuedAt, index.files[name].issuedAt].sort()[0];
    return { data: { kev, ...(name.startsWith("windows") ? { windows: own } : { linux: own }), age: Math.max(0, now - Date.parse(made)), issuedAt: made, from } };
  } catch (e) {
    // The new index is fine but a file didn't come. Yesterday's whole set is better than none.
    if (from === "download" && local(kept)) return loadPatchData(name, { ...o, offline: true });
    return { error: e instanceof Error ? e.message : String(e) };
  }
}
