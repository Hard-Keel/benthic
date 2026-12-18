// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Local settings for the command-line version: the random install ID, whether anonymized sharing is on,
// offline mode, the optional industry and size, and what the last run would have sent.
// Kept in one JSON file in the user's settings folder. Nothing here leaves the machine except
// through share.ts, and only the fields that file builds.

import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { inCi } from "./share.ts";

export { inCi };

// The two lists live in share-lists.ts, which has no Node imports, so the service can load them too.
import { INDUSTRIES, SIZES } from "./share-lists.ts";
export { INDUSTRIES, SIZES };
export type Industry = (typeof INDUSTRIES)[number];
export type Size = (typeof SIZES)[number];

/** Per-folder memory of the last run, so the next run can tell what was fixed. Counts only, no paths. */
export interface FolderState {
  rules: Record<string, number>; // rule id -> findings
  pqc: Record<string, number>; // post-quantum algorithm -> uses
}

export interface Settings {
  id: string; // random, made on this machine, linked to nothing
  sharing: "on" | "off";
  offline: boolean;
  noticeShown: boolean;
  industry?: Industry;
  size?: Size;
  profileAsked?: boolean; // the optional industry and size question was asked once
  ownershipToken: string; // value for the DNS record that proves a domain is yours
  lastShared?: unknown; // exactly what the last run sent, or would have sent
  state: Record<string, FolderState>; // key: hash of the folder path
}

/**
 * A setting from the environment. BENTHIC_<name> first, then QUANTUM_SCAN_<name>, the variable's name
 * before the scanner was called Benthic, so pipelines set up then keep working.
 */
export function envSetting(name: "SHARING" | "OFFLINE" | "CONFIG" | "CACHE", env: NodeJS.ProcessEnv = process.env): string | undefined {
  return env[`BENTHIC_${name}`] || env[`QUANTUM_SCAN_${name}`] || undefined;
}

function settingsFile(name: string, env: NodeJS.ProcessEnv, platform: string): string {
  if (platform === "win32" && env.APPDATA) return join(env.APPDATA, "Hard Keel", name);
  if (platform === "darwin") return join(homedir(), "Library", "Application Support", "Hard Keel", name);
  return join(env.XDG_CONFIG_HOME || join(homedir(), ".config"), "hardkeel", name);
}

/** Where settings are saved. */
export function settingsPath(env: NodeJS.ProcessEnv = process.env, platform = process.platform): string {
  const set = envSetting("CONFIG", env);
  return set ? resolve(set) : settingsFile("benthic.json", env, platform);
}

/** Where the once-a-day new-version check keeps its date, beside the settings. */
export function updateStampPath(env: NodeJS.ProcessEnv = process.env, platform = process.platform): string {
  const set = envSetting("CONFIG", env);
  return set ? join(dirname(resolve(set)), "benthic-update.json") : settingsFile("benthic-update.json", env, platform);
}

/**
 * Where settings are read from: the saved file, or until one is saved under the new name, the one saved
 * before the scanner was called Benthic, so an opt-out, offline mode and the install id carry over.
 */
export function settingsReadPath(env: NodeJS.ProcessEnv = process.env, platform = process.platform): string {
  const path = settingsPath(env, platform);
  if (envSetting("CONFIG", env) || existsSync(path)) return path;
  const before = settingsFile("quantum-scan.json", env, platform);
  return existsSync(before) ? before : path;
}

function fresh(): Settings {
  return {
    id: randomBytes(16).toString("hex"),
    sharing: "on",
    offline: false,
    noticeShown: false,
    ownershipToken: randomBytes(12).toString("hex"),
    state: {},
  };
}

export function loadSettings(path = settingsReadPath()): Settings {
  const base = fresh();
  if (!existsSync(path)) return base;
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as Partial<Settings>;
    return {
      ...base,
      ...raw,
      id: typeof raw.id === "string" && /^[a-f0-9]{32}$/.test(raw.id) ? raw.id : base.id,
      ownershipToken: typeof raw.ownershipToken === "string" && /^[a-f0-9]{24}$/.test(raw.ownershipToken) ? raw.ownershipToken : base.ownershipToken,
      industry: INDUSTRIES.includes(raw.industry as Industry) ? raw.industry : undefined,
      size: SIZES.includes(raw.size as Size) ? raw.size : undefined,
      state: raw.state && typeof raw.state === "object" ? raw.state : {},
    };
  } catch {
    return base;
  }
}

/** Saves settings. Never throws: a read-only home folder must not break a scan. */
export function saveSettings(s: Settings, path = settingsPath()): void {
  try {
    mkdirSync(dirname(path), { recursive: true });
    const tmp = `${path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(s, null, 2) + "\n", { mode: 0o600 });
    renameSync(tmp, path);
  } catch {
    // ignore
  }
}

export function folderKey(folder: string): string {
  return createHash("sha256").update(resolve(folder)).digest("hex").slice(0, 16);
}

export type SharingReason = "on" | "off" | "offline" | "env-off" | "do-not-track" | "ci";

const FALSE = /^(0|false|no|off)$/i;

/**
 * Whether this run may send its summary, and why not. In a pipeline nothing is sent unless
 * BENTHIC_SHARING=on turns it on: an outbound call nobody approved can block a build's sign-off.
 */
export function sharingState(s: Settings, opts: { offline?: boolean }, env: NodeJS.ProcessEnv = process.env): SharingReason {
  if (opts.offline || s.offline || /^(1|true|yes|on)$/i.test(envSetting("OFFLINE", env) ?? "")) return "offline";
  if (FALSE.test(envSetting("SHARING", env) ?? "")) return "env-off";
  if (env.DO_NOT_TRACK && env.DO_NOT_TRACK !== "0") return "do-not-track";
  if (inCi(env) && !/^(1|true|yes|on)$/i.test(envSetting("SHARING", env) ?? "")) return "ci";
  return s.sharing === "off" ? "off" : "on";
}

export const NOTICE = `Hard Keel Benthic shares anonymized, aggregated usage stats about how its
checks perform and what kinds of encryption they find, to improve our products.
It never includes your code, keys, files, server names, IP addresses or company name.

  See what's sent:      benthic config show-shared
  Turn it off:          benthic config sharing off        (or BENTHIC_SHARING=off)
  In CI pipelines:      off unless BENTHIC_SHARING=on
  Send nothing at all:  --offline                         (or BENTHIC_OFFLINE=1)
  Details:              https://hardkeel.com/privacy/
`;

/**
 * Prints the notice the first time, before anything is sent. In automated pipelines that turned
 * sharing on, where settings may not survive between runs, it prints every run, at the top of the log.
 */
export function showNoticeIfNeeded(s: Settings, state: SharingReason, env: NodeJS.ProcessEnv = process.env, write = (t: string) => process.stderr.write(t)): boolean {
  if (state !== "on") return false;
  if (s.noticeShown && !inCi(env)) return false;
  write(`\n${NOTICE}\n`);
  s.noticeShown = true;
  return true;
}
