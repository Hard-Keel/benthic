// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The once-a-day new-version note. At most once a day the scanner asks the npm registry which version of
// @hardkeel/benthic is newest, while the scan runs, and when a newer one is out it prints one line to
// stderr at the end. The request carries nothing about you or your code. It never runs in CI, offline, for
// machine-readable output, or when stderr isn't a terminal. It holds up the exit by a quarter second at most.
// Turn it off with BENTHIC_NO_UPDATE_CHECK=1.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { envSetting, loadSettings, updateStampPath } from "./share-config.ts";
import { inCi } from "./share.ts";

export const REGISTRY_URL = "https://registry.npmjs.org/@hardkeel/benthic/latest";
export const DAY_MS = 86_400_000;
/** How long the end of a run waits for a check still in flight, at most. */
export const GRACE_MS = 250;
const VERSION_RE = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/;

export function isNewer(a: string, b: string): boolean {
  const x = VERSION_RE.exec(a), y = VERSION_RE.exec(b);
  if (!x || !y) return false;
  for (let i = 1; i <= 3; i++) if (Number(x[i]) !== Number(y[i])) return Number(x[i]) > Number(y[i]);
  return false;
}

interface Stamp { checkedAt: number; latest: string | null; shownAt: number }

/** Should this run look for a newer version at all? */
export function noticeWanted(argv: string[], env: NodeJS.ProcessEnv, stderrTty: boolean, offlineSetting: boolean): boolean {
  if (!stderrTty || inCi(env) || offlineSetting) return false;
  if (/^(1|true|yes|on)$/i.test(env.BENTHIC_NO_UPDATE_CHECK ?? "") || env.NO_UPDATE_NOTIFIER) return false;
  if (/^(1|true|yes|on)$/i.test(envSetting("OFFLINE", env) ?? "")) return false;
  const quiet = new Set(["--offline", "--json", "--quiet", "-q", "--version", "-v", "--help", "-h"]);
  if (argv.some((a) => quiet.has(a) || (a.startsWith("--format=") && a !== "--format=text"))) return false;
  // Machine-readable output is for a tool, so it gets no note.
  const f = argv.indexOf("--format");
  return !(f >= 0 && argv[f + 1] !== "text");
}

export function readStamp(path: string): Stamp {
  try {
    const j = JSON.parse(readFileSync(path, "utf8"));
    return {
      checkedAt: Number.isFinite(j.checkedAt) ? j.checkedAt : 0,
      latest: typeof j.latest === "string" && VERSION_RE.test(j.latest) ? j.latest : null,
      shownAt: Number.isFinite(j.shownAt) ? j.shownAt : 0,
    };
  } catch {
    return { checkedAt: 0, latest: null, shownAt: 0 };
  }
}

function writeStamp(path: string, s: Stamp): void {
  try {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(`${path}.tmp`, JSON.stringify(s) + "\n");
    renameSync(`${path}.tmp`, path);
  } catch { /* a read-only home is fine: no note, no harm */ }
}

export function noteLine(latest: string, current: string): string {
  return `Benthic ${latest} is out (you have ${current}). Update with: npm install -g @hardkeel/benthic@latest`;
}

type FetchFn = (url: string, init: RequestInit) => Promise<Response>;

/**
 * Starts the check (only when the last one is a day old) and returns finish(), which prints the note if
 * there's a newer version and it hasn't been shown today. finish() waits GRACE_MS at most for a check still
 * running, then drops it and uses the last known answer.
 */
export function startUpdateNotice(opts: {
  current: string;
  argv: string[];
  env?: NodeJS.ProcessEnv;
  stderrTty?: boolean;
  path?: string;
  now?: () => number;
  fetchImpl?: FetchFn;
  print?: (line: string) => void;
  offlineSetting?: boolean;
}): { finish: () => Promise<void>; pending: Promise<void> } {
  const env = opts.env ?? process.env;
  const now = opts.now ?? Date.now;
  const print = opts.print ?? ((l: string) => process.stderr.write(`\n${l}\n`));
  let offline = opts.offlineSetting;
  if (offline === undefined) { try { offline = loadSettings().offline; } catch { offline = false; } }
  if (!noticeWanted(opts.argv, env, opts.stderrTty ?? Boolean(process.stderr.isTTY), offline)) return { finish: async () => {}, pending: Promise.resolve() };
  const path = opts.path ?? updateStampPath(env);
  const stamp = readStamp(path);
  const ctrl = new AbortController();
  let settled = false;
  let pending = Promise.resolve();
  if (now() - stamp.checkedAt >= DAY_MS) {
    const fetchImpl = opts.fetchImpl ?? (globalThis.fetch as FetchFn);
    pending = fetchImpl(REGISTRY_URL, { headers: { accept: "application/json" }, redirect: "error", signal: ctrl.signal })
      .then(async (r) => {
        const j = (r.ok ? await r.json() : null) as { version?: unknown } | null;
        const v = typeof j?.version === "string" && VERSION_RE.test(j.version) ? j.version : null;
        stamp.checkedAt = now();
        if (v) stamp.latest = v;
        writeStamp(path, stamp);
      })
      .catch(() => { /* offline or blocked: try again next run */ })
      .finally(() => { settled = true; });
  } else settled = true;
  return {
    pending,
    async finish() {
      if (!settled) {
        let timer: NodeJS.Timeout | undefined;
        await Promise.race([pending, new Promise((r) => { timer = setTimeout(r, GRACE_MS); })]);
        clearTimeout(timer);
      }
      if (!settled) ctrl.abort();
      if (stamp.latest && isNewer(stamp.latest, opts.current) && now() - stamp.shownAt >= DAY_MS) {
        print(noteLine(stamp.latest, opts.current));
        stamp.shownAt = now();
        writeStamp(path, stamp);
      }
    },
  };
}
