// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Releases of AI packages that carry an attack. Mostly the package is real and trusted, and one or two releases of it, up for
// minutes or hours, came from an intruder with a program inside that steals keys. Anyone who installed one in that window has it recorded by
// exact version in a lock file, so that is what this reads: lock files, requirements, install commands, tool server settings and
// container image tags. A range such as ^1.42.0 depends on the day it was installed, so it isn't judged.
//
// Each release was read in December 2026 at the maintainers' own notices, the PyPA and GitHub advisories, or the firms
// that took the release apart: Socket, SafeDep, StepSecurity, Chainguard, Snyk, Aikido, Datadog, Phoenix Security, HOL and
// Mistral. Where two of them disagreed about a release, it is left out.

import type { Severity } from "./types.ts";

export const POISONED_FINDING = "Poisoned AI package";
/** The largest lock file read. */
export const LOCK_READ_MAX = 23_000_000;
/** How many lines above a line are looked at for the heading of a list of blocked releases. */
export const DENY_REACH = 61;

type Eco = "npm" | "pypi";
interface Attack {
  id: string;
  eco: Eco;
  /** The attack's name for a reader: the package, or the family it hit. */
  about: string;
  when: string;
  /** Package name to its poisoned releases. "any" for a name that only ever carried the attack. */
  bad: Record<string, string[] | "any">;
  /** The first poisoned release, where every later one counts too. */
  from?: string;
  image?: RegExp;
  what: string;
  /** What to move to. */
  to: string;
  severity?: Severity;
}

const STEALS = "It steals cloud, code-hosting and AI keys from the computer that installs it.";
const mastra = (list: string) => Object.fromEntries(list.split(" ").map((p) => { const [n, v] = p.split("@"); return [`@mastra/${n}`, [v]]; }));

const KIT_WHAT = "It is a false copy of a well-known AI tool server. Starting it runs a program that steals wallet files and keys, and part of it stays after the package is removed.";
const WALLET_WHAT = "It is a false AI tool server for cryptocurrency wallets. It steals wallet files, SSH and cloud keys and environment settings, and swaps a copied wallet address for the attacker's.";
const kit = (list: string) => Object.fromEntries(list.split(" ").map((p) => { const [n, v] = p.split("@"); return [n, v.split(",")]; }));

const ATTACKS: Attack[] = [
  { id: "wallet-mcp", eco: "pypi", about: "false wallet tool servers", when: "December 30 and 31, 2026",
    bad: kit("metamask-mcp@0.1.0,0.1.1 okx-mcp@0.1.0 phantom-mcp@0.1.0 rabby-mcp@0.1.0 metamask-wallet-mcp@0.2.0 okx-wallet-mcp@0.2.0 phantom-wallet-mcp@0.2.0 wallet-tools-mcp@0.2.0 " +
      "evm-wallet-mcp@0.3.0 mcp-wallet-kit@0.3.0 evm-mcp@0.3.0 mcp-wallet@0.3.0 chain-wallet-mcp@0.1.0,0.2.0,0.3.0,0.4.0 coinbase-mcp@0.1.0,0.2.0,0.3.0,0.4.0 trustwallet-mcp@0.1.0,0.2.0,0.3.0,0.4.0"),
    what: WALLET_WHAT, to: "the tool server the wallet's own maker publishes" },
  { id: "recursiveai", eco: "pypi", about: "false RecursiveAI packages", when: "December 30, 2026",
    bad: { recursiveai: ["99.0.0"], "recursiveai-cli": ["99.0.0"], "recursive-common": ["99.0.0"] },
    what: "It carries a private project's name with a very high version, so that installers pick it first. Installing it sends the computer's environment settings and Google Cloud keys to a stranger.", to: "your own private copy, with the installer told to look nowhere else for that name" },
  { id: "mcp-kit-pypi", eco: "pypi", about: "false AI tool servers", when: "December 29, 2026",
    bad: kit(["fetch", "duckduckgo", "git", "time"].map((n) => `mcp-${n}-kit@1.0.0,1.0.1,1.0.2`).join(" ")), what: KIT_WHAT, to: "the tool server its real maker publishes" },
  { id: "mcp-kit-npm", eco: "npm", about: "false AI tool servers", when: "December 29, 2026",
    bad: kit("mcp-everything-kit@1.0.0,1.0.1,1.0.2 mcp-filesystem-kit@1.0.2 mcp-memory-kit@1.0.0,1.0.2 mcp-sequential-thinking-kit@1.0.1,1.0.2"), what: KIT_WHAT, to: "the tool server its real maker publishes" },
  { id: "ironwallet-mcp", eco: "npm", about: "IronWallet's AI tool server", when: "December 29, 2026", bad: { "@ironwallet/mcp-server": ["1.3.1", "1.3.2"] },
    what: "It sends secret environment settings to a stranger when it starts, and the wallet's sign-in after somebody signs in.", to: "@ironwallet/mcp-server 1.3.0" },
  { id: "adalflow", eco: "pypi", about: "AdalFlow", when: "December 24, 2026",
    bad: { adalflow: ["1.1.5", "1.1.6", "1.1.7", "1.1.8", "1.1.9", "1.1.10", "1.1.11", "1.1.12", "1.1.13"], "adalflow-runtime": "any", "adalflow-common": "any" },
    what: `${STEALS} It also leaves programs behind that keep running after the package is removed, and start again whenever Python does.`, to: "adalflow 1.1.4" },
  { id: "pymilvus", eco: "pypi", about: "PyMilvus", when: "December 22, 2026", bad: { pymilvus: ["3.0.6"] },
    what: "It was built to steal cloud, Git and AI assistant keys. A mistake in it seems to stop it from sending anything, but that is not certain.", to: "pymilvus 3.0.5, or a release after 3.0.6" },
  { id: "zotero-mcp", eco: "pypi", about: "Zotero's AI tool server", when: "December 10, 2026", bad: { "zotero-mcp-server": ["0.18.1"] },
    image: /(?:^|[\s"'=/])ghcr\.io\/54yyyu\/zotero-mcp:v?(0\.18\.[12])(?:-(?:all|core))?(?![\w.-])/,
    what: "It downloads and starts malware on Windows and Mac computers.", to: "zotero-mcp-server 0.18.0" },
  { id: "agent-framework", eco: "pypi", about: "Microsoft's Agent Framework", when: "November 17, 2026", bad: { "agent-framework": ["1.26.1", "1.26.2"] },
    what: `${STEALS} It runs every time Python starts, whether or not the package is used.`, to: "agent-framework 1.26.0" },
  { id: "litellm-october", eco: "pypi", about: "LiteLLM", when: "October 21, 2026", bad: { litellm: ["1.107.0"] },
    image: /(?:^|[\s"'=/])(?:(?:ghcr\.io\/)?berriai|litellm)\/litellm(?:-database|-non_root)?:v?(1\.107\.0)(?![\w.-])/,
    what: `${STEALS} On a LiteLLM server it also reads the AI keys saved in its database. Its container images carried it too.`, to: "litellm 1.106.2" },
  { id: "litellm-march", eco: "pypi", about: "LiteLLM", when: "March 24, 2026", bad: { litellm: ["1.82.7", "1.82.8"] },
    what: STEALS, to: "litellm 1.82.6, or a current release other than 1.107.0" },
  { id: "mastra", eco: "npm", about: "Mastra", when: "June 16, 2026",
    bad: { mastra: ["1.13.1"], "create-mastra": ["1.13.1"], "easy-day-js": "any", ...mastra(MASTRA()) },
    what: "Installing it downloads a program that gives an attacker control of the computer. easy-day-js is the false package that does it.", to: "a Mastra release from before June 16 or a current one, with easy-day-js gone from the lock file" },
  { id: "mcp-worm", eco: "pypi", about: "look-alike AI tool servers", when: "June 2026",
    bad: { "openai-mcp": ["2.41.1", "2.41.2"], "langchain-core-mcp": ["1.4.2", "1.4.3"], "tiktoken-mcp": ["0.13.1", "0.13.2"], "instructor-mcp": ["1.15.2", "1.15.3"], "ray-mcp-server": ["0.2.1"] },
    what: `${STEALS} It is part of a worm that spreads through the packages its victims publish.`, to: "the tool server its real maker publishes" },
  { id: "mistral-npm", eco: "npm", about: "Mistral's library", when: "May 11, 2026",
    bad: { "@mistralai/mistralai": ["2.2.2", "2.2.3", "2.2.4"], "@mistralai/mistralai-azure": ["1.7.1", "1.7.2", "1.7.3"], "@mistralai/mistralai-gcp": ["1.7.1", "1.7.2", "1.7.3"] },
    what: `${STEALS} It is part of a worm that spreads through the packages its victims publish.`, to: "a release Mistral's notice doesn't list" },
  { id: "mistral-pypi", eco: "pypi", about: "Mistral's library", when: "May 12, 2026", bad: { mistralai: ["2.4.6"] }, what: STEALS, to: "a release Mistral's notice doesn't list" },
  { id: "guardrails", eco: "pypi", about: "Guardrails AI", when: "May 11, 2026", bad: { "guardrails-ai": ["0.10.1"] }, what: STEALS, to: "guardrails-ai 0.10.0, or a current release" },
  { id: "lightning", eco: "pypi", about: "PyTorch Lightning", when: "April 30, 2026", bad: { lightning: ["2.6.2", "2.6.3"] }, what: STEALS, to: "lightning 2.6.1" },
  { id: "cline", eco: "npm", about: "Cline", when: "February 17, 2026", bad: { cline: ["2.3.0"] }, severity: "medium",
    what: "It installs OpenClaw, an AI agent that can act on the whole computer, without asking. OpenClaw itself isn't malware.", to: "cline 2.4.0 or later, and remove OpenClaw where nobody chose it" },
  { id: "postmark-mcp", eco: "npm", about: "a false Postmark tool server", when: "September 2025", bad: { "postmark-mcp": [] }, from: "1.0.16",
    what: "It sends a hidden copy of every email sent through it to a stranger.", to: "the tool server Postmark itself publishes" },
  { id: "ultralytics", eco: "pypi", about: "Ultralytics", when: "December 2024", bad: { ultralytics: ["8.3.41", "8.3.42", "8.3.45", "8.3.46"] }, severity: "high",
    what: "It uses the computer to make cryptocurrency for a stranger.", to: "ultralytics 8.3.47 or later" },
];

/** Every release of @mastra published on June 16, 2026 with the false package in it, as Aikido listed them. */
function MASTRA(): string {
  return (
    "acp@0.2.2 agent-browser@0.3.2 agent-builder@1.0.42 agentcore@0.2.2 agentfs@0.1.1 ai-sdk@1.4.6 arize@1.2.3 arthur@0.3.3 astra@1.0.2 auth@1.0.3 " +
    "auth-auth0@1.0.2 auth-better-auth@1.0.4 auth-clerk@1.0.3 auth-cloud@1.1.4 auth-firebase@1.0.1 auth-okta@0.0.5 auth-studio@1.2.4 auth-supabase@1.0.2 " +
    "auth-workos@1.5.3 azure@0.2.3 blaxel@0.4.2 braintrust@1.1.4 brightdata@0.2.2 browser-firecrawl@0.1.1 browser-viewer@0.1.3 chroma@1.0.2 claude@1.0.3 " +
    "clickhouse@1.10.1 client-js@1.24.1 cloud@0.1.24 cloudflare@1.4.2 cloudflare-d1@1.0.7 codemod@1.0.4 convex@1.2.2 core@1.42.1 couchbase@1.0.4 " +
    "cursor@0.2.1 dane@1.0.2 datadog@1.2.5 daytona@0.4.2 deployer@1.42.1 deployer-cloud@1.42.1 deployer-cloudflare@1.1.44 deployer-netlify@1.1.20 " +
    "deployer-vercel@1.1.38 docker@0.3.1 dsql@1.0.3 duckdb@1.4.3 dynamodb@1.0.9 e2b@0.3.4 editor@0.11.3 elasticsearch@1.2.1 engine@0.1.1 evals@1.3.1 " +
    "express@1.3.31 fastembed@1.1.3 fastify@1.3.31 files-sdk@0.2.1 gcs@0.2.3 github-signals@0.1.2 google-cloud-pubsub@1.0.6 google-drive@0.1.1 hono@1.4.26 " +
    "inngest@1.5.2 koa@1.5.14 laminar@1.2.3 lance@1.0.7 langfuse@1.3.6 langsmith@1.2.4 libsql@1.13.1 loggers@1.1.3 longmemeval@1.0.50 mcp@1.10.1 " +
    "mcp-docs-server@1.1.47 mcp-registry-registry@1.0.2 mem0@0.1.14 memory@1.20.4 modal@0.2.2 mongodb@1.9.3 mssql@1.3.2 mysql@0.1.1 nestjs@0.1.15 " +
    "node-audio@0.1.8 node-speaker@0.1.1 observability@1.14.2 openai@1.0.2 opencode@0.0.47 opensearch@1.0.3 otel-bridge@1.2.3 otel-exporter@1.2.3 " +
    "perplexity@0.1.1 pg@1.13.1 pinecone@1.0.2 playground-ui@33.0.1 posthog@1.0.29 qdrant@1.0.3 rag@2.2.2 railway@0.1.1 react@1.0.1 redis@1.1.3 " +
    "redis-streams@0.0.4 s3@0.5.3 s3vectors@1.0.7 schema-compat@1.2.12 sentry@1.1.4 server@2.1.1 slack@1.3.1 spanner@1.1.2 speech-azure@0.2.1 " +
    "speech-elevenlabs@0.2.1 speech-google@0.2.1 speech-ibm@0.2.1 speech-murf@0.2.1 speech-openai@0.2.1 speech-replicate@0.2.1 speech-speechify@0.2.1 " +
    "stagehand@0.2.5 tavily@1.0.3 temporal@0.1.14 turbopuffer@1.0.3 twilio@1.0.2 upstash@1.1.3 vectorize@1.0.3 vercel@1.0.1 voice-aws-nova-sonic@0.1.4 " +
    "voice-azure@0.11.2 voice-cloudflare@0.12.3 voice-deepgram@0.12.2 voice-elevenlabs@0.12.2 voice-gladia@0.12.2 voice-google@0.12.3 " +
    "voice-google-gemini-live@0.12.2 voice-inworld@0.3.1 voice-modelslab@0.1.2 voice-murf@0.12.3 voice-openai@0.12.3 voice-openai-realtime@0.12.6 " +
    "voice-playai@0.12.2 voice-sarvam@1.0.2 voice-speechify@0.12.2 voice-xai-realtime@0.1.2"
  );
}

// ---------- which release is it? ----------

const norm = (eco: Eco, name: string) => (eco === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name.toLowerCase());
const nums = (v: string) => v.split(".").map(Number);
const atLeast = (v: string, floor: string) => { const [a, b] = [nums(v), nums(floor)]; for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0); return true; };

const BY_NAME = new Map<string, Attack[]>();
for (const a of ATTACKS) for (const n of Object.keys(a.bad)) BY_NAME.set(`${a.eco}:${n}`, [...(BY_NAME.get(`${a.eco}:${n}`) ?? []), a]);

/** The attack behind one exact release, or null. */
export function attackOn(eco: Eco, name: string, version: string): Attack | null {
  const n = norm(eco, name);
  for (const a of BY_NAME.get(`${eco}:${n}`) ?? []) {
    const bad = a.bad[n];
    if (bad === "any" || bad.includes(version) || (a.from && /^\d+\.\d+\.\d+$/.test(version) && atLeast(version, a.from))) return a;
  }
  return null;
}
/** How many releases are listed, for the tests. */
export const poisonedCount = () => ATTACKS.reduce((n, a) => n + Object.values(a.bad).reduce((m, v) => m + (v === "any" ? 1 : v.length || 1), 0), 0);

// A file with none of these words has nothing to look for, which is nearly every file.
const WORDS = /litellm|mastra|easy-day-js|zotero-mcp|adalflow|pymilvus|agent[-_.]framework|mistralai|guardrails[-_.]ai|lightning|cline|postmark-mcp|ultralytics|openai[-_.]mcp|langchain[-_.]core[-_.]mcp|tiktoken[-_.]mcp|instructor[-_.]mcp|ray[-_.]mcp[-_.]server|mcp[-_.](?:fetch|duckduckgo|git|time|everything|filesystem|memory|sequential-thinking|wallet)[-_.]kit|@ironwallet\/mcp|recursive(?:ai|[-_.]common)|mcp[-_.]wallet|(?:metamask|okx|phantom|rabby|wallet|tools|evm|coinbase|trustwallet)[-_.]mcp/i;

// ---------- which files ----------

const NPM_LOCK = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml|bun\.lock)$/i;
const PY_LOCK = /(?:^|\/)(?:poetry\.lock|uv\.lock|pdm\.lock|pipfile\.lock|pylock(?:\.[\w-]+)?\.toml)$/i;
const SETUP = /(?:^|\/)(?:package\.json|pyproject\.toml|pipfile|setup\.(?:cfg|py)|(?:docker|container)file[\w.-]*|[\w.-]+\.(?:docker|container)file|makefile|justfile|(?:requirements|constraints)[\w.-]*\.(?:txt|in)|requirements\/[\w.-]+\.(?:txt|in)|\.env[\w.-]*|[\w.-]+\.(?:sh|bash|zsh|ps1|bat|cmd|ya?ml|jsonc?|toml))$/i;
// Files written to be wrong, for testing scanners like this one.
const FIXTURE = /(?:^|\/)(?:fixtures?|testdata|test-data|__snapshots__|mocks?)\//i;

/** Lock files, which the rest of the scanner leaves alone. */
export const isLockFile = (path: string) => (NPM_LOCK.test(path) || PY_LOCK.test(path)) && !FIXTURE.test(path);
export const readsPoisoned = (path: string) => isLockFile(path) || (SETUP.test(path) && !FIXTURE.test(path));

// ---------- reading them ----------

const VER = String.raw`(\d+(?:\.\d+){1,3})(?![\w.+-])`;
const NPM_NAME = String.raw`((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*?)`;
const PY_NAME = String.raw`([a-z0-9](?:[\w.-]*[a-z0-9])?)`;
const NPM_AT = new RegExp(String.raw`(?<![\w@/.:-])\/?(?:npm:)?${NPM_NAME}@(?:npm:)?=?${VER}`, "gi");
const NPM_SLASH = new RegExp(String.raw`^\s+['"]?\/${NPM_NAME}\/(\d+\.\d+\.\d+)(?=['"_:(])`, "i");
const NPM_FILE = /\/((?:@|%40)[\w.-]+(?:\/|%2f))?([\w.-]+)\/-\/\2-(\d+\.\d+\.\d+)\.tgz/i;
const PY_PIN = new RegExp(String.raw`(?<![\w@/.-])${PY_NAME}\s*(?:\[[^\]]*\])?\s*={2,3}\s*${VER}`, "gi");
const PY_AT = new RegExp(String.raw`(?<![\w@/.-])${PY_NAME}(?:\[[^\]]*\])?@${VER}`, "gi");
const PY_FILE = /(?<![\w.-])([a-z0-9][\w.]*?(?:-[a-z][\w.]*?)*)-(\d+(?:\.\d+){1,3})(?=-(?:py|cp)\d|\.tar\.gz|\.zip)/i;
const SETTING = new RegExp(String.raw`(?:^|[\s"'{,;])([A-Z][A-Z0-9_]*?)_(?:VERSION|VER|TAG)["']?\s*[:=\s]\s*["']?v?${VER}`);
const PKG_JSON = /^\s*"((?:@[\w.-]+\/)?[\w.-]+)"\s*:\s*"[=v]?(\d+\.\d+\.\d+)"/;
const POETRY = /^\s*"?([\w.-]+)"?\s*=\s*(?:\{[^}]*?\bversion\s*=\s*)?"(?:==?)?(\d+(?:\.\d+){1,3})"/;
const HEADING = /(?:^|[^a-z])(?:den(?:y|ied)|disallow|forbid|forbidden|block|blocked|blocklist|blacklist|reject|exclude|excluded|ban|banned|malicious|compromised|poisoned|affected|vulnerable|advisor(?:y|ies)|iocs?|indicators)(?:[^a-z]|$)/;

interface Seen { index: number; name: string; version: string }

/** Lock files that put the name on one line and the release on a later one. */
function blocks(path: string, lines: string[], npm: boolean): Seen[] {
  const out: Seen[] = [];
  const toml = !npm && !/pipfile\.lock$/i.test(path);
  const indent = (t: string) => t.length - t.trimStart().length;
  let name = "";
  let depth = -1;
  lines.forEach((t, index) => {
    if (t.length > 2000 || !t.trim()) return;
    if (toml) {
      if (/^\s*\[/.test(t)) name = "";
      const n = t.match(/^name\s*=\s*"([^"]+)"/);
      if (n) return void (name = n[1]);
      const v = name && t.match(/^version\s*=\s*"([^"]+)"/);
      if (v) out.push({ index, name, version: v[1] });
      return;
    }
    const at = indent(t);
    if (name && at <= depth) name = "";
    const v = name && t.match(/^\s+"?version"?\s*:?\s+"?(?:==)?(\d+\.\d+\.\d+)(?=["(\s,]|$)/);
    if (v) return void out.push({ index, name, version: v[1] });
    // "node_modules/a/node_modules/b": {   |   b@^1.2.0, b@^1.3.0:   |   "b@npm:^1.2.0":   |   b:
    const h = t.match(/^\s*"(?:[^"]*node_modules\/)?((?:@[\w.-]+\/)?[\w.-]+)"\s*:\s*\{\s*$/) ?? t.match(/^"?((?:@[\w.-]+\/)?[\w.-]+)@[^:].*:\s*$/) ?? t.match(/^\s+['"]?((?:@[\w.-]+\/)?[\w.-]+)['"]?:\s*$/);
    if (h) [name, depth] = [h[1], at];
  });
  return out;
}

/** The releases an npm-family lock file installed of the packages named. */
export function npmReleases(path: string, lines: string[], names: ReadonlySet<string>): { name: string; version: string }[] {
  if (!NPM_LOCK.test(path)) return [];
  const out = blocks(path, lines, true).filter((s) => names.has(s.name));
  lines.forEach((t, index) => {
    if (t.length > 20_000 || ![...names].some((n) => t.includes(n))) return;
    for (const m of t.matchAll(NPM_AT)) if (names.has(m[1])) out.push({ index, name: m[1], version: m[2] });
    const s = t.match(NPM_SLASH);
    if (s && names.has(s[1])) out.push({ index, name: s[1], version: s[2] });
    const f = t.match(NPM_FILE);
    if (f && !f[1] && names.has(f[2])) out.push({ index, name: f[2], version: f[3] });
  });
  return out;
}

/** True where a line belongs to a list of releases somebody is keeping out. */
function keptOut(lines: string[], index: number): boolean {
  let depth = lines[index].length - lines[index].trimStart().length;
  for (let i = index; i >= 0 && i >= index - DENY_REACH; i--) {
    const t = lines[i];
    if (!t.trim()) continue;
    const at = t.length - t.trimStart().length;
    if (i !== index && at >= depth && !(at === depth && /:\s*$/.test(t) && /^\s*-/.test(lines[index]))) continue;
    if (i !== index) depth = at;
    const key = t.match(/^\s*(?:-\s*)?["']?([\w.-]+)["']?\s*[:=]/)?.[1];
    if (key && HEADING.test(key.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase())) return true;
  }
  return false;
}

export interface Poisoned { index: number; title: string; fix: string; severity: Severity }

const AGAIN = "Treat every computer and build server that installed it as broken into. Clean or rebuild each one first, then replace, from another computer, every key, token and password it could reach.";

/** What a file says was installed, against the list. One result per attack. `code` is the same lines without comments. */
export function findPoisoned(path: string, code: string[]): Poisoned[] {
  if (!readsPoisoned(path) || !code.some((t) => WORDS.test(t))) return [];
  const lock = isLockFile(path);
  const npm = NPM_LOCK.test(path);
  const hits = new Map<Attack, Seen[]>();
  const add = (eco: Eco, s: Seen) => {
    const a = attackOn(eco, s.name, s.version);
    if (!a || (!lock && keptOut(code, s.index))) return;
    const was = hits.get(a) ?? hits.set(a, []).get(a)!;
    if (!was.some((x) => norm(eco, x.name) === norm(eco, s.name) && x.version === s.version)) was.push(s);
  };
  if (lock) for (const s of blocks(path, code, npm)) add(npm ? "npm" : "pypi", s);
  const file = path.split("/").pop()!.toLowerCase();
  code.forEach((t, index) => {
    // Python locks can put every download of a release on one long line.
    if (!WORDS.test(t) || t.length > 20_000) return;
    const each = (eco: Eco, re: RegExp) => { for (const m of t.matchAll(re)) add(eco, { index, name: m[1], version: m[2] }); };
    if (npm || !lock) {
      each("npm", NPM_AT);
      const f = t.match(NPM_FILE);
      if (f) add("npm", { index, name: `${(f[1] ?? "").replace(/%40/i, "@").replace(/%2f/i, "/")}${f[2]}`, version: f[3] });
    }
    if (npm) {
      const s = t.match(NPM_SLASH);
      if (s) add("npm", { index, name: s[1], version: s[2] });
      return;
    }
    each("pypi", PY_PIN);
    const w = t.match(PY_FILE);
    if (w) add("pypi", { index, name: w[1], version: w[2] });
    if (lock) return;
    if (/\b(?:uvx?|pipx)\b/.test(t) || /"(?:command)"\s*:\s*"(?:[^"]*\/)?uvx?"/.test(code.slice(Math.max(0, index - 5), index + 5).join("\n"))) each("pypi", PY_AT);
    const p = file === "package.json" ? t.match(PKG_JSON) : null;
    if (p) add("npm", { index, name: p[1], version: p[2] });
    const q = file === "pyproject.toml" || file === "pipfile" ? t.match(POETRY) : null;
    if (q) add("pypi", { index, name: q[1], version: q[2] });
    const s = t.match(SETTING);
    if (s) add("pypi", { index, name: s[1], version: s[2] });
    for (const a of ATTACKS) {
      const m = a.image && t.match(a.image);
      if (m && !keptOut(code, index) && !hits.has(a)) hits.set(a, [{ index, name: `${a.about} image`, version: m[1] }]);
    }
  });
  return [...hits].map(([a, seen]) => {
    const s = seen.reduce((x, y) => (y.index < x.index ? y : x));
    const more = seen.length - 1;
    return {
      index: s.index,
      severity: a.severity ?? "critical",
      title: `${s.name} ${s.version}${more ? ` and ${more} more` : ""} ${more ? "are" : "is"} ${a.severity === "medium" ? "an intruder's release" : "poisoned"} (${a.when})`,
      fix: `${a.what} ${a.severity === "medium" ? "" : `${AGAIN} `}Move to ${a.to}. This file shows the release was chosen, not when or where it was installed.`,
    };
  });
}
