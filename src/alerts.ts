// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic alerts: the Benthic inbox on a server, and the urgent push to the customer's own Slack, Teams
// or PagerDuty. No email.
//
// The inbox is kept by Hard Keel's audit service, sealed with the license key like the history: one per
// key, shared by every server on it, the last 200 items. The desktop app's tray reads the same inbox.
// The urgent push goes from this server straight to the customer's own tool; Hard Keel never sees it.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { installOf, machineHash, openLabel, savedKey, serviceUrl } from "./audit-service.ts";
import type { AuditRun, WatchConfig } from "./audit.ts";
import { keptAdvisories, type FeedMatch } from "./feed.ts";
import type { Risk } from "./types.ts";

export const URGENT_RISKS: Risk[] = ["secret", "weak-now", "exposed"];
/** At most one urgent push per server per hour; what comes in between waits for the next one. */
export const PUSH_GAP = 3_600_000;
/** Urgent items held for the next push, at most. */
export const PUSH_WAITING = 47;
export const PAGERDUTY_EVENTS = "https://events.pagerduty.com/v2/enqueue";

export const ALERTS_HELP = `Usage:
  benthic alerts               What's new in this license key's inbox, every server's
  benthic alerts --all         Read and dismissed items too
  benthic alerts --json        The inbox as JSON, for scripts
  benthic alerts read <id>...  Mark items read (or read --all for every new one)
  benthic alerts dismiss <id>... Hide items

Urgent items (a new leaked secret, a new weak-today item, a newly exposed setting, a
critical advisory match) also go from this server to your own Slack, Teams or PagerDuty,
set under notify in benthic.watch.yml:

  notify:
    webhook: https://hooks.slack.com/services/...   # or a Teams workflow address
    format: slack                                     # slack, teams or json
    pagerduty: <Events API v2 routing key>            # instead of a webhook

At most one push per server per hour; anything urgent in between goes in the next one.
The push goes straight from this server to your tool. Hard Keel never sees it. No email.
`;

type Fetch = typeof fetch;

async function inboxCall(env: NodeJS.ProcessEnv, f: Fetch, body: Record<string, unknown>): Promise<{ ok: true; data: any } | { ok: false; why: string }> {
  try {
    const res = await f(`${serviceUrl(env)}/v1/audit/inbox`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
    let data: any = null;
    try { data = await res.json(); } catch {}
    if (res.ok && data) return { ok: true, data };
    return { ok: false, why: typeof data?.error === "string" ? data.error.slice(0, 300) : `Hard Keel's audit service answered ${res.status}.` };
  } catch {
    return { ok: false, why: "Couldn't reach Hard Keel's audit service." };
  }
}

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

/** One inbox item as a line. Server names come from the sealed labels, opened here with the key. */
export function itemText(it: any, key: string, names: Map<string, string>, advisories = keptAdvisories()): string {
  const server = (ref: string) => (names.get(ref) ? `${names.get(ref)} [${ref}]` : `server ${ref}`);
  const flag = it.withdrawn ? " (withdrawn)" : it.urgent ? " URGENT" : "";
  const head = `#${it.id} ${String(it.at).slice(0, 16).replace("T", " ")}${flag}`;
  if (it.kind === "change") {
    const by = Object.entries(it.added ?? {}).map(([r, n]) => `${n} ${r}`).join(", ");
    const parts = [it.addedN ? `${it.addedN} new${by ? ` (${by})` : ""}` : "", it.gone ? `${it.gone} fixed` : ""].filter(Boolean).join(", ");
    return `${head}  ${server(it.ref)}: ${parts}`;
  }
  if (it.kind === "advisory") {
    const a = advisories.get(it.advisory);
    return `${head}  ${server(it.ref)}: advisory ${it.advisory} (${it.severity}), ${plural(it.items, "item")}${a ? `. ${a.title}. Fix: ${a.fix}` : ""}${it.note ? ` ${it.note}` : ""}`;
  }
  if (it.kind === "trend") return `${head}  The monthly statement for ${it.period} is ready (${plural(it.servers, "server")}): benthic audit report ${it.period}`;
  if (it.kind === "rebuild") return `${head}  A new quarter (${it.quarter}): the Benthic app rebuilds your plan from the latest runs.`;
  return `${head}  ${it.kind}`;
}

const ids = (args: string[]) => args.map((a) => Number(a.replace(/^#/, ""))).filter((n) => Number.isInteger(n) && n > 0);

export async function alertsCommand(argv: string[], deps: { env?: NodeJS.ProcessEnv; fetch?: Fetch } = {}): Promise<number> {
  const env = deps.env ?? process.env;
  const f = deps.fetch ?? fetch;
  if (argv.includes("--help") || argv.includes("-h")) return (process.stdout.write(ALERTS_HELP), 0);
  const key = savedKey(env);
  if (!key) {
    console.error("No license key on this machine. Save one with benthic license key <key>. Get one at https://hardkeel.com/benthic.");
    return 3;
  }
  const [sub, ...rest] = argv;
  const body: Record<string, unknown> = { key };
  if (sub === "read" || sub === "dismiss") {
    let list = ids(rest);
    if (sub === "read" && rest.includes("--all")) {
      const all = await inboxCall(env, f, { key });
      if (!all.ok) return (console.error(all.why), 1);
      list = (all.data.items as any[]).filter((i) => i.state === "new").map((i) => i.id);
    }
    if (!list.length) return (console.error(`Name the items by number: benthic alerts ${sub} 12 13`), 2);
    body[sub] = list.slice(0, 200);
  } else if (sub && !sub.startsWith("--")) {
    console.error(`benthic alerts doesn't know "${sub}". See benthic alerts --help.`);
    return 2;
  }
  if (argv.includes("--all")) body.all = true;
  const r = await inboxCall(env, f, body);
  if (!r.ok) return (console.error(r.why), 1);
  const items = (r.data.items ?? []) as any[];
  const names = new Map<string, string>();
  for (const it of items) if (it.label && !names.has(it.ref)) { const n = openLabel(key, it.label); if (n) names.set(it.ref, n); }
  if (argv.includes("--json")) {
    console.log(JSON.stringify({ unread: r.data.unread, urgent: r.data.urgent, items: items.map(({ label, ...it }) => ({ ...it, server: names.get(it.ref) ?? null })) }, null, 2));
    return 0;
  }
  if (sub === "read" || sub === "dismiss") console.log(`${sub === "read" ? "Marked read" : "Dismissed"}: ${(body[sub] as number[]).map((i) => `#${i}`).join(", ")}.`);
  console.log(r.data.unread ? `${plural(r.data.unread, "new item")}${r.data.urgent ? `, ${r.data.urgent} urgent` : ""}.` : "Nothing new.");
  const adv = keptAdvisories(env);
  for (const it of items.slice(0, 50)) console.log(`${it.state === "new" ? "*" : " "} ${itemText(it, key, names, adv)}`);
  if (items.length > 50) console.log(`  and ${items.length - 50} older. benthic alerts --json lists them all.`);
  return 0;
}

// ---------- the urgent push ----------

export interface Urgent { kind: "change" | "advisory"; text: string }

/** What in a run is urgent: new items of the urgent risks. */
export function urgentFromRun(cfg: WatchConfig, run: AuditRun): Urgent[] {
  const added = run.changes.added.filter((c) => URGENT_RISKS.includes(c.risk));
  if (!added.length) return [];
  const by = new Map<string, number>();
  for (const c of added) by.set(`${c.risk} in ${c.job}`, (by.get(`${c.risk} in ${c.job}`) ?? 0) + 1);
  return [...by].map(([what, n]) => ({ kind: "change" as const, text: `${n} new ${what}` }));
}

/** Critical advisory matches past their staged-rollout time. */
export function urgentFromFeed(matches: FeedMatch[], now = Date.now()): Urgent[] {
  return matches.filter((m) => m.severity === "critical" && (!m.pushAfter || Date.parse(m.pushAfter) <= now)).map((m) => ({ kind: "advisory" as const, text: `critical advisory ${m.id}: ${m.title} (${plural(m.items, "item")}). Fix: ${m.fix}` }));
}

const PUSH_FILE = "push-state.json";

/** The body each tool takes. Paths stay out: chat channels are wider than the people who own the server. */
export function pushBody(format: string, cfg: WatchConfig, items: Urgent[], host: string, routingKey?: string): unknown {
  const title = `Benthic, ${cfg.name}: ${plural(items.length, "urgent item")} on ${host}`;
  const lines = items.map((u) => `- ${u.text}`).join("\n");
  const next = "Details: benthic alerts on any server with the license key, or the Benthic app.";
  if (format === "slack") return { text: `*${title}*\n${lines}\n${next}` };
  if (format === "teams") return { type: "message", attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: { $schema: "http://adaptivecards.io/schemas/adaptive-card.json", type: "AdaptiveCard", version: "1.4", body: [{ type: "TextBlock", text: title, weight: "Bolder", wrap: true }, { type: "TextBlock", text: lines, wrap: true }, { type: "TextBlock", text: next, isSubtle: true, wrap: true }] } }] };
  if (format === "pagerduty") return { routing_key: routingKey, event_action: "trigger", dedup_key: `benthic-${host}-${new Date().toISOString().slice(0, 13)}`, payload: { summary: `${title}: ${items[0].text}`.slice(0, 1000), source: host, severity: "critical", component: "benthic", custom_details: { items: items.map((u) => u.text), next } } };
  return { tool: "hard-keel-benthic", kind: "urgent", name: cfg.name, host, at: new Date().toISOString(), items: items.map((u) => ({ kind: u.kind, text: u.text })) };
}

/**
 * Pushes urgent items to the customer's own tool, at most once an hour per server; items that arrive
 * inside the hour wait and go with the next push. Returns a line to log, or undefined.
 */
export async function pushUrgent(cfg: WatchConfig, items: Urgent[], opts: { fetch?: Fetch; now?: number; host?: string; version?: string } = {}): Promise<string | undefined> {
  const n = cfg.notify as { webhook?: string; format?: string; pagerduty?: string };
  const target = n.pagerduty ? PAGERDUTY_EVENTS : n.webhook;
  if (!target || (!n.pagerduty && (!n.format || n.format === "json"))) return undefined; // plain json webhooks keep their per-run post
  const now = opts.now ?? Date.now();
  const p = join(cfg.out, PUSH_FILE);
  let st: { last?: number; waiting: Urgent[] } = { waiting: [] };
  try { st = { waiting: [], ...JSON.parse(readFileSync(p, "utf8")) }; } catch {}
  for (const u of items) if (!st.waiting.some((w) => w.text === u.text)) st.waiting.push(u);
  st.waiting = st.waiting.slice(-PUSH_WAITING);
  const save = () => { mkdirSync(cfg.out, { recursive: true }); writeFileSync(p, JSON.stringify(st) + "\n"); };
  if (!st.waiting.length) return undefined;
  if (st.last && now - st.last < PUSH_GAP) {
    save();
    return `Urgent push held: one went out less than an hour ago. ${plural(st.waiting.length, "item")} go with the next one.`;
  }
  const format = n.pagerduty ? "pagerduty" : n.format!;
  const host = opts.host ?? (await import("node:os")).hostname();
  try {
    const r = await (opts.fetch ?? fetch)(target, { method: "POST", headers: { "content-type": "application/json", "user-agent": `hard-keel-benthic/${opts.version ?? "1"}` }, body: JSON.stringify(pushBody(format, cfg, st.waiting, host, n.pagerduty)), signal: AbortSignal.timeout(10_000), redirect: "error" });
    if (!r.ok) { save(); return `The ${format} push answered ${r.status}. It's tried again with the next run.`; }
  } catch (e) {
    save();
    return `Couldn't reach ${format} for the urgent push: ${e instanceof Error ? e.message : String(e)}. It's tried again with the next run.`;
  }
  const sent = st.waiting.length;
  st = { last: now, waiting: [] };
  save();
  return `Urgent push sent to ${format} (${plural(sent, "item")}).`;
}

/** Drops waiting pushes for advisories Hard Keel has withdrawn. */
export function dropWithdrawn(cfg: WatchConfig, withdrawn: string[]): void {
  const p = join(cfg.out, PUSH_FILE);
  if (!withdrawn.length || !existsSync(p)) return;
  try {
    const st = JSON.parse(readFileSync(p, "utf8"));
    st.waiting = (st.waiting ?? []).filter((u: Urgent) => !withdrawn.some((id) => u.text.includes(`advisory ${id}:`)));
    writeFileSync(p, JSON.stringify(st) + "\n");
  } catch {}
}

/** The match report to Hard Keel: which advisories and how many items, nothing else. */
export async function reportMatches(matches: FeedMatch[], feedVersion: number, opts: { env?: NodeJS.ProcessEnv; fetch?: Fetch; machineId?: string } = {}): Promise<{ ok: boolean; withdrawn: string[]; why?: string }> {
  const env = opts.env ?? process.env;
  const key = savedKey(env);
  if (!key || !matches.length) return { ok: true, withdrawn: [] };
  const inst = installOf(env);
  try {
    const res = await (opts.fetch ?? fetch)(`${serviceUrl(env)}/v1/audit/match`, {
      method: "POST", headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(20_000),
      body: JSON.stringify({ key, machine: machineHash(inst.id, opts.machineId), feed: feedVersion, matches: matches.slice(0, 50).map((m) => ({ id: m.id, severity: m.severity, items: m.items })) }),
    });
    const data: any = await res.json().catch(() => null);
    if (res.ok && data) return { ok: true, withdrawn: Array.isArray(data.withdrawn) ? data.withdrawn : [] };
    return { ok: false, withdrawn: [], why: typeof data?.error === "string" ? data.error.slice(0, 300) : `Hard Keel's audit service answered ${res.status}.` };
  } catch {
    return { ok: false, withdrawn: [], why: "Couldn't reach Hard Keel's audit service." };
  }
}
