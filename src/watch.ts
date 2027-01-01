// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic watch: stays idle and re-runs only the affected audit jobs when something that matters for
// encryption changes: files in a job's folder (keys, certificates, config), the system package
// database, a container image pulled, or a deploy. Each trigger can be switched off. Live hosts are
// only checked by the scheduled audit, never by watch.

import { watch as fsWatch, existsSync, statSync, type FSWatcher } from "node:fs";
import { spawn, type ChildProcess } from "node:child_process";
import { basename, dirname } from "node:path";
import { readsComposerLock } from "./livewire.ts";
import { readsLock, shouldScan } from "./scan.ts";
import type { WatchConfig } from "./audit.ts";

export type Trigger = "files" | "packages" | "images" | "deploys";

export interface WatchTarget {
  trigger: Trigger;
  path: string; // what fs.watch is given
  recursive: boolean;
  name?: string; // only changes to this entry in `path` count
  jobs: string[];
}

/** Package databases that change when software is installed or upgraded. */
export const PACKAGE_DBS = ["/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/lib/apk/db/installed"];

/** Editor and log churn that never needs a scan. */
const NOISE = /(^|\/)(\.git|node_modules)(\/|$)|\.(log|swp|swx|tmp|bak|pid|lock)$|~$|(^|\/)\.#|(^|\/)4913$/i;

export function relevantChange(rel: string): boolean {
  const p = rel.split("\\").join("/");
  return readsLock(p) || (readsComposerLock(p) && shouldScan(p.replace(/\.lock$/i, ".json"))) || (!NOISE.test(p) && shouldScan(p));
}

/** What watch would listen to, and which jobs each change re-runs. */
export function watchTargets(cfg: WatchConfig, exists: (p: string) => boolean = existsSync): WatchTarget[] {
  const fileJobs = cfg.jobs.filter((j) => j.kind === "folder" || j.kind === "evidence") as { name: string; folder: string }[];
  const out: WatchTarget[] = [];
  if (cfg.watch.files) for (const j of fileJobs) if (exists(j.folder)) out.push({ trigger: "files", path: j.folder, recursive: true, jobs: [j.name] });
  const all = fileJobs.map((j) => j.name);
  if (cfg.watch.packages && all.length) {
    for (const db of PACKAGE_DBS) if (exists(db)) out.push({ trigger: "packages", path: dirname(db), recursive: false, name: basename(db), jobs: all });
  }
  for (const d of cfg.watch.deploys) {
    // A deploy is often a symbolic link swapped to a new release, so the folder above it is watched.
    const inside = fileJobs.filter((j) => j.folder === d || j.folder.startsWith(d.endsWith("/") ? d : `${d}/`) || d.startsWith(`${j.folder}/`)).map((j) => j.name);
    if (exists(dirname(d))) out.push({ trigger: "deploys", path: dirname(d), recursive: false, name: basename(d), jobs: inside.length ? inside : all });
  }
  return out;
}

/** The image jobs a docker or podman image event touches. Names are compared without the default registry. */
export function imageJobsFor(cfg: WatchConfig, eventName: string): string[] {
  const norm = (s: string) => s.replace(/^(docker\.io\/)?(library\/)?/, "").replace(/:latest$/, "");
  const n = norm(eventName);
  if (!n) return [];
  return cfg.jobs.filter((j) => j.kind === "image" && (norm(j.image) === n || norm(j.image).split("@")[0] === n.split("@")[0])).map((j) => j.name);
}

/** Parses one line of `docker events --format "{{json .}}"` or `podman events --format json`. */
export function parseImageEvent(line: string): string | null {
  let e: Record<string, unknown>;
  try {
    e = JSON.parse(line) as Record<string, unknown>;
  } catch {
    return null;
  }
  const action = String(e.Action ?? e.Status ?? e.status ?? "").toLowerCase();
  if (!["pull", "tag", "load", "import"].includes(action)) return null;
  const actor = (e.Actor ?? {}) as { Attributes?: Record<string, string>; ID?: string };
  const name = actor.Attributes?.name ?? (typeof e.Name === "string" ? e.Name : undefined) ?? (typeof e.id === "string" ? e.id : undefined) ?? actor.ID;
  return name ?? null;
}

/**
 * Gathers changes and fires once the watched things have been quiet for `quietMs`, with every job
 * any of the changes touched. A change during a run waits for the run to finish.
 */
export class Batcher {
  private pending = new Map<string, Set<Trigger>>();
  private timer: unknown = null;
  private running = false;
  private quietMs: number;
  private fire: (jobs: string[], why: string) => Promise<void>;
  private timers: { set: (fn: () => void, ms: number) => unknown; clear: (t: unknown) => void };
  constructor(
    quietMs: number,
    fire: (jobs: string[], why: string) => Promise<void>,
    timers: { set: (fn: () => void, ms: number) => unknown; clear: (t: unknown) => void } = { set: (fn, ms) => setTimeout(fn, ms), clear: (t) => clearTimeout(t as NodeJS.Timeout) },
  ) {
    this.quietMs = quietMs;
    this.fire = fire;
    this.timers = timers;
  }
  add(jobs: string[], trigger: Trigger): void {
    for (const j of jobs) (this.pending.get(j) ?? this.pending.set(j, new Set()).get(j)!).add(trigger);
    if (this.timer !== null) this.timers.clear(this.timer);
    this.timer = this.timers.set(() => void this.flush(), this.quietMs);
  }
  async flush(): Promise<void> {
    this.timer = null;
    if (this.running || !this.pending.size) return;
    const batch = this.pending;
    this.pending = new Map();
    this.running = true;
    const triggers = new Set([...batch.values()].flatMap((s) => [...s]));
    const why = `Changed: ${[...triggers].map((t) => ({ files: "files in the jobs' folders", packages: "installed packages", images: "a container image", deploys: "a deploy" })[t]).join(", ")}`;
    try {
      await this.fire([...batch.keys()], why);
    } finally {
      this.running = false;
      if (this.pending.size) this.timer = this.timers.set(() => void this.flush(), this.quietMs);
    }
  }
  get waiting(): number {
    return this.pending.size;
  }
}

export interface WatchHandle {
  stop(): void;
  targets: WatchTarget[];
}

/** Starts listening. `log` gets one plain line per event worth knowing about. */
export function startWatch(
  cfg: WatchConfig,
  batcher: Batcher,
  log: (line: string) => void,
  io: { watch?: typeof fsWatch; spawn?: typeof spawn; exists?: (p: string) => boolean } = {},
): WatchHandle {
  const w = io.watch ?? fsWatch;
  const targets = watchTargets(cfg, io.exists);
  const watchers: FSWatcher[] = [];
  const children: ChildProcess[] = [];
  for (const t of targets) {
    try {
      const isDir = t.recursive ? statSync(t.path).isDirectory() : true;
      const fw = w(t.path, { recursive: t.recursive && isDir, persistent: true }, (_ev, file) => {
        const name = file ? String(file) : "";
        if (t.name ? name === t.name : !name || relevantChange(name)) batcher.add(t.jobs, t.trigger);
      });
      fw.on("error", (e) => log(`Stopped watching ${t.path}: ${(e as Error).message}`));
      watchers.push(fw);
    } catch (e) {
      const msg = (e as NodeJS.ErrnoException).code === "ENOSPC" ? "the system's limit on watched files is reached; raise fs.inotify.max_user_watches or watch a smaller folder" : (e as Error).message;
      log(`Can't watch ${t.path}: ${msg}`);
    }
  }
  if (cfg.watch.images && cfg.jobs.some((j) => j.kind === "image")) {
    const sp = io.spawn ?? spawn;
    const tryTool = (tools: { cmd: string; args: string[] }[]) => {
      const [tool, ...rest] = tools;
      if (!tool) {
        log("No docker or podman found, so image pulls aren't watched. The scheduled audit still checks images.");
        return;
      }
      const child = sp(tool.cmd, tool.args, { stdio: ["ignore", "pipe", "ignore"] });
      let buf = "";
      child.stdout?.on("data", (d: Buffer) => {
        buf += d.toString("utf8");
        let i: number;
        while ((i = buf.indexOf("\n")) >= 0) {
          const name = parseImageEvent(buf.slice(0, i));
          buf = buf.slice(i + 1);
          if (name) {
            const jobs = imageJobsFor(cfg, name);
            if (jobs.length) batcher.add(jobs, "images");
          }
        }
      });
      child.on("error", () => tryTool(rest));
      children.push(child);
    };
    tryTool([
      { cmd: "docker", args: ["events", "--format", "{{json .}}", "--filter", "type=image"] },
      { cmd: "podman", args: ["events", "--format", "json", "--filter", "type=image"] },
    ]);
  }
  return {
    targets,
    stop() {
      for (const fw of watchers) fw.close();
      for (const c of children) c.kill();
    },
  };
}

export function targetsText(cfg: WatchConfig, targets: WatchTarget[]): string {
  const words: Record<Trigger, string> = { files: "files", packages: "packages", images: "images", deploys: "deploy" };
  const L = targets.map((t) => `  ${words[t.trigger].padEnd(9)}${t.name ? `${t.path.replace(/\/$/, "")}/${t.name}` : t.path}${t.recursive ? " (and below)" : ""}  ->  ${t.jobs.join(", ")}`);
  if (cfg.watch.images && cfg.jobs.some((j) => j.kind === "image")) L.push(`  images   docker or podman image pulls  ->  ${cfg.jobs.filter((j) => j.kind === "image").map((j) => j.name).join(", ")}`);
  const off = (["files", "packages", "images"] as const).filter((k) => !cfg.watch[k]);
  const hosts = cfg.jobs.filter((j) => j.kind === "hosts").map((j) => j.name);
  return [
    `Watching for ${cfg.name}, ${Math.round(cfg.watch.quietMs / 1000)} seconds after the last change:`,
    ...(L.length ? L : ["  nothing: no job folder exists and every trigger is off"]),
    ...(off.length ? [`Off: ${off.join(", ")}.`] : []),
    ...(hosts.length ? [`Checked only by the scheduled audit: ${hosts.join(", ")}.`] : []),
  ].join("\n");
}
