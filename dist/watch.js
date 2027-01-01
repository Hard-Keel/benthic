// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic watch: stays idle and re-runs only the affected audit jobs when something that matters for
// encryption changes: files in a job's folder (keys, certificates, config), the system package
// database, a container image pulled, or a deploy. Each trigger can be switched off. Live hosts are
// only checked by the scheduled audit, never by watch.
import { watch as fsWatch, existsSync, statSync } from "node:fs";
import { spawn } from "node:child_process";
import { basename, dirname } from "node:path";
import { readsComposerLock } from "./livewire.js";
import { readsLock, shouldScan } from "./scan.js";
/** Package databases that change when software is installed or upgraded. */
export const PACKAGE_DBS = ["/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/lib/apk/db/installed"];
/** Editor and log churn that never needs a scan. */
const NOISE = /(^|\/)(\.git|node_modules)(\/|$)|\.(log|swp|swx|tmp|bak|pid|lock)$|~$|(^|\/)\.#|(^|\/)4913$/i;
export function relevantChange(rel) {
    const p = rel.split("\\").join("/");
    return readsLock(p) || (readsComposerLock(p) && shouldScan(p.replace(/\.lock$/i, ".json"))) || (!NOISE.test(p) && shouldScan(p));
}
/** What watch would listen to, and which jobs each change re-runs. */
export function watchTargets(cfg, exists = existsSync) {
    const fileJobs = cfg.jobs.filter((j) => j.kind === "folder" || j.kind === "evidence");
    const out = [];
    if (cfg.watch.files)
        for (const j of fileJobs)
            if (exists(j.folder))
                out.push({ trigger: "files", path: j.folder, recursive: true, jobs: [j.name] });
    const all = fileJobs.map((j) => j.name);
    if (cfg.watch.packages && all.length) {
        for (const db of PACKAGE_DBS)
            if (exists(db))
                out.push({ trigger: "packages", path: dirname(db), recursive: false, name: basename(db), jobs: all });
    }
    for (const d of cfg.watch.deploys) {
        // A deploy is often a symbolic link swapped to a new release, so the folder above it is watched.
        const inside = fileJobs.filter((j) => j.folder === d || j.folder.startsWith(d.endsWith("/") ? d : `${d}/`) || d.startsWith(`${j.folder}/`)).map((j) => j.name);
        if (exists(dirname(d)))
            out.push({ trigger: "deploys", path: dirname(d), recursive: false, name: basename(d), jobs: inside.length ? inside : all });
    }
    return out;
}
/** The image jobs a docker or podman image event touches. Names are compared without the default registry. */
export function imageJobsFor(cfg, eventName) {
    const norm = (s) => s.replace(/^(docker\.io\/)?(library\/)?/, "").replace(/:latest$/, "");
    const n = norm(eventName);
    if (!n)
        return [];
    return cfg.jobs.filter((j) => j.kind === "image" && (norm(j.image) === n || norm(j.image).split("@")[0] === n.split("@")[0])).map((j) => j.name);
}
/** Parses one line of `docker events --format "{{json .}}"` or `podman events --format json`. */
export function parseImageEvent(line) {
    let e;
    try {
        e = JSON.parse(line);
    }
    catch {
        return null;
    }
    const action = String(e.Action ?? e.Status ?? e.status ?? "").toLowerCase();
    if (!["pull", "tag", "load", "import"].includes(action))
        return null;
    const actor = (e.Actor ?? {});
    const name = actor.Attributes?.name ?? (typeof e.Name === "string" ? e.Name : undefined) ?? (typeof e.id === "string" ? e.id : undefined) ?? actor.ID;
    return name ?? null;
}
/**
 * Gathers changes and fires once the watched things have been quiet for `quietMs`, with every job
 * any of the changes touched. A change during a run waits for the run to finish.
 */
export class Batcher {
    pending = new Map();
    timer = null;
    running = false;
    quietMs;
    fire;
    timers;
    constructor(quietMs, fire, timers = { set: (fn, ms) => setTimeout(fn, ms), clear: (t) => clearTimeout(t) }) {
        this.quietMs = quietMs;
        this.fire = fire;
        this.timers = timers;
    }
    add(jobs, trigger) {
        for (const j of jobs)
            (this.pending.get(j) ?? this.pending.set(j, new Set()).get(j)).add(trigger);
        if (this.timer !== null)
            this.timers.clear(this.timer);
        this.timer = this.timers.set(() => void this.flush(), this.quietMs);
    }
    async flush() {
        this.timer = null;
        if (this.running || !this.pending.size)
            return;
        const batch = this.pending;
        this.pending = new Map();
        this.running = true;
        const triggers = new Set([...batch.values()].flatMap((s) => [...s]));
        const why = `Changed: ${[...triggers].map((t) => ({ files: "files in the jobs' folders", packages: "installed packages", images: "a container image", deploys: "a deploy" })[t]).join(", ")}`;
        try {
            await this.fire([...batch.keys()], why);
        }
        finally {
            this.running = false;
            if (this.pending.size)
                this.timer = this.timers.set(() => void this.flush(), this.quietMs);
        }
    }
    get waiting() {
        return this.pending.size;
    }
}
/** Starts listening. `log` gets one plain line per event worth knowing about. */
export function startWatch(cfg, batcher, log, io = {}) {
    const w = io.watch ?? fsWatch;
    const targets = watchTargets(cfg, io.exists);
    const watchers = [];
    const children = [];
    for (const t of targets) {
        try {
            const isDir = t.recursive ? statSync(t.path).isDirectory() : true;
            const fw = w(t.path, { recursive: t.recursive && isDir, persistent: true }, (_ev, file) => {
                const name = file ? String(file) : "";
                if (t.name ? name === t.name : !name || relevantChange(name))
                    batcher.add(t.jobs, t.trigger);
            });
            fw.on("error", (e) => log(`Stopped watching ${t.path}: ${e.message}`));
            watchers.push(fw);
        }
        catch (e) {
            const msg = e.code === "ENOSPC" ? "the system's limit on watched files is reached; raise fs.inotify.max_user_watches or watch a smaller folder" : e.message;
            log(`Can't watch ${t.path}: ${msg}`);
        }
    }
    if (cfg.watch.images && cfg.jobs.some((j) => j.kind === "image")) {
        const sp = io.spawn ?? spawn;
        const tryTool = (tools) => {
            const [tool, ...rest] = tools;
            if (!tool) {
                log("No docker or podman found, so image pulls aren't watched. The scheduled audit still checks images.");
                return;
            }
            const child = sp(tool.cmd, tool.args, { stdio: ["ignore", "pipe", "ignore"] });
            let buf = "";
            child.stdout?.on("data", (d) => {
                buf += d.toString("utf8");
                let i;
                while ((i = buf.indexOf("\n")) >= 0) {
                    const name = parseImageEvent(buf.slice(0, i));
                    buf = buf.slice(i + 1);
                    if (name) {
                        const jobs = imageJobsFor(cfg, name);
                        if (jobs.length)
                            batcher.add(jobs, "images");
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
            for (const fw of watchers)
                fw.close();
            for (const c of children)
                c.kill();
        },
    };
}
export function targetsText(cfg, targets) {
    const words = { files: "files", packages: "packages", images: "images", deploys: "deploy" };
    const L = targets.map((t) => `  ${words[t.trigger].padEnd(9)}${t.name ? `${t.path.replace(/\/$/, "")}/${t.name}` : t.path}${t.recursive ? " (and below)" : ""}  ->  ${t.jobs.join(", ")}`);
    if (cfg.watch.images && cfg.jobs.some((j) => j.kind === "image"))
        L.push(`  images   docker or podman image pulls  ->  ${cfg.jobs.filter((j) => j.kind === "image").map((j) => j.name).join(", ")}`);
    const off = ["files", "packages", "images"].filter((k) => !cfg.watch[k]);
    const hosts = cfg.jobs.filter((j) => j.kind === "hosts").map((j) => j.name);
    return [
        `Watching for ${cfg.name}, ${Math.round(cfg.watch.quietMs / 1000)} seconds after the last change:`,
        ...(L.length ? L : ["  nothing: no job folder exists and every trigger is off"]),
        ...(off.length ? [`Off: ${off.join(", ")}.`] : []),
        ...(hosts.length ? [`Checked only by the scheduled audit: ${hosts.join(", ")}.`] : []),
    ].join("\n");
}
