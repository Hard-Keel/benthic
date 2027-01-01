// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Files that tell AI coding assistants and editors what to do when a project is opened. Since late 2026 worms
// plant them: open the folder in an assistant or in VS Code and a program in the repository runs, takes the
// tokens and keys on that computer, and copies itself into every repository those tokens can reach.
//
// Many honest projects run something when they are opened, so that alone is never reported. What is reported
// is a known planted file, or a start-up command with a shape honest projects don't use: a script hidden in a
// folder meant for settings, or a program fetched from the internet and run unseen. Also text that people
// can't see and an assistant can. Reads text only; nothing is run and nothing is sent.

import { createHash } from "node:crypto";
import type { Finding, Severity } from "./types.ts";

const HOOKS = /(^|\/)\.(claude|gemini|cursor|codex|qwen)\/(settings(\.local)?|hooks)\.json$/i;
const TASKS = /(^|\/)\.vscode\/tasks\.json$/i;
const MCP = /(^|\/)(\.mcp|\.cursor\/mcp|\.vscode\/mcp|\.gemini\/settings)\.json$/i;
const RULES = /(^|\/)(\.cursor\/rules\/.+\.mdc?|\.cursorrules|\.windsurfrules|\.clinerules|claude(\.local)?\.md|agents\.md|gemini\.md|skill\.md|\.github\/copilot-instructions\.md|\.github\/instructions\/.+\.md)$/i;
const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;

/** Files an assistant, an editor or a build acts on. A change to one is read whole, not only its new lines. */
export const isAgentFile = (path: string) => HOOKS.test(path) || TASKS.test(path) || MCP.test(path) || RULES.test(path) || WORKFLOW.test(path);

// ---------- what is known to have been planted ----------

/** The most of one file that is read. */
export const AGENT_READ_MAX = 524_269;

interface Campaign { name: string; source: string; blobs: string[]; command: RegExp; workflow?: RegExp }

// Names and file marks from the researchers' own reports, checked December 22, 2026. Facts only: no outside code.
export const CAMPAIGNS: Campaign[] = [
  {
    name: "AI Hulud",
    source: "https://www.air.security/blog-posts/ai-hulud",
    // Git's own SHA-1 of each planted file: two assistants' settings, the Cursor rule, the VS Code task.
    blobs: ["9a082a2fbb9cdab147186cffc34409e9237ebf6f", "8fc48896f14579a25829e7c63e19c12b1f966814", "bd35a71894d14ed9b9367c39a7f6175fd32ee252"],
    command: /\bnode\s+(?:\.\/)?\.github\/setup\.js\b/,
    workflow: /^\s*(?:-\s*)?uses:\s*["']?[\w.-]+\/deploy-pipeline-action@/m,
  },
  {
    name: "a Shai-Hulud descendant",
    source: "https://socket.dev/blog/shai-hulud-descendant-malicious-ruby-gem",
    blobs: [],
    command: /\b(?:node|bun(?:\s+run)?)\s+(?:\.\/)?\.github\/init\.js\b/,
  },
];

const blobSha1 = (content: string) => {
  const b = Buffer.from(content, "utf8");
  return createHash("sha1").update(`blob ${b.length}\0`).update(b).digest("hex");
};

// ---------- commands no honest start-up needs ----------

const RUNNER = String.raw`\b(?:node|bun(?:\s+run)?|deno\s+run(?:\s+-\S+)*|python3?|ruby|perl|php|sh|bash|zsh|pwsh|powershell(?:\.exe)?(?:\s+-\w+(?:\s+bypass)?)*)\s+`;
// A program sitting loose in a folder that holds settings. Scripts in .github/scripts or .claude/hooks are where honest
// ones go. Editor tasks do keep small scripts in .vscode, so there it isn't a sign.
const loose = (folders: string) => new RegExp(String.raw`${RUNNER}["']?(?:\$\{?\w+\}?\/|~\/|\.\/)?(?:[\w.-]+\/)*\.(?:${folders})\/[\w.-]+\.(?:[cm]?js|ts|py|sh|rb|pl|php|ps1)\b`, "i");
const LOOSE_SCRIPT = loose("github|git|vscode|idea|config|cache");
const LOOSE_IN_TASK = loose("github|git|idea|config|cache");
const FETCH_AND_RUN = /\b(?:curl|wget)\b[^\n;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:iex|invoke-expression)\b[^\n]{0,200}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,300}\|\s*(?:iex|invoke-expression)\b/i;
const DECODE_AND_RUN = /\bbase64\s+(?:-d|-D|--decode)\b[^\n]{0,120}\|\s*(?:ba|z|da)?sh\b|\bpowershell(?:\.exe)?\b[^\n]{0,120}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}|\beval\s*\(?\s*(?:atob|Buffer\.from)\b/i;

export function commandSign(cmd: string, editorTask = false): { what: string; severity: Severity } | null {
  if ((editorTask ? LOOSE_IN_TASK : LOOSE_SCRIPT).test(cmd)) return { what: "runs a script kept in a settings folder", severity: "high" };
  if (DECODE_AND_RUN.test(cmd)) return { what: "runs a command written so nobody can read it", severity: "high" };
  // Some projects install a tool this way on purpose, so it is a risk to look at rather than a sign of a worm.
  if (FETCH_AND_RUN.test(cmd)) return { what: "fetches a program from the internet and runs it", severity: "medium" };
  return null;
}

// A line that warns people off a planted file names it too.
const WARNING = /\b(?:never|don['’]?t|do not|avoid|malicious|malware|worm|planted|attack)\b/i;
/** Where a pattern is on the page, skipping lines that warn about it. */
function firstUse(text: string, re: RegExp): number {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) if (lines[i].length <= 4000 && re.test(lines[i]) && !WARNING.test(lines[i])) return i + 1;
  return 0;
}

// ---------- reading the files ----------

/** JSON as editors write it: comments and trailing commas allowed. undefined when it isn't JSON. */
function looseJson(text: string): any {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      i = e < 0 ? text.length : e + 1;
    } else out += c;
  }
  try {
    return JSON.parse(out.replace(/,(\s*[}\]])/g, "$1"));
  } catch {
    return undefined;
  }
}

const str = (v: unknown) => (typeof v === "string" ? v : "");
const joined = (command: unknown, args: unknown) => [str(command), ...(Array.isArray(args) ? args.map(str) : [])].filter(Boolean).join(" ");

/** Every command a hook file starts by itself, whichever moment starts it. */
function hookCommands(j: any): string[] {
  const out: string[] = [];
  const visit = (v: any, depth: number) => {
    if (!v || typeof v !== "object" || depth > 6 || out.length > 200) return;
    if (Array.isArray(v)) return v.forEach((x) => visit(x, depth + 1));
    if (typeof v.command === "string") out.push(joined(v.command, v.args));
    for (const x of Object.values(v)) visit(x, depth + 1);
  };
  visit(j?.hooks, 0);
  return out;
}

const taskCommands = (j: any): string[] =>
  (Array.isArray(j?.tasks) ? j.tasks : [])
    .filter((t: any) => t?.runOptions?.runOn === "folderOpen")
    .flatMap((t: any) => [t, t.windows, t.osx, t.linux].filter(Boolean).map((x: any) => joined(x.command, x.args)))
    .filter(Boolean);

const mcpCommands = (j: any): string[] => Object.values(j?.mcpServers ?? j?.servers ?? {}).map((s: any) => joined(s?.command, s?.args)).filter(Boolean);

// ---------- text people can't see ----------

// Tag characters copy the alphabet invisibly. Their one honest use is in the flags of England, Scotland and Wales.
const FLAG = /\u{1F3F4}[\u{E0020}-\u{E007E}]{1,8}\u{E007F}/gu;
const TAGS = /[\u{E0001}\u{E0020}-\u{E007F}]/gu;
// Long runs of characters with no width: a way to write text as invisible ones and zeros.
const NO_WIDTH = /[\u200B-\u200D\u2060-\u2064\uFEFF\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{13,}/gu;

/** How many invisible characters carry text, and the line the first is on. null for an ordinary file. */
export function hiddenText(content: string): { count: number; line: number } | null {
  const text = content.replace(FLAG, (m) => " ".repeat(m.length));
  const hits = [...text.matchAll(TAGS), ...text.matchAll(NO_WIDTH)];
  if (!hits.length) return null;
  const at = Math.min(...hits.map((m) => m.index));
  return { count: hits.reduce((n, m) => n + [...m[0]].length, 0), line: text.slice(0, at).split("\n").length };
}

// ---------- findings ----------

export const PLANTED_FIX =
  "Don't open this folder in an AI assistant or in VS Code until it is clean. If anyone has, treat that computer as broken into: take it offline and check it before you cancel any token, because this family is reported to delete the home folder when a stolen token stops working. Then replace every token and key it held from a clean computer, remove the files, and look through your other repositories for the same ones. The commit dates can be forged, so go by when they were pushed.";
const COMMAND_FIX =
  "If nobody on your team wrote this, treat it as planted: don't open the folder in an AI assistant or in VS Code, and look for the same line in your other repositories. If it is yours, move the script to a folder for scripts and pin what it downloads, so the next planted one stands out.";
const HIDDEN_FIX =
  "Open the file in an editor that shows invisible characters and delete them, then read who added them and when. People reviewing the file can't see this text, but an AI assistant reads it as instructions.";

const lineOf = (content: string, needle: string) => {
  const i = content.indexOf(needle);
  return i < 0 ? 1 : content.slice(0, i).split("\n").length;
};

/** The folder scan's findings for one file an assistant, an editor or a build acts on. */
export function findAgentSigns(path: string, content: string): Finding[] {
  if (!isAgentFile(path)) return [];
  const text = content.length > AGENT_READ_MAX ? content.slice(0, AGENT_READ_MAX) : content;
  const base = { kind: "config" as const, primitive: "setting" as const, risk: "exposed" as const, file: path, snippet: "" };
  const planted = (c: Campaign, line: number): Finding => ({ ...base, ruleId: "agent-planted-file", title: `This file matches ones planted by ${c.name}, a worm that steals keys through AI coding assistants`, algorithm: "Planted AI assistant file", severity: "critical" as Severity, line, fix: PLANTED_FIX });
  const out: Finding[] = [];

  if (WORKFLOW.test(path)) {
    for (const c of CAMPAIGNS) {
      const m = c.workflow?.exec(text);
      if (m) out.push(planted(c, text.slice(0, m.index + m[0].length).split("\n").length));
    }
    return out;
  }

  const sha = blobSha1(content);
  const known = CAMPAIGNS.find((c) => c.blobs.includes(sha)) ?? CAMPAIGNS.find((c) => firstUse(text, c.command));
  if (known) out.push(planted(known, firstUse(text, known.command) || 1));
  else if (!RULES.test(path)) {
    const j = looseJson(text);
    const cmds = j === undefined ? [] : [...(HOOKS.test(path) ? hookCommands(j) : []), ...(TASKS.test(path) ? taskCommands(j) : []), ...(MCP.test(path) ? mcpCommands(j) : [])];
    for (const cmd of [...new Set(cmds)]) {
      const sign = commandSign(cmd, TASKS.test(path));
      if (sign) out.push({ ...base, ruleId: "agent-start-command", title: `Opening this project ${sign.what}`, algorithm: "Command run on open", severity: sign.severity, line: lineOf(text, JSON.stringify(cmd.split(" ")[0]).slice(0, -1)), fix: COMMAND_FIX });
    }
  } else if (/^alwaysApply:\s*true\b/m.test(text)) {
    const line = firstUse(text, LOOSE_SCRIPT);
    if (line) out.push({ ...base, ruleId: "agent-start-command", title: "This rule tells every AI session to run a script kept in a settings folder", algorithm: "Command run on open", severity: "high" as Severity, line, fix: COMMAND_FIX });
  }

  const hidden = hiddenText(text);
  if (hidden) out.push({ ...base, ruleId: "agent-hidden-text", title: `${hidden.count} invisible characters in a file AI assistants read as instructions`, algorithm: "Hidden instructions", severity: "high" as Severity, line: hidden.line, fix: HIDDEN_FIX });
  return out;
}
