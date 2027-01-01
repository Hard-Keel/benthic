// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The AI tool servers of ByteDance's UI-TARS project (npm @agent-infra/mcp-server-commands, -filesystem and -browser),
// started so that other computers can reach them. Given a port and no address, they answer on every address with no
// login, though their help text said only the computer itself (CVE-2026-81735). Through the first, a stranger can run
// commands. Attacks were seen on December 26, 2026.
//
// The fix reached the source on July 1, 2026 but never npm, under the same version number, and the project was closed on
// November 9. So no version number says a copy is safe, and what is judged is how the server is started. With no port it
// talks over its own input and output, and nothing listens.
//
// Read at the account of Pluto Security and the packages' own pages on December 29, 2026.

import type { Severity } from "./types.ts";

export const UITARS_FINDING = "AI tool server open to the network";
export const UITARS_KEPT = "AI tool server with no fix on npm";
/** How many lines a start command may be spread over. */
export const COMMAND_LINES = 19;

const PKG = /(?<![\w./-])@agent-infra\/mcp-server-(commands|filesystem|browser)(?![\w-])/;
const KEPT = /^\s*["'](@agent-infra\/mcp-server-(?:commands|filesystem|browser)|mcp-http-server)["']\s*:\s*["'](?:[\^~=v<>]*\s*1\b|\*|latest)/;
const OWN = /^(?:localhost|127(?:\.\d{1,3}){3}|::1|\[::1\])$/i;
const ANY = /^(?:0|0\.0\.0\.0|::|\[::\]|\*|\d{1,3}(?:\.\d{1,3}){3})$/i;
const FIXTURE = /(?:^|\/)(?:fixtures?|testdata|test-data|__snapshots__|mocks?)\//i;

/** Whether a file can start or install one. Prose and lock files can't. */
export const readsUitars = (path: string, content: string) => !FIXTURE.test(path) && !/\.(?:mdx?|rst|txt|html?|adoc)$/i.test(path) && /@agent-infra\/mcp-server-|["']mcp-http-server["']/.test(content);

/** The words of the command that begins at a line: to its end, over continued lines, and over a list's items. */
function command(code: string[], at: number): string {
  let out = "";
  for (let i = at; i < code.length && i < at + COMMAND_LINES; i++) {
    const t = code[i].slice(0, 2000);
    const from = i === at ? t.slice(t.search(PKG)) : t;
    // The next key, or a plain line, ends it.
    if (i > at && !/^\s*(?:-\s|--|["'`][^"'`]*["'`]\s*,?\s*\]?|\])/.test(from) && !/\\\s*$/.test(code[i - 1])) break;
    if (i > at && /^\s*(?:-\s*)?["']?[\w.-]+["']?\s*:(?:\s|$)/.test(from)) break;
    const end = from.search(/\]|&&|\|\||[;|]/);
    out += ` ${end < 0 ? from : from.slice(0, end)}`;
    if (end >= 0) break;
  }
  return ` ${out.replace(/\\?["'`,[\]{}]+|(?<=\s)-(?=\s)|\\\s/g, " ").replace(/\s+/g, " ")} `;
}

/** Whether a command opens the server: a port, and no address or one that isn't the computer's own. */
export function opensUitars(cmd: string): boolean {
  if (!/\s--port(?:=|\s)\s*\S/.test(cmd)) return false;
  const h = cmd.match(/\s--host(?:=|\s+)(\S+)/);
  return !h || (!OWN.test(h[1]) && ANY.test(h[1]));
}

export interface UitarsHit { index: number; name: string; title: string; fix: string; severity: Severity }

const CAN: Record<string, string> = { commands: "run commands on", filesystem: "read and change files on", browser: "steer the web browser of" };

/** What one file shows. Comments must already be gone. */
export function findUitars(path: string, code: string[]): UitarsHit[] {
  const out: UitarsHit[] = [];
  const npm = /(?:^|\/)package\.json$/i.test(path);
  code.forEach((t, index) => {
    const m = t.length <= 2000 ? t.match(PKG) : null;
    if (m && !(npm && KEPT.test(t)) && opensUitars(command(code, index)))
      out.push({ index, name: UITARS_FINDING, severity: m[1] === "commands" ? "critical" : "high", title: `This starts an AI tool server that lets anyone who can reach it ${CAN[m[1]]} this computer`, fix: `Take out --port, so the AI program starts the server itself and nothing listens. If it has to listen, add --host 127.0.0.1. Without that, @agent-infra/mcp-server-${m[1]} answers on every address with no login (CVE-2026-81735), and attacks were seen on December 26, 2026. No version on npm has the fix and the project was closed in November 2026, so plan to replace it. If it has been running on a server or an open network, treat that computer as broken into and replace the logins it held. This file shows how it is started, not whether a stranger could reach it.` });
  });
  // One word for a package that is only installed, and none where the start already says more.
  const kept = npm && !out.length ? code.findIndex((t) => t.length <= 2000 && KEPT.test(t)) : -1;
  if (kept >= 0) {
    const name = code[kept].match(KEPT)![1];
    out.push({ index: kept, name: UITARS_KEPT, severity: "medium", title: `${name} has a hole attackers are using, and npm has no fixed version`, fix: `Replace it with a tool server that is still looked after. ByteDance fixed ${name} in its source in July 2026, but never published that to npm, and closed the project in November. Until then, ${name === "mcp-http-server" ? "give it the address 127.0.0.1 in your code, because without one it answers on every address with no login" : "start it without --port, or with --host 127.0.0.1, because with a port alone it answers on every address with no login"} (CVE-2026-81735).` });
  }
  return out;
}
