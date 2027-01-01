// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Pages that take orders. After breaking into a web server, an attacker leaves a small script page behind
// that runs whatever the next request tells it to. It keeps working after the server is patched. These
// checks read a script page for that one shape: something from the visitor's request handed straight to the
// part of the language that runs code or starts programs.
//
// Each sign is two things in one place, because either alone is ordinary: plenty of pages read a request,
// and some start a program. A page is reported only when the request decides what runs. Reads text only;
// nothing is run.

import type { Finding, Severity } from "./types.ts";

/** Pages a web server runs. .q7x is a made-up ending attackers registered as ASP.NET in December 2026. */
export const SCRIPT_PAGE = /\.(aspx|ashx|asmx|ascx|asp|asa|cer|q7x|cshtml|php\d?|phtml|phar|jsp|jspx)$/i;
// JScript's eval is lower case; ASP.NET's own Eval("Name"), which only fills in a page, is not.
const DOTNET = /\.(aspx|ashx|asmx|ascx|q7x|cshtml)$/i;
const CLASSIC = /\.(asp|asa|cer)$/i;
const PHP = /\.(php\d?|phtml|phar)$/i;
const JAVA = /\.(jsp|jspx)$/i;

// The most of one page that is read. A page that takes orders is small; a longer one is read this far.
export const PAGE_READ_MAX = 262_133;

// What a visitor sends, in each language.
const NET_REQUEST = String.raw`Request(?:\.(?:Item|Form|QueryString|Headers|Params|Cookies|ServerVariables)(?:\.Get)?)?\s*[\[(]\s*["']`;
const PHP_REQUEST = String.raw`\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b`;
const JAVA_REQUEST = String.raw`request\s*\.\s*(?:getParameter|getHeader)\s*\(`;

interface Sign {
  files: RegExp;
  what: string;
  /** All must be on the page. The line reported is the first one's. */
  all: RegExp[];
}

const SIGNS: Sign[] = [
  { files: DOTNET, what: "runs any code a visitor sends it", all: [new RegExp(String.raw`\beval\s*\([^;<\n]{0,240}?\b${NET_REQUEST}`)] },
  { files: DOTNET, what: "loads a program sent to it in a request", all: [/\bAssembly\s*(?:\.\s*|\)\s*\.\s*)Load\s*\(|\.GetMethod\s*\(\s*["']Load["']/, /\bRequest\s*(?:\.\s*\w{1,20}\s*)?[\[(]|\bRequest\s*\.\s*InputStream\b/i, /FromBase64String|BinaryRead|InputStream|CreateDecryptor/] },
  { files: DOTNET, what: "starts any program a visitor names", all: [/\bProcessStartInfo\b|\bProcess\s*\.\s*Start\s*\(/, new RegExp(`${NET_REQUEST}|\\.Text\\b`, "i"), /["'](?:[A-Za-z]:\\{1,2}[\w\\]{1,80}\\{1,2})?(?:cmd|powershell|pwsh)(?:\.exe)?["']/i] },
  { files: CLASSIC, what: "runs any code a visitor sends it", all: [/\b(?:eval|execute|executeglobal)\s*\(?\s*request\b/i] },
  { files: CLASSIC, what: "starts any program a visitor names", all: [/CreateObject\s*\(\s*["']WScript\.Shell["']/i, /\.(?:exec|run)\s*\([^)\n]{0,200}request\b/i] },
  { files: PHP, what: "runs any code a visitor sends it", all: [new RegExp(String.raw`\b(?:eval|assert|create_function)\s*\(\s*@?(?:[a-z_0-9]{1,40}\s*\(\s*){0,4}@?${PHP_REQUEST}`, "i")] },
  { files: PHP, what: "starts any program a visitor names", all: [new RegExp(String.raw`\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*@?(?:[a-z_0-9]{1,40}\s*\(\s*){0,4}@?${PHP_REQUEST}`, "i")] },
  { files: PHP, what: "starts any program a visitor names", all: [new RegExp("`\\s*(?:\\{\\s*)?" + PHP_REQUEST, "i")] },
  { files: JAVA, what: "starts any program a visitor names", all: [new RegExp(String.raw`\.exec\s*\(\s*(?:new\s+String\s*\[\s*\]\s*\{[^}\n]{0,120})?${JAVA_REQUEST}`)] },
  { files: JAVA, what: "loads a program sent to it in a request", all: [/\bdefineClass\s*\(/, /\brequest\s*\.\s*(?:getParameter|getReader|getInputStream|getHeader)\s*\(/, /Base64|Cipher/] },
];

/** What a page does and the line it does it on, or null for an ordinary page. */
export function takesOrders(path: string, content: string): { what: string; line: number } | null {
  if (!SCRIPT_PAGE.test(path)) return null;
  const text = content.length > PAGE_READ_MAX ? content.slice(0, PAGE_READ_MAX) : content;
  for (const s of SIGNS) {
    if (!s.files.test(path)) continue;
    const hits = s.all.map((re) => re.exec(text));
    if (hits.some((h) => !h)) continue;
    return { what: s.what, line: text.slice(0, hits[0]!.index).split("\n").length };
  }
  return null;
}

export const SHELL_FIX = "Unless you know exactly who put this page there and why, treat the server as broken into. Save a copy of the page and the web server's logs, take the server off the internet, then remove the page. Removing it isn't enough by itself: look for others, replace every password and key the site could read, and rebuild the server if you can't tell how far they got.";

// ---------- settings that let one in ----------

// Endings ASP.NET runs by itself. Any other ending mapped to its page builder is someone's own choice.
const KNOWN_ENDING = /^\*?\.(aspx|ascx|ashx|asmx|master|axd|svc|asax|cshtml|vbhtml|rem|soap|xoml|xamlx|rules|browser|edmx|resx|resources|wsdl|xsd|skin|sitemap|asbx|licx|refresh)$/i;
const PAGE_RUNNER = /\btype\s*=\s*["'][^"']{0,200}\b(?:PageBuildProvider|PageHandlerFactory|SimpleHandlerFactory|WebHandlerBuildProvider)\b/i;

/** Endings a web.config turns into pages ASP.NET runs, with the line that does it. */
export function oddEndings(text: string): { ending: string; line: number }[] {
  const out: { ending: string; line: number }[] = [];
  const clean = text.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, " "));
  for (const m of clean.matchAll(/<add\b[^>]{0,800}>/gi)) {
    if (!PAGE_RUNNER.test(m[0])) continue;
    const ending = /\b(?:extension|path)\s*=\s*["']([^"']{1,60})["']/i.exec(m[0])?.[1];
    if (!ending || !/^\*?\.[A-Za-z0-9]{1,20}$/.test(ending) || KNOWN_ENDING.test(ending)) continue;
    const e = ending.replace(/^\*/, "").toLowerCase();
    if (!out.some((x) => x.ending === e)) out.push({ ending: e, line: clean.slice(0, m.index).split("\n").length });
  }
  return out;
}

export const WEB_CONFIG = /(^|\/)(web|machine)(\.[A-Za-z0-9_-]+)?\.config$/i;
export const endingFix = (ending: string) => `If nobody on your team added this, treat it as a sign of a break-in and look for files that end in ${ending}. If it is yours, confirm those files are the ones you put there.`;

/** The folder scan's findings for one file: a page that takes orders, or a setting that makes odd files run. */
export function findServerSigns(path: string, content: string): Finding[] {
  const base = { kind: "config" as const, primitive: "setting" as const, risk: "exposed" as const, file: path, snippet: "" };
  const page = takesOrders(path, content);
  if (page) return [{ ...base, ruleId: "web-shell", title: `This page ${page.what}`, algorithm: "Page that takes orders", severity: "critical" as Severity, line: page.line, fix: SHELL_FIX }];
  if (!WEB_CONFIG.test(path)) return [];
  return oddEndings(content).map((o) => ({ ...base, ruleId: "aspnet-odd-ending", title: `Files ending in ${o.ending} are run as ASP.NET pages`, algorithm: "Unusual page ending", severity: "medium" as Severity, line: o.line, fix: endingFix(o.ending) }));
}
