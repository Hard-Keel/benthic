// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The web server on this machine: Microsoft's December 2026 fixes, pages that take orders, database backups in
// web folders, machine keys in settings, and published traces of the break-ins.
// The sample pages are put together from pieces as the test runs, so no working one is kept in this file and
// antivirus software has nothing to object to.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, utimesSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { ActivityLog } from "../src/map-activity.ts";
import { realIO, runHost, type HostIO } from "../src/map-host.ts";
import { CARDS } from "../src/map-areas.ts";
import { databaseBackup, dotnetFixed, FACTS_PS, four, iisFolders, linuxFolders, outermost, parseFacts, randomName, traceFindings, updateFindings, webFolderFindings, WEB_FILES_MAX, windowsFixed, type Four, type ServerFacts } from "../src/map-iis.ts";
import { emptyResult } from "../src/map-types.ts";
import { scanFile, scanPatch } from "../src/scan.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";
import { oddEndings, PAGE_READ_MAX, takesOrders } from "../src/web-shell.ts";

const j = (...p: string[]) => p.join("");
const REQ = j("Req", "uest");
const EVAL = j("ev", "al");
const POST = j("$_", "POST");
const CMD = j("cmd", ".exe");
const START = j("Process", "StartInfo");

const ORDERS: [string, string][] = [
  ["a.aspx", `<%@ Page Language="Jscript"%>\n<%${EVAL}(${REQ}.Item["k"],"unsafe");%>`],
  ["b.aspx", `<%@ Page Language="Jscript"%><%${EVAL}(System.Text.Encoding.GetEncoding(936).GetString(System.Convert.FromBase64String(${REQ}.Form["z"])),"unsafe");%>`],
  ["c.ashx", `<%@ WebHandler Language="C#" Class="H" %>\nvar p = new ${START}("${CMD}", "/c " + ctx.${REQ}.Headers["X-C"]);`],
  ["d.aspx", `var a = System.Reflection.Assembly.Load(k.CreateDecryptor(x, x).TransformFinalBlock(b, 0, b.Length)); byte[] b = ${REQ}.BinaryRead(${REQ}.ContentLength);`],
  ["e.q7x", `${START} s = new ${START}(); s.FileName = "c:\\\\windows\\\\system32\\\\${CMD}"; s.Arguments = "/c " + arg.Text;`],
  ["f.asp", `<%${EVAL} ${REQ.toLowerCase()}("k")%>`],
  ["g.php", `<?php @${EVAL}(base64_decode(${POST}['k'])); ?>`],
  ["h.php", `<?php echo shell_${"exec"}(${POST}["c"]);`],
  ["i.jsp", `<% Runtime.getRuntime().exec(request.getParameter("c")); %>`],
];

const ORDINARY: [string, string][] = [
  ["list.aspx", `<asp:Label Text='<%# Eval("Name") %>' runat="server" /><a href='x.aspx?t=<%= ${REQ}["t"] %>'>`],
  ["report.ashx", `var id = ctx.${REQ}.QueryString["id"]; ctx.Response.Write(Load(id));`],
  ["convert.aspx", `var p = new ${START}("ffmpeg.exe", "-i in.mp4 out.webm"); var n = ${REQ}["name"];`],
  ["plugin.aspx", `var a = Assembly.Load("Contoso.Reports"); var q = ${REQ}["q"];`],
  ["search.asp", `<% q = ${REQ}("q") : execute_search q %>`],
  ["post.php", `<?php $x = htmlspecialchars(${POST}['x']); system('uptime');`],
  ["notes.txt", `${EVAL}(${POST}['k'])`],
  ["form.jsp", `<%= request.getParameter("q") %> <% exec.submit(job); %>`],
];

test("pages that take orders are found in every language, and ordinary pages aren't", () => {
  for (const [name, text] of ORDERS) assert.ok(takesOrders(name, text), name);
  for (const [name, text] of ORDINARY) assert.equal(takesOrders(name, text), null, name);
  assert.equal(takesOrders("a.aspx", `\n\n${ORDERS[0][1]}`)!.line, 4);
});

test("reading a very long line stays quick", () => {
  const t = Date.now();
  for (const name of ["x.aspx", "x.php", "x.asp", "x.jsp"]) takesOrders(name, `${EVAL}(${"a(".repeat(150_000)}`), takesOrders(name, `${EVAL}(`.repeat(60_000));
  assert.ok(Date.now() - t < 3000, `${Date.now() - t} ms`);
});

test("folder scan: a planted page is an urgent finding, with its line, and stays out of tests and docs", () => {
  const f = scanFile("site/up.aspx", ORDERS[0][1]).filter((x) => x.ruleId === "web-shell");
  assert.equal(f.length, 1);
  assert.deepEqual([f[0].risk, f[0].severity, f[0].line], ["exposed", "critical", 2]);
  assert.match(f[0].fix, /Removing it isn't enough/);
  assert.ok(!scanFile("test/fixtures/up.aspx", ORDERS[0][1]).some((x) => x.ruleId === "web-shell"));
  // In a pull request the line is the file's own, not the patch's.
  const p = scanPatch("site/up.aspx", `@@ -10,0 +11,2 @@\n+<p>hello</p>\n+<%${EVAL}(${REQ}.Item["k"],"unsafe");%>\n`).filter((x) => x.ruleId === "web-shell");
  assert.deepEqual(p.map((x) => x.line), [12]);
});

const KEYLINE = '<machineKey validationKey="F19A3C77D0B24E8856AC01D97E3FB2C4F19A3C77D0B24E8856AC01D97E3FB2C5" decryptionKey="7C1E09AB44D2F6830B5D9E1A62C8F7307C1E09AB44D2F6830B5D9E1A62C8F731" validation="HMACSHA256" />';

test("folder scan: machine keys in web.config are a leaked key, masked, and AutoGenerate isn't one", () => {
  const f = scanFile("site/Web.config", `<configuration>\n  <system.web>\n    ${KEYLINE}`).filter((x) => x.kind === "secret");
  assert.equal(f.length, 1, "one line, one finding");
  assert.equal(f[0].ruleId, "aspnet-machine-key");
  assert.ok(!f[0].snippet.includes("F19A3C77") && !f[0].snippet.includes("7C1E09AB"), f[0].snippet);
  assert.equal(scanFile("site/Web.config", '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />').length, 0);
  assert.equal(scanFile("site/Web.Release.config", KEYLINE).filter((x) => x.kind === "secret").length, 1);
});

const MAPPED = '<buildProviders>\n<add extension=".q7x" type="System.Web.Compilation.PageBuildProvider" />\n</buildProviders>\n<handlers><add name="q" path="*.q7x" verb="*" type="System.Web.UI.PageHandlerFactory" /></handlers>';

test("a made-up ending run as ASP.NET pages is named once; the usual ones and comments aren't", () => {
  assert.deepEqual(oddEndings(MAPPED), [{ ending: ".q7x", line: 2 }]);
  assert.deepEqual(oddEndings('<add extension=".aspx" type="System.Web.Compilation.PageBuildProvider" /><add path="*.ashx" type="System.Web.UI.SimpleHandlerFactory" /><add path="*" type="System.Web.UI.PageHandlerFactory" /><add extension=".pdf" type="Contoso.PdfHandler" />'), []);
  assert.deepEqual(oddEndings(`<!-- ${MAPPED} -->`), []);
  assert.equal(scanFile("site/web.config", MAPPED).filter((x) => x.ruleId === "aspnet-odd-ending").length, 1);
});

test(".NET Framework versions: each line has its own fixed version, and later ones count as fixed", () => {
  const v = (s: string, os = 20348) => dotnetFixed(four(s) as Four, os);
  assert.deepEqual([v("4.8.4812.0"), v("4.8.4813.0"), v("4.8.5001.0")], [false, true, true]);
  assert.deepEqual([v("4.8.9344.0"), v("4.8.9366.0"), v("4.8.9366.0", 26300), v("4.8.10011.0", 26300)], [false, true, false, true]);
  assert.deepEqual([v("4.7.4151.0", 17763), v("4.7.4152.0", 17763), v("4.6.1590.0", 14393), v("4.0.30319.42000")], [false, true, false, false]);
  assert.deepEqual([v("2.0.50727.8990", 14393), v("2.0.50727.9076", 17763), v("2.0.50727.9077", 17763), v("2.0.50727.9077", 20348), v("2.0.50727.9192", 20348)], [true, false, true, false, true]);
  assert.equal(v("4.9.1.0"), null);
  assert.equal(four("not a version"), null);
});

test("Windows builds: the December 10 update, hotpatched servers included, and no guess where it can't be told", () => {
  assert.deepEqual([windowsFixed(20348, 6016, true), windowsFixed(20348, 6019, true)], [false, true]);
  assert.deepEqual([windowsFixed(17763, 9623, true), windowsFixed(17763, 9625, true), windowsFixed(14393, 9782, true), windowsFixed(14393, 9784, true)], [false, true, false, true]);
  // Server 2025: ordinary December 8 build, hotpatch before and after, ordinary fixed build.
  assert.deepEqual([windowsFixed(26100, 34029, true), windowsFixed(26100, 33917, true), windowsFixed(26100, 33922, true), windowsFixed(26100, 34034, true)], [false, false, true, true]);
  assert.deepEqual([windowsFixed(26100, 10251, false), windowsFixed(26100, 10190, false), windowsFixed(26100, 9000, false)], [true, null, false]);
  assert.equal(windowsFixed(22631, 9999, false), null);
});

const facts = (over: Partial<ServerFacts> = {}): ServerFacts => ({ build: 20348, revision: 6019, server: true, aspnet4: true, aspnet2: false, web: [{ path: "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll", version: [4, 8, 4813, 0] }], restartDue: false, tasks: [], skipped: [], ...over });
const ids = (f: { ruleId: string }[]) => f.map((x) => x.ruleId);

test("updates: each missing one is its own finding; a patched server has none", () => {
  assert.deepEqual(updateFindings(facts()), []);
  const old: ServerFacts["web"] = [{ path: "x", version: [4, 8, 4700, 0] }];
  assert.deepEqual(ids(updateFindings(facts({ web: old, revision: 6016 }))), ["iis-dotnet-update", "iis-windows-update"]);
  // The Windows update alone doesn't bring the .NET Framework one.
  const one = updateFindings(facts({ web: old }));
  assert.deepEqual(ids(one), ["iis-dotnet-update"]);
  assert.match(one[0].fix, /restart the whole server; restarting IIS isn't enough/);
  assert.match(one[0].fix, /4\.8\.4700\.0/);
  // ASP.NET turned off in IIS: the .NET Framework hole can't be reached through it.
  assert.deepEqual(updateFindings(facts({ web: old, aspnet4: false })), []);
  // The 3.5 file counts only when IIS has ASP.NET 3.5 turned on.
  const v2: ServerFacts["web"] = [...facts().web, { path: "y", version: [2, 0, 50727, 9000] }];
  assert.deepEqual(ids(updateFindings(facts({ web: v2 }))), []);
  assert.deepEqual(ids(updateFindings(facts({ web: v2, aspnet2: true }))), ["iis-dotnet-update"]);
  assert.deepEqual(ids(updateFindings(facts({ restartDue: true }))), ["iis-restart-due"]);
  const r2 = updateFindings(facts({ build: 9600, revision: 22000, web: old }));
  assert.deepEqual(ids(r2), ["iis-no-fix"]);
  assert.match(r2[0].title, /Windows Server 2012 R2/);
});

test("published traces: whole task names only, and antivirus exceptions on web folders", () => {
  const f = traceFindings(facts({ tasks: ["\\WinDefUpd", "\\Contoso\\WinDefUpdater"], skipped: ["C:\\inetpub\\wwwroot", "D:\\SQLData", "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files"] }));
  assert.deepEqual(ids(f), ["iis-intruder-task", "iis-antivirus-skips"]);
  assert.ok(!f[1].target.includes("SQLData"));
  assert.deepEqual(traceFindings(facts()), []);
});

test("Windows' answer: one item or many, and nonsense is refused", () => {
  const f = parseFacts('{"build":"20348","ubr":6016,"type":"Server Core","a45":1,"a35":0,"web":{"p":"C:\\\\a.dll","v":"4.8.4700.0"},"restart":false,"tasks":[],"skip":null}')!;
  assert.deepEqual([f.server, f.revision, f.web.length, f.web[0].version[2], f.skipped.length], [true, 6016, 1, 4700, 0]);
  assert.equal(parseFacts("Access is denied."), null);
  assert.equal(parseFacts(null), null);
  // Reads only: no command here changes, starts, sends or downloads anything.
  assert.doesNotMatch(FACTS_PS, /\b(Set|New|Remove|Start|Stop|Invoke|Add|Enable|Disable|Register|Out|Clear)-|https?:|WebClient/i);
});

test("web folders: read from IIS and nginx settings, nothing twice, other machines only named", () => {
  const x = iisFolders('<virtualDirectory path="/" physicalPath="%SystemDrive%\\inetpub\\wwwroot" /><virtualDirectory path="/shop" physicalPath="C:\\inetpub\\wwwroot\\shop" /><virtualDirectory path="/" physicalPath="D:\\Sites\\A&amp;B\\" /><virtualDirectory path="/f" physicalPath="\\\\nas1\\files" /><!-- <virtualDirectory path="/" physicalPath="E:\\old" /> -->', { systemdrive: "C:" });
  assert.deepEqual(x, { folders: ["C:/inetpub/wwwroot", "D:/Sites/A&B"], elsewhere: ["//nas1/files"] });
  assert.deepEqual(outermost(["/a/b", "/a", "/ab", "/a"]), ["/a", "/ab"]);
  const files: Record<string, string> = { "/etc/nginx/sites-enabled/shop": "server {\n  root /srv/shop/public;\n}\nserver { \n root /;\n}" };
  const io = { platform: "linux", home: "/", read: (p: string) => files[p] ?? null, list: (d: string) => (d === "/etc/nginx/sites-enabled" ? ["shop"] : d === "/var/www" ? [] : null), run: () => null } as HostIO;
  assert.deepEqual(linuxFolders(io), ["/srv/shop/public", "/var/www"]);
});

test("database backups are known by how they begin, whatever they're called", () => {
  const b = (s: string | Buffer) => databaseBackup(Buffer.from(s as string));
  assert.equal(b("PGDMP\u0001\u000e"), "a PostgreSQL backup");
  assert.equal(b("--\n-- PostgreSQL database dump\n--\n"), "a PostgreSQL backup");
  assert.equal(b("-- MySQL dump 10.13  Distrib 8.0"), "a MySQL backup");
  assert.equal(b("/*M!999999\\- enable the sandbox mode */ \n-- MariaDB dump 10.19"), "a MySQL backup");
  assert.equal(b("TAPE\0\0"), "a SQL Server backup");
  assert.equal(databaseBackup(gzipSync("--\n-- PostgreSQL database dump\n".repeat(400)).subarray(0, 60)), "a PostgreSQL backup", "a cut-off gzip still shows its start");
  assert.equal(databaseBackup(gzipSync(gzipSync("PGDMP"))), null);
  const zip = Buffer.alloc(60);
  zip.write("PK\u0003\u0004", 0, "latin1");
  zip.writeUInt16LE(11, 26);
  zip.write("db/shop.bak", 30, "latin1");
  assert.match(databaseBackup(zip)!, /shop\.bak/);
  for (const s of ["", "PK", "<!doctype html>", "SQLite format 3\0", "CREATE TABLE a (b int);", "\u001f\u008b"]) assert.equal(b(s), null, JSON.stringify(s));
});

test("made-up names: letters and digits taking turns, not dates, versions or words", () => {
  for (const n of ["z213807ede9.aspx", "a1b2c3d4e5.ashx"]) assert.ok(randomName(n), n);
  for (const n of ["Default.aspx", "Report20261201.aspx", "form1040.aspx", "WebForm1.aspx", "login_v2.aspx", "q4report2026.aspx"]) assert.ok(!randomName(n), n);
});

// A real folder on disk, with dates set by hand. Creation dates can't be set, so the reader takes the changed date.
const NOW = Date.parse("2026-12-22T12:00:00Z");
const DAY = 86_400_000;
const diskIO: HostIO = { ...realIO, platform: "linux", stat: (p) => { const s = realIO.stat!(p); return s && { ...s, born: mtime(p) }; } };
const dates = new Map<string, number>();
const mtime = (p: string) => dates.get(p) ?? NOW - 400 * DAY;
function folder(files: Record<string, [string | Buffer, number?]>): string {
  const root = mkdtempSync(join(tmpdir(), "benthic-web-")).split("\\").join("/"); // as the web folder look writes paths
  for (const [rel, [body, ageDays]] of Object.entries(files)) {
    const p = `${root}/${rel}`;
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, body);
    dates.set(p, NOW - (ageDays ?? 400) * DAY);
    utimesSync(p, new Date(mtime(p)), new Date(mtime(p)));
  }
  return root;
}
const site: Record<string, [string | Buffer, number?]> = Object.fromEntries(["Default", "About", "Cart", "Login", "Orders", "Help", "Search"].map((n) => [`${n}.aspx`, ["<%@ Page %><p>ok</p>"]]));
const look = (files: Record<string, [string | Buffer, number?]>) => {
  const res = emptyResult("host");
  const root = folder(files);
  const n = webFolderFindings(diskIO, root, res, WEB_FILES_MAX, NOW);
  return { n, root, res, found: res.findings.map((f) => `${f.ruleId} ${f.target.slice(root.length + 1)}`).sort() };
};

test("a web folder after a break-in: the planted page, the copied database and the changed settings are all named", () => {
  const { n, res, found } = look({
    ...site,
    "4821907.aspx": [ORDERS[2][1], 12],
    "z213807ede9.aspx": ["<%@ Page %><% Response.End(); %>", 11],
    "images/r.ashx": ["<%@ WebHandler %>", 300],
    "images/logo.png": ["x"],
    "assets/fonts.dat": [Buffer.concat([Buffer.from("PGDMP"), Buffer.alloc(3_000)]), 12],
    "web.config": [`<configuration>${KEYLINE}${MAPPED}</configuration>`],
  });
  assert.deepEqual(found, ["aspnet-key-in-settings web.config", "aspnet-odd-ending web.config", "web-db-backup assets/fonts.dat", "web-odd-page images/r.ashx", "web-odd-page z213807ede9.aspx", "web-shell 4821907.aspx"]);
  assert.equal(n, 13);
  const shell = res.findings.find((f) => f.ruleId === "web-shell")!;
  assert.match(shell.fix, /^It appeared on 2026-12-10\./);
  // Nothing from inside a file is repeated: no key, no page text.
  assert.ok(!JSON.stringify(res).includes("F19A3C77"));
  for (const f of res.findings) assert.ok(KNOWN_ALGORITHMS.has(f.algorithm), f.algorithm);
});

test("an ordinary web folder is quiet", () => {
  assert.deepEqual(look(site).found, []);
  // A deployment replaces many pages at once.
  assert.deepEqual(look({ ...site, ...Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`new${"abcdefgh"[i]}.aspx`, ["<p>x</p>", 3]])) }).found, []);
  // Backups where IIS won't serve them, WordPress's empty index pages, ordinary data files.
  assert.deepEqual(look({ "App_Data/shop.bak": ["TAPE"], "wp-content/uploads/index.php": ["<?php\n// Silence is golden.\n"], "data.csv": ["a,b"], "schema.sql": ["CREATE TABLE a (b int);"] }).found, []);
});

test("a small backup renamed to .txt is found: IIS hands those out", () => {
  assert.deepEqual(look({ ...site, "robots.txt": ["User-agent: *"], "shop.txt": ["PGDMP\u0001"] }).found, ["web-db-backup shop.txt"]);
});

test("one page that came alone, long after the rest, is worth a look", () => {
  const { found, res } = look({ ...site, "status.aspx": ["<p>ok</p>", 12] });
  assert.deepEqual(found, ["web-odd-page status.aspx"]);
  assert.equal(res.findings[0].severity, "low");
});

const CONFIG = "C:/Windows/System32/inetsrv/config/applicationHost.config";
function windowsIO(over: { iis?: boolean; config?: string | null; answer?: string | null; files?: Record<string, string> } = {}): HostIO {
  const files: Record<string, string> = { ...(over.config === null ? {} : { [CONFIG]: over.config ?? '<virtualDirectory path="/" physicalPath="%SystemDrive%\\inetpub\\wwwroot" />' }), ...over.files };
  const paths = Object.keys(files);
  return {
    platform: "win32",
    home: "C:/Users/me",
    read: (p) => files[p] ?? null,
    list: (d) => {
      const kids = new Set(paths.filter((p) => p.startsWith(`${d}/`)).map((p) => p.slice(d.length + 1).split("/")[0]));
      return kids.size ? [...kids] : null;
    },
    stat: (p) => (files[p] !== undefined ? { dir: false, file: true, size: files[p].length, born: NOW - 400 * DAY } : paths.some((x) => x.startsWith(`${p}/`)) ? { dir: true, file: false, size: 0, born: 0 } : null),
    head: (p, n) => (files[p] === undefined ? null : Buffer.from(files[p]).subarray(0, n)),
    run: (cmd, args) => (cmd === "reg" && args[1].endsWith("InetStp") ? (over.iis === false ? "ERROR: The system was unable to find the specified registry key or value." : "    MajorVersion    REG_DWORD    0xa") : cmd === "powershell.exe" && args[3] === FACTS_PS ? (over.answer ?? null) : null),
  };
}
const answer = (dll: string, ubr: number) => JSON.stringify({ build: "20348", ubr, type: "Server", a45: 1, a35: 0, web: [{ p: "System.Web.dll", v: dll }], restart: false, tasks: [], skip: [] });

test("whole check on Windows: a machine without IIS is left alone; one with it is read from end to end", () => {
  const none = runHost(new ActivityLog(), windowsIO({ iis: false, files: { "C:/inetpub/wwwroot/a.aspx": ORDERS[0][1] } }));
  assert.ok(!none.findings.some((f) => /^(iis|web|aspnet)-/.test(f.ruleId)));

  const files = { "C:/inetpub/wwwroot/a.aspx": ORDERS[0][1], "C:/inetpub/wwwroot/web.config": KEYLINE };
  const open = runHost(new ActivityLog(), windowsIO({ answer: answer("4.8.4700.0", 6016), files }));
  assert.deepEqual(ids(open.findings).sort(), ["aspnet-key-in-settings", "iis-dotnet-update", "iis-windows-update", "web-shell"]);
  assert.equal(open.findings.find((f) => f.ruleId === "aspnet-key-in-settings")!.severity, "medium");
  assert.ok(open.checked.includes("C:/inetpub/wwwroot (2 files)"));

  // With the fixes in, keys in the settings are a note. The planted page still isn't.
  const fixed = runHost(new ActivityLog(), windowsIO({ answer: answer("4.8.4813.0", 6019), files }));
  assert.deepEqual(fixed.findings.map((f) => `${f.ruleId} ${f.severity}`).sort(), ["aspnet-key-in-settings low", "web-shell critical"]);
});

test("what couldn't be read is said, never passed over", () => {
  const r = runHost(new ActivityLog(), windowsIO({ config: null, answer: null, files: { "C:/inetpub/wwwroot/Default.aspx": "<p>" } }));
  assert.ok(r.skipped.some((s) => /administrator/.test(s.reason)));
  assert.ok(r.skipped.some((s) => /didn't answer with its versions/.test(s.reason)));
  assert.ok(!r.findings.some((f) => /^iis-/.test(f.ruleId)));
  assert.match(CARDS.host.read, /web server/);
});

test("pinned sizes", () => {
  assert.equal(PAGE_READ_MAX, 262_133);
  assert.equal(WEB_FILES_MAX, 60_013);
});
