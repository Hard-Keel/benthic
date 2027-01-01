// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Printers, storage boxes and file servers as a way to documents. The file sharing answers were captured from Samba
// 4.19, the printer's from CUPS 2.4 and the rsync list from rsync 3.2.

import assert from "node:assert/strict";
import { createServer, type Server } from "node:net";
import { test } from "node:test";
import { ActivityLog } from "../src/map-activity.ts";
import { askNfs, askRsync, documentFindings, documentLinks, FIRMWARE_DAYS, firmwareDay, ippQuestion, opensToAnyone, readExports, readIpp, readQnap, readSmb1, readSmb2, realTalk, rpcBody, smb1Hello, smb2Hello, type DocumentLook } from "../src/map-documents.ts";
import { runNetwork, type NetIO } from "../src/map-network.ts";

const NOW = Date.parse("2027-01-01T12:00:00Z");
const hex = (s: string) => Buffer.from(s, "hex");
const SMB2_OPEN = hex("000000cafe534d424000000000000000000001000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004100010002030000766d000000000000000000000000");
const SMB2_SIGNED = hex("000000cafe534d424000000000000000000001000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004100030002030000766d000000000000000000000000");
const SMB1_YES = hex("0000009fff534d4272000000008853c8000000000000000000000000000000000000000011000003320001000441000000000100ce420000fdf3808031f110c9fe99dd010000005a00766d0000");
const SMB1_NO = hex("00000025ff534d4272000000008813c0000000000000000000000000000000000000000001ffff0000");

test("file sharing: which versions, and whether it insists on signing", () => {
  assert.deepEqual(readSmb2(SMB2_OPEN), { version: "3.0.2", mustSign: false });
  assert.deepEqual(readSmb2(SMB2_SIGNED), { version: "3.0.2", mustSign: true });
  assert.deepEqual([readSmb1(SMB1_YES), readSmb1(SMB1_NO), readSmb1(SMB2_OPEN), readSmb1(null)], [true, false, false, false]);
  assert.equal(readSmb2(Buffer.from("HTTP/1.1 400 Bad Request\r\n\r\n".padEnd(90))), null);
  // Only the first message is ever built: 0 and 0x72 are the numbers for "which versions do you speak".
  assert.equal(smb2Hello().readUInt16LE(4 + 12), 0);
  assert.equal(smb1Hello()[4 + 4], 0x72);
});

const word = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const str = (s: string) => { const b = Buffer.from(s); return Buffer.concat([word(b.length), b, Buffer.alloc((4 - (b.length % 4)) % 4)]); };
const answer = (xid: number, body: Buffer) => { const b = Buffer.concat([word(xid), word(1), word(0), word(0), word(0), word(0), body]); return Buffer.concat([word(0x80000000 | b.length), b]); };
const EXPORTS = Buffer.concat([word(1), str("/volume1/scans"), word(0), word(1), str("/volume1/hr"), word(1), str("10.0.0.0/24"), word(1), str("boss-pc"), word(0), word(1), str("/pub"), word(1), str("*"), word(0), word(0)]);

const listen = (s: Server) => new Promise<number>((ok) => s.listen(0, "127.0.0.1", () => ok((s.address() as any).port)));
test("NFS: the list of folders and who may open them, over two real connections", async () => {
  assert.deepEqual(readExports(EXPORTS), [{ path: "/volume1/scans", to: [] }, { path: "/volume1/hr", to: ["10.0.0.0/24", "boss-pc"] }, { path: "/pub", to: ["*"] }]);
  assert.deepEqual(readExports(EXPORTS.subarray(0, 40)), [{ path: "/volume1/scans", to: [] }], "cut short");
  const asked: number[][] = [];
  const mountd = createServer((c) => c.on("data", (d: Buffer) => { asked.push([d.readUInt32BE(16), d.readUInt32BE(20), d.readUInt32BE(24)]); c.write(answer(d.readUInt32BE(4), EXPORTS)); }));
  const port = await listen(mountd);
  const mapper = createServer((c) => c.on("data", (d: Buffer) => { asked.push([d.readUInt32BE(16), d.readUInt32BE(20), d.readUInt32BE(24)]); c.write(answer(d.readUInt32BE(4), word(port))); }));
  const at = await listen(mapper);
  assert.equal((await askNfs(realTalk, "127.0.0.1", at))?.length, 3);
  assert.deepEqual(asked, [[100000, 2, 3], [100005, 3, 5]], "where is the list, then the list. Nothing is mounted (that would be 1)");
  mountd.close();
  mapper.close();
  assert.equal(rpcBody(Buffer.from("nonsense")), null);
});

test("rsync: the folders it lists", async () => {
  const s = createServer((c) => { c.write("@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n"); c.on("data", () => c.end("Welcome to the backup box\nbackups        \tnightly backups\nphotos         \t\n@RSYNCD: EXIT\n")); });
  assert.deepEqual(await askRsync(realTalk, "127.0.0.1", await listen(s)), ["backups", "photos"]);
  s.close();
  const other = createServer((c) => c.end("220 mail ready\r\n"));
  assert.equal(await askRsync(realTalk, "127.0.0.1", await listen(other)), null);
  other.close();
});

const attr = (tag: number, name: string, value: string) => { const n = Buffer.from(name); const v = Buffer.from(value); const b = Buffer.alloc(5 + n.length + v.length); b[0] = tag; b.writeUInt16BE(n.length, 1); n.copy(b, 3); b.writeUInt16BE(v.length, 3 + n.length); v.copy(b, 5 + n.length); return b; };
const ipp = (...a: Buffer[]) => Buffer.concat([hex("0101000000000001"), Buffer.from([1]), attr(0x47, "attributes-charset", "utf-8"), Buffer.from([4]), ...a, Buffer.from([3])]);
test("printers: model and firmware from their own description", () => {
  const body = ipp(attr(0x41, "printer-make-and-model", "HP LaserJet MFP M430"), attr(0x41, "printer-firmware-string-version", "5.6.0.2\u0007_20230915"), attr(0x44, "uri-authentication-supported", "none"), attr(0x44, "", "basic"));
  const web = (h: string, b: Buffer) => Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\n${h}\r\n\r\n`), b]);
  const want = { model: "HP LaserJet MFP M430", firmware: "5.6.0.2_20230915", signIn: ["none", "basic"] };
  assert.deepEqual(readIpp(web("Content-Type: application/ipp", body)), want);
  assert.deepEqual(readIpp(Buffer.concat([Buffer.from("HTTP/1.1 100 Continue\r\n\r\n"), web("Transfer-Encoding: chunked", Buffer.concat([Buffer.from(`${body.length.toString(16)}\r\n`), body, Buffer.from("\r\n0\r\n\r\n")]))])), want);
  assert.equal(readIpp(Buffer.from("HTTP/1.1 401 Unauthorized\r\n\r\n")), null);
  assert.equal(readIpp(web("x: y", hex("0101040600000001"))), null, "no such printer");
  const q = ippQuestion("10.0.0.9", 631, "/ipp/print");
  assert.equal(q[q.indexOf("\r\n\r\n") + 4 + 3], 0x0b, "the question is 'describe yourself', never a job");
  assert.equal(firmwareDay("5.6.0.2_20230915", NOW), "2023-09-15");
  assert.equal(firmwareDay("20991231", NOW), null);
  assert.equal(firmwareDay("V12.34", NOW), null);
});

test("pages with documents: only links on the front page, never one that does something", () => {
  const html = `<a href="/hp/addressbook.htm">Address Book</a><a href='/scan?tab=1'><b>Scan to Network Folder</b></a><a href="/jobs/delete">Delete stored jobs</a><a href="/x?action=clear">Job Log</a><a href="https://example.com/address-book">Address book</a><a href="/status">Status</a><a href="/log.htm">Job&nbsp;Log</a>`;
  assert.deepEqual(documentLinks(html), [{ href: "/hp/addressbook.htm", words: "Address Book" }, { href: "/scan?tab=1", words: "Scan to Network Folder" }, { href: "/log.htm", words: "Job Log" }]);
  const page = "<h1>Address Book</h1>" + "<td>row</td>".repeat(40);
  assert.equal(opensToAnyone(200, page), true);
  assert.equal(opensToAnyone(200, page + '<input type="password" name="p">'), false);
  assert.equal(opensToAnyone(401, page), false);
  assert.equal(opensToAnyone(200, "<h1>Please sign in</h1>" + page), false);
});

test("QNAP: what it tells everyone", () => {
  const xml = '<?xml version="1.0"?><QDocRoot><model><modelName><![CDATA[TS-X64]]></modelName><displayModelName><![CDATA[TS-464]]></displayModelName></model><firmware><version><![CDATA[5.1.0]]></version><number><![CDATA[2444]]></number><build><![CDATA[20230629]]></build></firmware></QDocRoot>';
  assert.deepEqual(readQnap(xml), { model: "TS-464", firmware: "5.1.0", built: "2023-06-29" });
  assert.equal(readQnap("<html>not found</html>"), null);
});

const look = (o: Partial<DocumentLook>) => { const r = documentFindings({ ip: "10.0.0.9", kind: "storage", label: "storage", text: "", ...o }, NOW); return { ...r, ids: r.findings.map((f) => `${f.ruleId}:${f.severity}`).sort() }; };
test("what becomes a finding, and what is said instead", () => {
  assert.deepEqual(look({}).ids, []);
  assert.deepEqual(look({ smb: { smb1: true, version: "3.0", mustSign: false } }).ids, ["net-smb-unsigned:low", "net-smb1:high"]);
  assert.deepEqual(look({ kind: null, smb: { smb1: false, version: "3.0", mustSign: false } }).ids, [], "an ordinary computer");
  assert.match(look({ smb: { smb1: false, version: "3.0", mustSign: true } }).skipped[0].reason, /^not checked: whether its shared folders let in guests/);
  assert.deepEqual(look({ nfs: [{ path: "/a", to: [] }, { path: "/b", to: ["10.0.0.5"] }] }).ids, ["net-nfs-everyone:high"]);
  assert.match(look({ nfs: [{ path: "/a", to: [] }, { path: "/b", to: ["10.0.0.5"] }] }).findings[0].target, /: \/a$/);
  assert.deepEqual(look({ nfs: [{ path: "/b", to: ["10.0.0.5"] }], rsync: ["backups"] }).ids, ["net-rsync-list:medium"]);
  assert.deepEqual(look({ kind: "printer", pages: ["Address Book"] }).ids, ["net-documents-page:high"]);
  assert.deepEqual(look({ kind: "printer", fromInternet: [9100] }).ids, ["net-documents-internet:critical"]);
  assert.deepEqual(look({ kind: "camera", fromInternet: [80] }).ids, [], "the router's own finding covers other devices");
  assert.deepEqual(look({ text: "D-Link ShareCenter DNS-320L" }).ids, ["net-abandoned-storage:critical"]);
  assert.match(look({ text: "Synology DiskStation" }).skipped[0].reason, /DSM 7\.2\.2-72806-1/);
  assert.equal(FIRMWARE_DAYS, 547);
  assert.deepEqual(look({ qnap: { model: "TS-464", firmware: "5.1.0", built: "2023-06-29" } }).ids, ["net-old-firmware:high"]);
  assert.match(look({ qnap: { model: "TS-464", firmware: "5.1.0", built: "2023-06-29" } }).findings[0].title, /is 3 years old \(beta feature\)$/);
  assert.deepEqual(look({ qnap: { model: "TS-464", firmware: "5.2.8", built: "2026-11-02" } }).ids, []);
  assert.deepEqual(look({ kind: "printer", printer: { model: "HP", firmware: "20240101" } }).ids, ["net-old-firmware:medium"]);
});

test("a whole office: each device is asked only about what it has open, and the log says what", async () => {
  const open: Record<string, number[]> = { "192.168.1.1": [80], "192.168.1.20": [80, 631, 9100], "192.168.1.30": [80, 111, 445, 873] };
  const talked: string[] = [];
  const paged: string[] = [];
  const io: NetIO = {
    interfaces: () => [{ address: "192.168.1.50", cidr: "192.168.1.50/24" }],
    probe: async (h, p) => (!open[h] ? "timeout" : open[h].includes(p) ? "open" : "closed"),
    http: async (h) => ({ status: 200, title: { "192.168.1.1": "TP-Link Router", "192.168.1.20": "HP LaserJet", "192.168.1.30": "QNAP Turbo NAS" }[h], body: '<a href="/ab.htm">Address Book</a>' }),
    cert: async () => null,
    upnp: async () => ({ host: "192.168.1.1", mappings: [{ externalPort: 8080, internalClient: "192.168.1.30", internalPort: 80, protocol: "TCP", description: "nas", enabled: true }] }),
    sleep: async () => {},
    talk: async (h, p) => { talked.push(`${h}:${p}`); return p === 445 ? SMB2_OPEN : null; },
    page: async (h, _p, _t, path) => { paged.push(`${h}${path}`); return { status: 200, body: path.includes("authLogin") ? "<modelName>TS-464</modelName><version>5.1.0</version><build>20230629</build>" : "row ".repeat(100) }; },
  };
  const log = new ActivityLog();
  const r = await runNetwork({ ranges: ["192.168.1.0/24"] }, log, { io, gapMs: 0 });
  const ids = (ip: string) => r.findings.filter((f) => f.target.startsWith(ip)).map((f) => f.ruleId).filter((i) => /smb|nfs|rsync|document|firmware/.test(i)).sort();
  assert.deepEqual(ids("192.168.1.20"), ["net-documents-page"]);
  assert.deepEqual(ids("192.168.1.30"), ["net-documents-internet", "net-documents-page", "net-old-firmware", "net-smb-unsigned"]);
  assert.deepEqual([...new Set(talked)].sort(), ["192.168.1.20:631", "192.168.1.30:111", "192.168.1.30:445", "192.168.1.30:873"]);
  assert.ok(!paged.some((p) => p.startsWith("192.168.1.1/")), "a router's pages aren't followed");
  assert.ok(log.entries.some((l) => /opened "Address Book", linked from its front page/.test(l)));
  assert.equal(r.coverage![0].state, "part");
});
