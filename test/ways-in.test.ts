// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Ways into a machine: SSH and Remote Desktop sign-in, administrators, open ports and firewalls, backups.

import assert from "node:assert/strict";
import { test } from "node:test";
import { ActivityLog } from "../src/map-activity.ts";
import type { HostIO } from "../src/map-host.ts";
import { emptyResult } from "../src/map-types.ts";
import { checkWaysIn, firewallSays, lastSignIns, readListeners, readPasswd, readSudoers, sshdSettings, UNUSED_DAYS, windowsWaysIn } from "../src/map-ways-in.ts";

const NOW = Date.parse("2027-01-01T12:00:00Z");
const DAY = 86_400_000;
const SSHD = "/etc/ssh/sshd_config";

interface Made { files?: Record<string, string | Buffer>; dirs?: Record<string, { mode: number; uid: number }>; links?: Record<string, string>; run?: Record<string, string>; root?: boolean }
function machine(m: Made): HostIO {
  const files: Record<string, string | Buffer> = { "/proc/net/tcp": `  sl\n${m.files?.[SSHD] === undefined ? "" : "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1\n"}`, "/etc/shadow": "root:*:20000::::::\n", ...m.files };
  if (m.root === false) delete files["/etc/shadow"];
  const all = [...Object.keys(files), ...Object.keys(m.links ?? {})];
  return {
    platform: "linux", home: "/root",
    run: (c, a) => m.run?.[[c, ...a].join(" ")] ?? null,
    read: (p) => (files[p] === undefined ? null : files[p].toString()),
    list: (d) => { const l = [...new Set(all.filter((f) => f.startsWith(d === "/" ? "/" : `${d}/`)).map((f) => f.slice(d === "/" ? 1 : d.length + 1).split("/")[0]))]; return l.length ? l : null; },
    stat: (p) => (files[p] !== undefined ? { dir: false, file: true, size: files[p].length, born: 0, mode: 0o644, uid: 0 } : all.some((f) => f.startsWith(`${p}/`)) ? { dir: true, file: false, size: 0, born: 0, mode: 0o700, uid: 0, ...m.dirs?.[p] } : null),
    head: (p, n, from = 0) => (files[p] === undefined ? null : Buffer.from(files[p]).subarray(from, from + n)),
    link: (p) => m.links?.[p] ?? null,
  };
}
function look(m: Made) {
  const res = emptyResult("host");
  checkWaysIn(machine(m), new ActivityLog(), res, NOW);
  return { ...res, ids: res.findings.map((f) => `${f.ruleId}:${f.severity}`).sort() };
}

// ---------- SSH ----------

test("SSH settings are read as the server reads them: first value wins, includes in place, Match apart", () => {
  const io = machine({ files: { [SSHD]: "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes # note\nPermitRootLogin=no\nMatch User backup\n  PasswordAuthentication yes\n", "/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication no\n", "/etc/ssh/sshd_config.d/notes.txt": "PermitRootLogin yes\n" } });
  const s = sshdSettings(io, SSHD);
  assert.deepEqual([s.set.get("passwordauthentication"), s.set.get("permitrootlogin")], ["no", "no"]);
  assert.deepEqual(s.match.map(([w, m]) => [w, m.get("passwordauthentication")]), [["User backup", "yes"]]);
});

test("SSH: what is reported, from nothing to everything", () => {
  const at = (t: string, more: Made = {}) => look({ ...more, files: { [SSHD]: t, ...more.files } }).ids.filter((i) => i.startsWith("ssh"));
  assert.deepEqual(at("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"), []);
  assert.deepEqual(at(""), ["ssh-password-only:medium"], "passwords are on unless someone turned them off");
  assert.deepEqual(at("PermitRootLogin yes\n"), ["ssh-root-password:high"]);
  assert.deepEqual(at("PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"), [], "root with a key only");
  assert.deepEqual(at("PermitEmptyPasswords yes\n"), ["ssh-empty-passwords:critical", "ssh-password-only:medium"]);
  assert.deepEqual(at("PasswordAuthentication no\nUsePAM yes\n"), ["ssh-password-only:medium"], "PAM still asks for the password");
  assert.deepEqual(at("PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User old\nPasswordAuthentication yes\n"), ["ssh-password-match:low"]);
  assert.deepEqual(at("AuthenticationMethods publickey,password\n"), [], "a key and a password are two steps");
  assert.deepEqual(at("AuthenticationMethods publickey,password password\n"), ["ssh-password-only:medium"], "either list will do, and one is a password alone");
  assert.deepEqual(at("UsePAM yes\n", { files: { "/etc/pam.d/sshd": "auth required pam_google_authenticator.so\n" } }), []);
  assert.deepEqual(at("UsePAM yes\n", { files: { "/etc/pam.d/sshd": "#auth required pam_duo.so\nauth optional pam_u2f.so\n" } }), ["ssh-password-only:medium"]);
  assert.deepEqual(look({}).ids, [], "no SSH server, nothing to say");
  const off = look({ files: { [SSHD]: "PermitRootLogin yes\n", "/proc/net/tcp": "  sl\n" } });
  assert.deepEqual([off.ids, off.skipped.length], [[], 1], "installed but not running is no way in");
});

test("SSH: the server's own answer comes before the files", () => {
  const r = look({ files: { [SSHD]: "PasswordAuthentication yes\n", "/usr/sbin/sshd": "x" }, run: { "/usr/sbin/sshd -T": "port 22\npermitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\n" } });
  assert.deepEqual(r.ids, []);
  assert.deepEqual(r.coverage!.find((c) => /SSH/.test(c.check)), { check: "How people sign in over SSH", state: "done" });
  const no = look({ files: { [SSHD]: "", "/usr/sbin/sshd": "x" }, run: { "/usr/sbin/sshd -T": "sshd: no hostkeys available -- exiting.\n" } });
  assert.equal(no.coverage!.find((c) => /SSH/.test(c.check))!.state, "part");
});

// ---------- administrators ----------

const PASSWD = "root:x:0:0::/root:/bin/bash\nalex:x:1000:1000::/home/alex:/bin/bash\nsam:x:1001:1001::/home/sam:/bin/bash\nsvc:x:1002:1002::/home/svc:/usr/sbin/nologin\n";
const since = (n: number) => Math.floor((NOW - n * DAY) / DAY);
function lastlog(at: Record<number, number>): Buffer {
  const b = Buffer.alloc(292 * 1003);
  for (const [uid, ms] of Object.entries(at)) b.writeInt32LE(Math.floor(ms / 1000), Number(uid) * 292);
  return b;
}

test("sudo rules: who is an administrator", () => {
  assert.deepEqual(readSudoers(["Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo   ALL=(ALL:ALL) ALL\nUser_Alias OPS = alex, sam\nOPS ALL=(ALL) NOPASSWD: ALL\nbackup ALL=(root) NOPASSWD: /usr/bin/rsync\n# bob ALL=(ALL) ALL\n@includedir /etc/sudoers.d\ncloud ALL=(ALL) NOPASSWD:ALL\n"]),
    [{ who: "root", asks: true }, { who: "%sudo", asks: true }, { who: "alex", asks: false }, { who: "sam", asks: false }, { who: "cloud", asks: false }]);
});

test("old administrators: unused, never used, locked, and the ones in use", () => {
  const files = (o: { shadow?: string; log?: Record<number, number>; group?: string }) => ({
    "/etc/passwd": PASSWD, "/etc/group": o.group ?? "sudo:x:27:alex,sam,svc\n", "/etc/sudoers": "%sudo ALL=(ALL:ALL) ALL\n",
    "/etc/shadow": o.shadow ?? `root:*:1::::::\nalex:$y$x:${since(900)}::::::\nsam:$y$x:${since(900)}::::::\n`, "/var/log/lastlog": lastlog(o.log ?? { 1000: NOW - 2 * DAY, 1001: NOW - 400 * DAY }),
  });
  const r = look({ files: files({}) });
  assert.deepEqual(r.ids, ["admin-unused:medium"]);
  assert.equal(r.findings[0].target, "sam: last signed in 2025-11-27");
  assert.equal(UNUSED_DAYS, 181);
  assert.deepEqual(look({ files: files({ log: { 1000: NOW, 1001: NOW - 180 * DAY } }) }).ids, []);
  assert.match(look({ files: files({ log: { 1000: NOW } }) }).findings[0].target, /^sam: never signed in, password set 20/);
  assert.deepEqual(look({ files: files({ shadow: `root:*:1::::::\nalex:$y$x:${since(1)}::::::\nsam:!$y$x:${since(900)}::::::\n` }) }).ids, [], "locked, and no key: nobody can sign in with it");
  assert.deepEqual(look({ files: { ...files({ shadow: `root:*:1::::::\nalex:$y$x:${since(1)}::::::\nsam:!:${since(900)}::::::\n` }), "/home/sam/.ssh/authorized_keys": "ssh-ed25519 AAAA sam\n" } }).ids, ["admin-unused:medium"], "locked, but a key still opens it");
});

test("administrators: second roots, blank passwords, groups that amount to root", () => {
  const at = (files: Record<string, string>) => look({ files: { "/etc/sudoers": "", ...files } });
  assert.deepEqual(at({ "/etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n" }).ids, ["admin-second-root:critical"]);
  assert.deepEqual(at({ "/etc/passwd": PASSWD, "/etc/shadow": "root:*:1::::::\nalex::1::::::\nsvc::1::::::\n" }).ids, ["account-no-password:high"]);
  const r = at({ "/etc/passwd": PASSWD, "/etc/group": "docker:x:9:alex\n" });
  assert.deepEqual(r.ids, ["admin-by-group:medium"]);
  assert.match(r.findings[0].fix, /gpasswd -d alex docker$/);
  assert.deepEqual(at({ "/etc/passwd": PASSWD, "/etc/sudoers": "ALL ALL=(ALL) NOPASSWD: ALL\n" }).ids, ["admin-everyone:critical"]);
});

test("without root, the report says what it couldn't read", () => {
  const r = look({ root: false, files: { "/etc/passwd": PASSWD, "/etc/group": "sudo:x:27:alex\n" } });
  assert.match(r.coverage!.find((c) => c.check === "Administrator accounts")!.why!, /the sudo settings need root; whether accounts are locked needs root/);
  assert.match(r.coverage!.find((c) => c.check === "Open ports and firewall")!.why!, /firewall's rules need root/);
});

test("last sign-ins from the newer record", () => {
  const io = machine({ run: { "lastlog2 ": "", lastlog2: "Username                  Port     From                                       Latest\nalex                      pts/0    10.0.0.4                                  Thu Dec 31 09:15:00 +0000 2026\nsam                                                                          **Never logged in**\n" } });
  const l = lastSignIns(io, readPasswd(PASSWD))!;
  assert.equal(new Date(l.get("alex")!).toISOString().slice(0, 10), "2026-12-31");
  assert.equal(l.get("sam"), null);
});

// ---------- ports and firewall ----------

const TCP = (...p: [hex: string, port: number, inode: number][]) => "  sl  local_address rem_address   st\n" + p.map(([h, n, i], k) => `   ${k}: ${h}:${n.toString(16).toUpperCase().padStart(4, "0")} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 ${i} 1 0000000000000000 100 0 0 10 0`).join("\n") + "\n";
test("an account with a high number is found in the sign-in record too, and an idle firewall counts as none", () => {
  const record = Buffer.alloc(30_034 * 292 + 292);
  record.writeInt32LE(Date.parse("2025-03-02T09:00:00Z") / 1000, 30_034 * 292);
  const files = { "/etc/passwd": "root:x:0:0::/root:/bin/bash\nold:x:30034:30034::/home/old:/bin/bash\n", "/etc/shadow": "root:*:20000::::::\nold:$y$x:20000::::::\n", "/etc/group": "sudo:x:27:old\n", "/etc/sudoers": "%sudo ALL=(ALL:ALL) ALL\n", "/var/log/lastlog": record, "/proc/net/tcp": "  sl\n   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1\n" };
  const nft = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n";
  const r = look({ files, run: { "nft list ruleset": nft } });
  assert.deepEqual(r.ids, ["admin-unused:medium", "firewall-none:medium"]);
  assert.match(r.findings.find((f) => f.ruleId === "admin-unused")!.target, /last signed in 2025-03-02/);
  assert.equal(r.findings.find((f) => f.ruleId === "firewall-none")!.title, "This machine's firewall lets everything in");
});

test("what listens, and where", () => {
  const l = readListeners(TCP(["0100007F", 5432, 1], ["00000000", 22, 2], ["0A00000A", 6379, 3]), false);
  assert.deepEqual(l.map((x) => [x.address, x.port, x.wide]), [["127.0.0.1", 5432, false], ["0.0.0.0", 22, true], ["10.0.0.10", 6379, true]]);
  const six = readListeners(TCP(["00000000000000000000000000000000", 22, 1], ["00000000000000000000000001000000", 6379, 2], ["0000000000000000FFFF00000100007F", 25, 3]), true);
  assert.deepEqual(six.map((x) => [x.address, x.wide]), [["::", true], ["::1", false], ["127.0.0.1", false]]);
});

// Cut from what ufw 0.36.2 really sets, after: allow 22/tcp; allow from 10.0.0.0/8 to any port 5432; allow 8000:8100/tcp.
const UFW_NFT = `# Warning: table ip filter is managed by iptables-nft, do not touch!
table ip filter {
	chain ufw-before-input {
		iifname "lo" counter packets 0 bytes 0 accept
		ct state related,established counter packets 0 bytes 0 accept
		ip protocol icmp icmp type echo-request counter packets 0 bytes 0 accept
		udp sport 67 udp dport 68 counter packets 0 bytes 0 accept
		counter packets 0 bytes 0 jump ufw-user-input
	}
	chain INPUT {
		type filter hook input priority filter; policy drop;
		counter packets 0 bytes 0 jump ufw-before-input
	}
	chain OUTPUT {
		type filter hook output priority filter; policy accept;
		counter packets 0 bytes 0 accept
	}
	chain ufw-user-input {
		tcp dport 22 counter packets 0 bytes 0 accept
		ip saddr 10.0.0.0/8 tcp dport 5432 counter packets 0 bytes 0 accept
		ip protocol tcp tcp dport 8000-8100 counter packets 0 bytes 0 accept
	}
}
`;
const UFW_IPT = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -j ufw-before-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -s 10.0.0.0/8 -p tcp -m tcp --dport 5432 -j ACCEPT
-A ufw-user-input -p tcp -m multiport --dports 8000:8100 -j ACCEPT
COMMIT
`;
const FIREWALLD = `table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state { established, related } accept
		iifname "lo" accept
		ct state invalid drop
		jump filter_INPUT_ZONES
		reject with icmpx admin-prohibited
	}
	chain filter_IN_public_allow {
		tcp dport 22 accept
		tcp dport { 80, 443 } accept
		ip saddr 192.168.1.0/24 tcp dport 3306 accept
	}
}
`;
test("what the firewall does with a port", () => {
  for (const [name, rules] of [["nft", UFW_NFT], ["iptables", UFW_IPT]] as const) {
    assert.deepEqual([22, 5432, 6379, 8001, 68].map((p) => firewallSays(rules, p)), ["open", "limited", "closed", "open", "closed"], name);
  }
  assert.deepEqual([22, 443, 3306, 6379].map((p) => firewallSays(FIREWALLD, p)), ["open", "open", "limited", "closed"]);
  assert.equal(firewallSays("table ip nat {\n\tchain POSTROUTING {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t}\n}\n", 6379), "open", "rules that filter nothing");
});

test("open services: by what the firewall lets through, and Docker goes around it", () => {
  const files = { "/proc/net/tcp": TCP(["00000000", 6379, 11], ["00000000", 5432, 12], ["0100007F", 27017, 13]), "/proc/7/comm": "redis-server\n" };
  const links = { "/proc/7/fd/4": "socket:[11]" };
  assert.deepEqual(look({ files, links }).ids, ["firewall-none:medium", "service-open-no-password:high", "service-open:medium"]);
  const r = look({ files, links, run: { "nft list ruleset": UFW_NFT } });
  assert.deepEqual(r.ids, ["service-open:low"]);
  assert.match(r.findings[0].title, /^PostgreSQL can be reached by some other machines$/);
  const d = look({ files: { ...files, "/proc/7/comm": "docker-proxy\n" }, links, run: { "nft list ruleset": UFW_NFT } });
  assert.deepEqual(d.ids, ["service-open-no-password:high", "service-open:low"]);
  assert.match(d.findings.find((f) => f.severity === "high")!.fix, /Docker lets visitors past the firewall's incoming rules\. Publish it as 127\.0\.0\.1:6379/);
});

// ---------- backups ----------

test("backups a break-in here would reach", () => {
  const mounts = (o: string) => `nas:/volume1/backup /mnt/nas nfs4 ${o},relatime 0 0\n/dev/sda1 / ext4 rw 0 0\n`;
  const nas = { "/mnt/nas/db.sql.gz": "x" };
  assert.deepEqual(look({ files: { "/proc/mounts": mounts("rw"), ...nas } }).ids, ["backup-mounted-writable:medium"]);
  assert.deepEqual(look({ files: { "/proc/mounts": mounts("ro"), ...nas } }).ids, []);
  const local = { "/etc/passwd": "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n", "/etc/sudoers": "", "/srv/backups/site.tar.gz": "x", "/var/backups/dpkg.status.0": "x" };
  const at = (mode: number, uid = 0) => look({ files: local, dirs: { "/srv/backups": { mode, uid }, "/var/backups": { mode: 0o755, uid: 0 } } }).ids;
  assert.deepEqual(at(0o700).filter((i) => !/readable/.test(i)), []);
  assert.deepEqual(at(0o777), ["backup-folder-readable:low", "backup-folder-writable:high"]);
  assert.deepEqual(at(0o750, 33).includes("backup-folder-writable:high"), true);
  assert.deepEqual(at(0o1777).includes("backup-folder-writable:high"), false, "others can't delete what isn't theirs there");
});

// ---------- Windows ----------

const WIN = { rdp: false, nla: 1, port: 3389, rules: [], fw: ["Domain", "Private", "Public"].map((n) => ({ n, on: true, in: "Block" })), nets: ["Private"], admins: [], users: [], lock: 10, smb1: false, sign: true, shares: [], listen: [], duo: false, dc: false, elevated: true };
const win = (o: object) => windowsWaysIn(JSON.stringify({ ...WIN, ...o }), NOW)!.findings.map((f) => `${f.ruleId}:${f.severity}`).sort();
test("Windows: a tidy server has nothing to report, and each weakness is its own finding", () => {
  assert.deepEqual(win({}), []);
  assert.deepEqual(win({ rdp: true, rules: [{ p: "Any", a: ["10.0.0.0/8"] }] }), ["rdp-password-only:medium"]);
  assert.deepEqual(win({ rdp: true, rules: [{ p: "Any", a: ["Any"] }] }), ["rdp-password-only:high"]);
  assert.deepEqual(win({ rdp: true, duo: true, rules: [{ p: "Any", a: "Any" }] }), []);
  assert.deepEqual(win({ rdp: true, nla: 0, lock: 0, duo: true }), ["no-lockout:medium", "rdp-no-nla:high"]);
  assert.deepEqual(win({ fw: [{ n: "Public", on: false }] }), ["firewall-off:high"]);
  assert.deepEqual(win({ smb1: true, sign: false, shares: [{ n: "data", p: "D:\\data", a: [{ w: "CONTOSO\\Staff", r: "Full" }] }] }), ["smb-unsigned:medium", "smb1-on:high"]);
  assert.deepEqual(win({ shares: [{ n: "Backups", p: "D:\\Backups", a: { w: "Everyone", r: "Full" } }, { n: "scan", p: "D:\\scan", a: [{ w: "Everyone", r: "Change" }] }, { n: "pub", p: "D:\\pub", a: [{ w: "Everyone", r: "Read" }] }] }), ["backup-folder-writable:high", "share-everyone-writes:low"]);
  assert.deepEqual(win({ listen: [{ p: 1433, n: "sqlservr" }, { p: 445, n: "System" }, { p: 49664, n: "lsass" }] }), ["service-open:low"]);
  assert.equal(windowsWaysIn("", NOW), null);
  assert.equal(windowsWaysIn("{}", NOW), null);
});

test("Windows administrators: unused, blank, and a whole domain", () => {
  const u = (n: string, o: object) => ({ n, s: `S-1-5-21-1-2-3-${n.length + 1000}`, on: true, last: "2026-12-30", set: "2026-01-01", need: true, ...o });
  const m = (n: string, c = "User") => ({ n: `SRV\\${n}`, s: `S-1-5-21-1-2-3-${n.length + 1000}`, c, l: true });
  assert.deepEqual(win({ admins: [m("alex")], users: [u("alex", {})] }), []);
  assert.deepEqual(win({ admins: [m("oldadmin")], users: [u("oldadmin", { last: "2024-02-01" })] }), ["admin-unused:medium"]);
  assert.deepEqual(win({ admins: [m("oldadmin")], users: [u("oldadmin", { last: "2024-02-01", on: false })] }), []);
  assert.deepEqual(win({ admins: [m("x")], users: [u("x", { need: false })] }), ["account-no-password:high"]);
  assert.deepEqual(win({ admins: [{ n: "CONTOSO\\Domain Users", s: "S-1", c: "Group" }] }), ["admin-domain-users:critical"]);
  assert.deepEqual(win({ users: [{ n: "Guest", s: "S-1-5-21-1-2-3-501", on: true }] }), ["guest-on:high"]);
});
