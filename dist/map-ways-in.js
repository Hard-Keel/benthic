// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Ways into this machine: how people sign in, who is an administrator, what listens and whether a firewall stands in
// front of it, and whether a break-in here would reach the backups. Reads settings, account files and permissions.
// It never tries a password, signs in, opens a port or writes a file to see whether it could.
import { allowedKeys } from "./key-ids.js";
export const SIGN_IN = "Risky sign-in setting";
export const ADMINS = "Administrator account to check";
export const OPEN_SERVICE = "Service open to the network";
export const NO_FIREWALL = "Firewall off";
export const BACKUPS = "Backups within reach";
/** An administrator account counts as unused after this many days without a sign-in. */
export const UNUSED_DAYS = 181;
const DAY = 86_400_000;
const base = { area: "host", primitive: "setting", risk: "exposed", internetFacing: false, audit: true };
const some = (l, max = 4) => (l.length <= max ? l.join(", ") : `${l.slice(0, max).join(", ")} and ${l.length - max} more`);
const many = (n, one, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;
function cover(res, check, state, why, blind = []) {
    const unseen = blind.filter((x) => Boolean(x));
    (res.coverage ??= []).push({ check, state, ...(why ? { why } : {}), ...(unseen.length ? { blind: unseen } : {}) });
}
// ---------- SSH sign-in ----------
/** Settings as sshd reads them: the first value wins, Include files in place, Match blocks apart. */
export function sshdSettings(io, path, seen = 0) {
    const set = new Map();
    const match = [];
    let into = set;
    for (const raw of (io.read(path) ?? "").split(/\r?\n/)) {
        const m = /^\s*([A-Za-z]+)(?:\s+|\s*=\s*)(.+?)\s*$/.exec(raw.replace(/\s+#.*$/, ""));
        if (!m)
            continue;
        const key = m[1].toLowerCase();
        const value = m[2].replace(/^"(.*)"$/, "$1");
        if (key === "match") {
            into = new Map();
            match.push([value, into]);
            continue;
        }
        if (key === "include" && seen < 4) {
            const dir = path.slice(0, path.lastIndexOf("/"));
            for (const pattern of value.split(/\s+/)) {
                const full = pattern.startsWith("/") || /^[A-Za-z]:/.test(pattern) ? pattern : `${dir}/${pattern}`;
                const folder = full.slice(0, full.lastIndexOf("/"));
                const name = full.slice(full.lastIndexOf("/") + 1);
                const re = new RegExp(`^${name.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
                const files = /[*?]/.test(name) ? (io.list(folder) ?? []).filter((n) => re.test(n)).sort().map((n) => `${folder}/${n}`) : [full];
                for (const f of files) {
                    const inner = sshdSettings(io, f, seen + 1);
                    for (const [k, v] of inner.set)
                        if (!into.has(k))
                            into.set(k, v);
                    match.push(...inner.match);
                }
            }
            continue;
        }
        if (!into.has(key))
            into.set(key, value);
    }
    return { set, match };
}
const SECOND_STEP_PAM = /^\s*auth\s+(?!optional\b).*\bpam_(?:google_authenticator|duo|u2f|oath|yubico|radius_auth|privacyidea|rsa|securid|twilio|authy|ga)\w*\.so/m;
function checkSsh(io, log, res, listening) {
    const win = io.platform === "win32";
    const path = win ? "C:/ProgramData/ssh/sshd_config" : "/etc/ssh/sshd_config";
    const exe = win ? "C:/Windows/System32/OpenSSH/sshd.exe" : ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/usr/bin/sshd"].find((p) => io.stat?.(p)?.file);
    if (io.read(path) === null && !(exe && io.stat?.(exe)?.file))
        return null; // no SSH server here
    const file = sshdSettings(io, path);
    // What the server really does, every default included. It needs root, because sshd reads its host keys first.
    const live = exe ? io.run(exe, ["-T"]) : null;
    const real = /^permitrootlogin \S/m.test(live ?? "") ? new Map((live ?? "").split(/\r?\n/).map((l) => { const i = l.indexOf(" "); return [l.slice(0, i).toLowerCase(), l.slice(i + 1).trim()]; })) : null;
    const port = Number(real?.get("port") ?? file.set.get("port") ?? 22) || 22;
    // Windows Server 2025 comes with an SSH server that is switched off. Its settings are no way in until it runs.
    const off_ = listening !== null && !listening.some((l) => l.port === port);
    log.record("host", real ? "sshd -T" : path, "read how people sign in over SSH");
    res.checked.push(`${path} (sign-in)`);
    if (off_) {
        res.skipped.push({ target: path, reason: `an SSH server is installed, but it isn't running${win ? " or answers only this machine" : ""}, so its sign-in settings weren't counted` });
        cover(res, "How people sign in over SSH", "done", "the SSH server isn't running");
        return (k, fallback) => real?.get(k) ?? file.set.get(k) ?? fallback;
    }
    const get = (k, fallback) => (real?.get(k) ?? file.set.get(k) ?? fallback).toLowerCase();
    const keyboard = get("kbdinteractiveauthentication", file.set.get("challengeresponseauthentication") ?? "yes");
    const usesPam = get("usepam", "no") === "yes";
    const password = get("passwordauthentication", "yes") === "yes" || (keyboard === "yes" && usesPam);
    const root = get("permitrootlogin", win ? "no" : "prohibit-password");
    const empty = get("permitemptypasswords", "no") === "yes";
    const methods = get("authenticationmethods", "any");
    const pam = win ? "" : `${io.read("/etc/pam.d/sshd") ?? ""}\n${io.read("/etc/pam.d/common-auth") ?? io.read("/etc/pam.d/password-auth") ?? ""}`;
    const second = (methods !== "any" && methods !== "" && methods.split(/\s+/).every((m) => m.includes(","))) || (usesPam && keyboard === "yes" && SECOND_STEP_PAM.test(pam));
    const at = { ...base, algorithm: SIGN_IN, target: path };
    const restart = "Then check it with sshd -t, keep one session open, and reload the SSH service.";
    const off = `put a file in ${path}.d with PasswordAuthentication no and KbdInteractiveAuthentication no`;
    if (password && empty)
        res.findings.push({ ...at, ruleId: "ssh-empty-passwords", severity: "critical", title: "The SSH server lets in accounts that have no password", fix: `Set PermitEmptyPasswords no in ${path}. ${restart}` });
    if (password && root === "yes")
        res.findings.push({ ...at, ruleId: "ssh-root-password", severity: "high", title: `The SSH server lets root sign in with ${second ? "a password" : "only a password"}`, fix: `Set PermitRootLogin no (or prohibit-password if something signs in as root with a key) in ${path}. Programs guess root's password on every server they find. ${restart}` });
    else if (password && !second) {
        const wide = listening?.some((l) => l.program === "sshd" && l.wide) ?? null;
        res.findings.push({ ...at, ruleId: "ssh-password-only", severity: "medium", title: "People can sign in over SSH with only a password, with no second step", fix: `Move everyone to keys, then ${win ? "set PasswordAuthentication no there" : off}. Or keep passwords and add a second step${win ? "" : ", such as pam_u2f or an authenticator app"}. ${wide === false ? "The server listens only on some addresses, which helps. " : ""}${restart}` });
    }
    for (const [who, s] of file.match) {
        if (s.get("passwordauthentication")?.toLowerCase() === "yes" && !password)
            res.findings.push({ ...at, ruleId: "ssh-password-match", severity: "low", title: `SSH passwords are off, except for ${who}`, fix: `Remove that Match block from ${path} if nobody needs it any more. ${restart}` });
    }
    if (second)
        res.skipped.push({ target: "SSH second step", reason: "settings ask for one. Whether every account has enrolled can't be seen from here" });
    cover(res, "How people sign in over SSH", real || win ? "done" : "part", real || win ? undefined : "read from the settings files. As root, Benthic asks the server itself");
    return (k, fallback) => real?.get(k) ?? file.set.get(k) ?? fallback; // paths keep their capitals
}
export const readPasswd = (t) => t.split(/\r?\n/).flatMap((l) => {
    const p = l.split(":");
    return p.length >= 7 && /^\d+$/.test(p[2]) ? [{ name: p[0], uid: Number(p[2]), shell: p[6], home: p[5] }] : [];
});
/** Who sudo makes an administrator: names, groups (with %), and whether it asks for a password. Aliases are followed one step. */
export function readSudoers(texts) {
    const lines = texts.join("\n").replace(/\\\r?\n/g, " ").split(/\r?\n/).map((l) => l.replace(/(^|\s)#(?!\d|include).*$/, "").trim()).filter(Boolean);
    const alias = new Map();
    for (const l of lines) {
        const m = /^User_Alias\s+([A-Z]\w*)\s*=\s*(.+)$/.exec(l);
        if (m)
            alias.set(m[1], m[2].split(/\s*,\s*/));
    }
    return lines.flatMap((l) => {
        const m = /^(?!Defaults|\w+_Alias|[#@]include)(\S+(?:\s*,\s*\S+)*)\s+\S+\s*=\s*(?:\(([^)]*)\)\s*)?((?:[A-Z]+:\s*)*)(.+)$/.exec(l);
        if (!m || !/(^|,\s*)ALL\s*($|,)/.test(m[4]))
            return []; // only some commands: not an administrator
        return m[1].split(/\s*,\s*/).flatMap((w) => alias.get(w) ?? [w]).map((who) => ({ who, asks: !/NOPASSWD:/.test(m[3]) }));
    });
}
const CAN_SIGN_IN = (shell) => !/(?:nologin|false|sync|halt|shutdown)$/.test(shell);
/** Each account's last sign-in from /var/log/lastlog (292 bytes an account), or null where there is no such record. */
export function lastSignIns(io, accounts) {
    const out = new Map();
    const s = io.stat?.("/var/log/lastlog");
    if (s?.file && s.size >= 292) {
        for (const a of accounts) {
            // One record an account, at its number. The file is as long as the highest number that ever signed in.
            const at = a.uid * 292;
            const b = at + 4 <= s.size ? io.head?.("/var/log/lastlog", 4, at) : undefined;
            if (b === null)
                return null;
            const t = b && b.length >= 4 ? b.readInt32LE(0) : 0;
            out.set(a.name, t > 0 ? t * 1000 : null);
        }
        return out;
    }
    const t = io.run("lastlog2", []);
    if (!t || !/^Username/m.test(t))
        return null;
    for (const l of t.split(/\r?\n/).slice(1)) {
        const name = /^(\S+)/.exec(l)?.[1];
        if (!name)
            continue;
        const d = /((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w{3}\s+\d+\s+[\d:]+(?:\s+[+-]\d{4})?\s+\d{4})\s*$/.exec(l)?.[1];
        out.set(name, d ? Date.parse(d.replace(/\s+([+-]\d{4})\s+(\d{4})$/, " $2 $1")) || null : null);
    }
    return out;
}
function checkAdmins(io, log, res, now) {
    const accounts = readPasswd(io.read("/etc/passwd") ?? "");
    if (!accounts.length) {
        cover(res, "Administrator accounts", "no", "the list of accounts couldn't be read");
        return;
    }
    log.record("host", "/etc/passwd, /etc/group, sudo settings", "read who is an administrator and when they last signed in");
    const at = { ...base, algorithm: ADMINS };
    const twins = accounts.filter((a) => a.uid === 0 && a.name !== "root");
    if (twins.length)
        res.findings.push({ ...at, ruleId: "admin-second-root", severity: "critical", target: some(twins.map((a) => a.name)), title: `${twins.length === 1 ? "An account" : `${twins.length} accounts`} besides root ${twins.length === 1 ? "has" : "have"} all of root's rights`, fix: "An account with user number 0 is root under another name, and a usual way for intruders to come back. If nobody on your team made it, treat the machine as broken into. Otherwise remove it and give the person sudo." });
    const shadow = io.read("/etc/shadow");
    const secret = new Map((shadow ?? "").split(/\r?\n/).filter(Boolean).map((l) => { const p = l.split(":"); return [p[0], { hash: p[1] ?? "", changed: Number(p[2]) || 0 }]; }));
    const blank = accounts.filter((a) => CAN_SIGN_IN(a.shell) && secret.get(a.name)?.hash === "");
    if (blank.length)
        res.findings.push({ ...at, ruleId: "account-no-password", severity: "high", target: some(blank.map((a) => a.name)), title: `${many(blank.length, "account")} can be used without a password`, fix: `Set a password (sudo passwd ${blank[0].name}) or lock ${blank.length === 1 ? "it" : "them"} (sudo passwd -l ${blank[0].name}).` });
    const main = io.read("/etc/sudoers");
    const extra = io.list("/etc/sudoers.d");
    const rules = readSudoers([main ?? "", ...(extra ?? []).filter((n) => !/[.~]/.test(n)).sort().map((n) => io.read(`/etc/sudoers.d/${n}`) ?? "")]);
    const groups = new Map((io.read("/etc/group") ?? "").split(/\r?\n/).map((l) => { const p = l.split(":"); return [p[0], { gid: p[2], members: (p[3] ?? "").split(",").filter(Boolean) }]; }));
    // Without root the sudo settings can't be read. The usual groups stand in, and the report says so.
    const named = main !== null ? rules : ["%sudo", "%wheel", "%admin"].map((who) => ({ who, asks: true }));
    const admins = new Set();
    const silent = new Set();
    for (const r of named) {
        const who = r.who.startsWith("%") ? groups.get(r.who.slice(1))?.members ?? [] : r.who === "ALL" ? [] : [r.who];
        for (const w of who) {
            if (w === "root")
                continue;
            admins.add(w);
            if (!r.asks)
                silent.add(w);
        }
        if (r.who === "ALL" && r.asks === false)
            res.findings.push({ ...at, ruleId: "admin-everyone", severity: "critical", target: "/etc/sudoers", title: "Every account on this machine can become root without a password", fix: "Remove the sudo rule that gives ALL to ALL without a password. Open it with sudo visudo." });
    }
    // Members of these groups can become root with one command, whatever sudo says.
    for (const g of ["docker", "lxd", "disk"])
        for (const m of groups.get(g)?.members ?? []) {
            if (!admins.has(m))
                res.findings.push({ ...at, ruleId: "admin-by-group", severity: "medium", target: `${m} (group ${g})`, title: "Accounts that aren't administrators can take over the machine through a group", fix: `Members of the groups docker, lxd and disk can read and change every file on the machine. Remove the ones who don't need it: sudo gpasswd -d ${m} ${g}` });
            admins.add(m);
        }
    const everyone = named.some((r) => r.who === "ALL" && !r.asks);
    (res.clues ??= {}).rights = Object.fromEntries(accounts.map((a) => [a.name, a.uid === 0 || silent.has(a.name) || everyone || (admins.has(a.name) && !named.some((r) => r.who === a.name || (r.who.startsWith("%") && groups.get(r.who.slice(1))?.members.includes(a.name)))) ? "root" : admins.has(a.name) ? "asks" : "own"]));
    const people = accounts.filter((a) => admins.has(a.name) && CAN_SIGN_IN(a.shell));
    const last = lastSignIns(io, people.length ? people : accounts);
    let hidden = 0;
    for (const a of people) {
        const s = secret.get(a.name);
        const key = io.read(`${a.home}/.ssh/authorized_keys`) ?? io.read(`${a.home}/.ssh/authorized_keys2`);
        const locked = s ? /^[!*]/.test(s.hash) : null;
        if (locked && !key?.trim())
            continue; // nobody can sign in as this account from outside
        if (!last?.has(a.name)) {
            hidden++;
            ((res.clues ??= {}).unjudged ??= {})[`host|admin-unused|${a.name}`] = "this system keeps no record of its last sign-in";
            continue;
        }
        const when = last.get(a.name);
        const made = s?.changed ? s.changed * DAY : 0;
        const idle = when ? Math.floor((now - when) / DAY) : made ? Math.floor((now - made) / DAY) : null;
        if (idle !== null && idle >= UNUSED_DAYS)
            res.findings.push({ ...at, ruleId: "admin-unused", severity: "medium", target: `${a.name}: ${when ? `last signed in ${new Date(when).toISOString().slice(0, 10)}` : `never signed in, password set ${new Date(made).toISOString().slice(0, 10)}`}`, title: "Administrator accounts that nobody has used in six months", fix: `Ask who it belongs to. If nobody needs it, lock it with sudo usermod -L -e 1 ${a.name}, and remove it a month later. An old account whose password leaked somewhere else opens this machine with full rights.` });
    }
    if (silent.size)
        res.findings.push({ ...at, ruleId: "admin-no-prompt", severity: "low", target: some([...silent].sort()), title: "Administrators become root without typing a password", fix: "Common on cloud servers, where the account has no password at all. It means whoever gets hold of that account has the whole machine at once. If people sign in with it, set a password for it and take NOPASSWD out of the sudo settings (sudo visudo)." });
    res.checked.push(`${many(admins.size + 1, "administrator account")}`);
    const why = [main === null && "the sudo settings need root", shadow === null && "whether accounts are locked needs root", hidden > 0 && "this system keeps no record of last sign-ins"].filter((x) => Boolean(x));
    cover(res, "Administrator accounts", why.length ? "part" : "done", why.join("; ") || undefined, [main === null && "admin-everyone", main === null && "admin-no-prompt", shadow === null && "account-no-password", (main === null || shadow === null) && "admin-unused"]);
}
/** /proc/net/tcp and tcp6: the sockets that wait for connections. */
export function readListeners(tcp, v6) {
    return tcp.split(/\r?\n/).slice(1).flatMap((l) => {
        const p = l.trim().split(/\s+/);
        if (p[3] !== "0A")
            return [];
        const [hex, port] = p[1].split(":");
        const bytes = (hex.match(/.{8}/g) ?? []).flatMap((w) => (w.match(/../g) ?? []).reverse().map((x) => Number.parseInt(x, 16)));
        let address;
        if (!v6)
            address = bytes.join(".");
        else if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 255)
            address = bytes.slice(12).join(".");
        else
            address = Array.from({ length: 8 }, (_, i) => ((bytes[i * 2] << 8) | bytes[i * 2 + 1]).toString(16)).join(":").replace(/(?:^|:)0(?::0)+(?::|$)/, "::");
        return [{ port: Number.parseInt(port, 16), address, wide: !/^127\.|^::1$/.test(address), inode: p[9] }];
    });
}
/** Services that were never meant to face strangers. "open" ones hand over data or the machine with no password by default. */
export const RISKY = {
    23: { name: "Telnet", open: true }, 69: { name: "TFTP" }, 111: { name: "the NFS port mapper" }, 139: { name: "Windows file sharing" }, 445: { name: "Windows file sharing" }, 512: { name: "rexec", open: true }, 513: { name: "rlogin", open: true }, 514: { name: "rsh", open: true }, 873: { name: "rsync" },
    1433: { name: "SQL Server" }, 1521: { name: "Oracle Database" }, 2049: { name: "NFS file sharing" }, 2375: { name: "Docker's control port", open: true }, 2379: { name: "etcd", open: true }, 3306: { name: "MySQL or MariaDB" }, 3389: { name: "Remote Desktop" }, 5432: { name: "PostgreSQL" }, 5672: { name: "RabbitMQ" }, 5900: { name: "VNC" }, 5984: { name: "CouchDB" }, 5985: { name: "Windows Remote Management" },
    6379: { name: "Redis", open: true }, 8086: { name: "InfluxDB" }, 9000: { name: "PHP-FPM or Portainer" }, 9042: { name: "Cassandra", open: true }, 9200: { name: "Elasticsearch", open: true }, 10250: { name: "the Kubernetes node agent" }, 11211: { name: "Memcached", open: true }, 11434: { name: "Ollama", open: true }, 27017: { name: "MongoDB", open: true },
};
/**
 * What the firewall does with one port, from "nft list ruleset" or "iptables-save".
 * "limited" means only some addresses get in. "unknown" is said where rules are too unusual to read.
 */
export function firewallSays(rules, port) {
    const nft = /^\s*table\s+\S+\s+\S+\s*\{/m.test(rules);
    const has = (spec) => spec.split(",").some((s) => { const r = /^\s*(\d+)(?:\s*[-:]\s*(\d+))?\s*$/.exec(s); return Boolean(r) && port >= Number(r[1]) && port <= Number(r[2] ?? r[1]); });
    let limited = false;
    let filtered = false;
    if (nft) {
        // Only chains that guard what comes in. A chain with no hook is used by another, so its accepts count too.
        for (const c of rules.matchAll(/^\s*chain\s+(\S+)\s*\{([\s\S]*?)^\s*\}/gm)) {
            const body = c[2];
            const hook = /hook\s+(\w+)/.exec(body)?.[1];
            if (hook && hook !== "input")
                continue;
            if (hook === "input" && /policy\s+drop/.test(body))
                filtered = true;
            if (/forward|output|postrouting|FWD|FWO|OUTPUT/i.test(c[1]) && !hook)
                continue;
            for (const raw of body.split("\n")) {
                const l = raw.replace(/counter(?: packets \d+ bytes \d+)?/g, "").replace(/comment "[^"]*"/g, "").trim();
                if (/^(?:drop|reject\b.*)$/.test(l) && (hook === "input" || /INPUT/i.test(c[1])))
                    filtered = true;
                if (!/\baccept$/.test(l) || /\b(?:udp|icmp\w*) /.test(l.replace(/ct state.*/, "")))
                    continue;
                const d = /\bdport\s+(?:\{([^}]*)\}|(\S+))/.exec(l);
                if (d ? !has(d[1] ?? d[2]) : true)
                    continue;
                if (/\b(?:ip6?\s+saddr|iifname|iif)\b/.test(l))
                    limited = true;
                else
                    return "open";
            }
        }
    }
    else {
        if (/^:INPUT (?:DROP|REJECT)/m.test(rules))
            filtered = true;
        for (const l of rules.split(/\r?\n/)) {
            if (/^-A INPUT -j (?:DROP|REJECT)\b/.test(l))
                filtered = true;
            if (!/-j ACCEPT\b/.test(l) || /-p udp/.test(l) || /^-A \S*(?:FORWARD|OUTPUT)/i.test(l))
                continue;
            const d = /--dports? (\S+)/.exec(l)?.[1];
            if (!d || !has(d))
                continue;
            if (/ -s (?!0\.0\.0\.0\/0)\S+| -i (?!lo\b)\S+|--match-set/.test(l))
                limited = true;
            else
                return "open";
        }
    }
    return !filtered ? "open" : limited ? "limited" : "closed";
}
/** Which program owns each socket, as far as this account may see. */
function programs(io) {
    const by = new Map();
    if (!io.link)
        return by;
    for (const pid of (io.list("/proc") ?? []).filter((n) => /^\d+$/.test(n))) {
        let name;
        for (const fd of io.list(`/proc/${pid}/fd`) ?? []) {
            const m = /^socket:\[(\d+)\]$/.exec(io.link(`/proc/${pid}/fd/${fd}`) ?? "");
            if (!m)
                continue;
            name ??= (io.read(`/proc/${pid}/comm`) ?? "").trim();
            const was = by.get(m[1]);
            if (was)
                was.pids.push(pid);
            else
                by.set(m[1], { name, pids: [pid] });
        }
    }
    return by;
}
function checkPorts(io, log, res) {
    const four = io.read("/proc/net/tcp");
    if (four === null) {
        cover(res, "Open ports and firewall", "no", "the list of open ports couldn't be read");
        return null;
    }
    const names = programs(io);
    const all = [...readListeners(four, false), ...readListeners(io.read("/proc/net/tcp6") ?? "", true)].map(({ inode, ...l }) => ({ ...l, ...(names.get(inode) ? { program: names.get(inode).name, pids: names.get(inode).pids } : {}) }));
    log.record("host", "/proc/net/tcp", "read which programs wait for connections");
    const wide = all.filter((l) => l.wide);
    const nft = io.run("nft", ["list", "ruleset"]);
    const ipt = nft && /^\s*table /m.test(nft) ? null : io.run("iptables-save", []);
    const rules = nft && /^\s*table /m.test(nft) ? nft : ipt && /^\*filter|^:INPUT/m.test(ipt) ? ipt : null;
    // No rules at all answers with nothing and no error. Being refused answers with one.
    const refused = rules === null && /permitted|denied|must be root|root to/i.test(`${nft ?? ""}${ipt ?? ""}`) || (rules === null && nft === null && ipt === null && io.read("/etc/shadow") === null);
    log.record("host", "firewall rules", refused ? "asked, and was refused without root" : "read them");
    const ports = [...new Map(wide.map((l) => [l.port, l])).values()].sort((a, b) => a.port - b.port);
    const on = (p) => `${p.program ? `${p.program}, ` : ""}port ${p.port}`;
    for (const l of wide)
        l.reach = refused ? "unseen" : rules === null || l.program === "docker-proxy" ? "open" : firewallSays(rules, l.port);
    for (const p of ports) {
        const known = RISKY[p.port];
        if (!known)
            continue;
        // Docker answers for its containers ahead of the firewall's incoming rules, so those don't protect them.
        const docker = p.program === "docker-proxy";
        const says = refused ? null : rules === null || docker ? "open" : firewallSays(rules, p.port);
        if (says === "closed")
            continue;
        const serious = Boolean(known.open) && says === "open";
        res.findings.push({
            ...base, algorithm: OPEN_SERVICE, ruleId: known.open ? "service-open-no-password" : "service-open", severity: says === "limited" ? "low" : serious ? "high" : "medium", target: on(p),
            title: `${known.name[0].toUpperCase()}${known.name.slice(1)} ${says === "limited" ? "can be reached by some other machines" : "can be reached by any machine that reaches this one"}`,
            fix: `${known.open ? `${known.name[0].toUpperCase()}${known.name.slice(1)} asks for no password unless someone set one up. ` : ""}If only programs on this machine use it, make it listen on 127.0.0.1. Otherwise let the firewall admit only the machines that need it.${docker ? " It runs in a Docker container, and Docker lets visitors past the firewall's incoming rules. Publish it as 127.0.0.1:" + p.port + " in the docker run command or compose file." : ""}${says === null ? " The firewall's rules couldn't be read without root, so it may already be blocked." : ""}`,
        });
    }
    const quiet = new Set(["systemd-resolve", "systemd-resolved", "chronyd", "dhclient"]);
    const facing = ports.filter((p) => !quiet.has(p.program ?? ""));
    // Tables that hold no rule that refuses anything, as Docker and some installers leave behind, are no firewall either.
    const idle = rules !== null && firewallSays(rules, 1) === "open";
    if (!refused && (rules === null || idle) && facing.length)
        res.findings.push({ ...base, algorithm: NO_FIREWALL, ruleId: "firewall-none", severity: "medium", target: some(facing.map(on)), title: idle ? "This machine's firewall lets everything in" : "No firewall rules are set on this machine", fix: "Turn one on and allow only what should be reached: sudo ufw allow OpenSSH && sudo ufw enable on Ubuntu and Debian, sudo systemctl enable --now firewalld on Red Hat's family and SUSE. Allow SSH first, or you lock yourself out. A firewall in front, such as a cloud provider's, can't be seen from here; if you have one, this is a second line." });
    res.checked.push(`${many(ports.length, "port")} open to other machines`);
    const why = [refused && "the firewall's rules need root", ports.some((p) => !p.program) && "which program waits on some of the ports couldn't be seen"].filter((x) => Boolean(x));
    cover(res, "Open ports and firewall", why.length ? "part" : "done", why.join("; ") || undefined, [refused && "firewall-none"]);
    return all;
}
// ---------- backups ----------
const BACKUP_WORD = /(?:^|[/_.:-])(?:backups?|bkps?|baks?|dumps?|snapshots?|borg|restic|rsnapshot|veeam)(?:$|[/_.:-])/i;
const BACKUP_FILE = /\.(?:bak|dump|sql|sql\.(?:gz|xz|zst|bz2)|tar\.(?:gz|xz|zst|bz2)|tgz|vbk|vib|pgdump)$/i;
const REMOTE_FS = /^(?:nfs4?|cifs|smb3?|fuse\.(?:sshfs|s3fs|rclone|goofys|davfs)|davfs|ceph|glusterfs|9p)$/;
/** Whether a folder holds backups: by what is in it, or by its name when something is in it. */
function holdsBackups(io, dir) {
    const names = io.list(dir);
    if (!names?.length)
        return false;
    if (names.some((n) => BACKUP_FILE.test(n)))
        return true;
    const repo = (names.includes("config") && names.includes("data")) || (names.includes("snapshots") && names.includes("keys"));
    return repo || BACKUP_WORD.test(dir);
}
const WEB_ACCOUNTS = ["www-data", "apache", "nginx", "http", "wwwrun", "caddy"];
function checkBackups(io, log, res) {
    const mounts = (io.read("/proc/mounts") ?? "").split(/\r?\n/).map((l) => l.split(" ")).filter((p) => p.length >= 4).map(([from, at, type, opts]) => ({ from, at: at.replace(/\\040/g, " "), type, rw: opts.split(",").includes("rw") }));
    log.record("host", "/proc/mounts and backup folders", "read where backups are kept and who may change them");
    const at = { ...base, algorithm: BACKUPS };
    const remote = mounts.filter((m) => REMOTE_FS.test(m.type) && (BACKUP_WORD.test(m.at) || BACKUP_WORD.test(m.from) || holdsBackups(io, m.at)));
    for (const m of remote.filter((x) => x.rw))
        res.findings.push({ ...at, ruleId: "backup-mounted-writable", severity: "medium", target: `${m.at} (${m.from})`, title: "The backup share is mounted here, and this machine may change it", fix: "Whoever breaks into this machine can wipe or encrypt those backups, which is what ransomware crews do first. Let the backup server fetch the data instead, or write to a store that refuses changes and deletes for a set time. At the least, mount it only while the backup runs." });
    const clues = remote.filter((x) => x.rw).map((m) => {
        const box = /^(?:\/\/)?(\d+\.\d+\.\d+\.\d+)[:/](.*)$/.exec(m.from);
        return { at: m.at, who: "root", ...(box ? { from: box[1], path: `/${box[2].replace(/^\/+/, "")}` } : {}) };
    });
    const candidates = new Set();
    for (const top of ["/", "/srv", "/var", "/opt", "/home", "/mnt", "/media", "/data"])
        for (const n of io.list(top) ?? [])
            if (BACKUP_WORD.test(n))
                candidates.add(`${top === "/" ? "" : top}/${n}`);
    const accounts = readPasswd(io.read("/etc/passwd") ?? "");
    const web = new Map(accounts.filter((a) => WEB_ACCOUNTS.includes(a.name)).map((a) => [a.uid, a.name]));
    let looked = 0;
    for (const dir of [...candidates].sort()) {
        const s = io.stat?.(dir);
        if (!s?.dir || remote.some((m) => m.at === dir) || !holdsBackups(io, dir))
            continue;
        looked++;
        clues.push({ at: dir, who: s.mode !== undefined && (s.mode & 0o002) !== 0 && (s.mode & 0o1000) === 0 ? "everyone" : accounts.find((a) => a.uid === s.uid)?.name ?? "root" });
        const everyone = s.mode !== undefined && (s.mode & 0o002) !== 0 && (s.mode & 0o1000) === 0;
        const owner = s.uid !== undefined ? web.get(s.uid) : undefined;
        if (everyone || owner)
            res.findings.push({ ...at, ruleId: "backup-folder-writable", severity: "high", target: dir, title: everyone ? "Every program on this machine may delete these backups" : `The web server's account (${owner}) may delete these backups`, fix: `Give the folder to the account that makes the backups, and nobody else: sudo chown root:root ${dir} && sudo chmod 700 ${dir}. Keep a copy this machine can't change, too.` });
        else if (s.mode !== undefined && (s.mode & 0o004) !== 0 && (s.mode & 0o001) !== 0)
            res.findings.push({ ...at, ruleId: "backup-folder-readable", severity: "low", target: dir, title: "Every program on this machine may look into this backup folder", fix: `Backups hold the same secrets as the systems they came from. sudo chmod 700 ${dir}` });
    }
    if (clues.length)
        (res.clues ??= {}).backups = clues;
    res.checked.push(`${many(looked + remote.length, "place")} with backups`);
    cover(res, "Backups within reach", "done", looked + remote.length ? "only folders and shares named or filled like backups. Whether a copy exists that this machine can't change is in the people checklist" : "no backups were found here. That can be right, when another machine fetches them; the people checklist asks about it");
}
// ---------- Windows ----------
export const WAYS_PS = [
    "$ErrorActionPreference='SilentlyContinue'",
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8",
    "$d={param($x)if($x){([datetime]$x).ToString('yyyy-MM-dd')}else{''}}",
    "$ts=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server';$tcp=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'",
    "$pol=Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services'",
    "$deny=if($null -ne $pol.fDenyTSConnections){$pol.fDenyTSConnections}else{$ts.fDenyTSConnections};$nla=if($null -ne $pol.UserAuthentication){$pol.UserAuthentication}else{$tcp.UserAuthentication}",
    "$rf=@(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752'|Where-Object{$_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow'}|ForEach-Object{@{p=[string]$_.Profile;a=@(($_|Get-NetFirewallAddressFilter).RemoteAddress)}})",
    "$fw=@(Get-NetFirewallProfile -PolicyStore ActiveStore|ForEach-Object{@{n=[string]$_.Name;on=([string]$_.Enabled -eq 'True');in=[string]$_.DefaultInboundAction}})",
    "$np=@(Get-NetConnectionProfile|ForEach-Object{[string]$_.NetworkCategory})",
    "$g=Get-LocalGroup -SID 'S-1-5-32-544';$m=@(Get-LocalGroupMember -Group $g|ForEach-Object{@{n=[string]$_.Name;s=[string]$_.SID;c=[string]$_.ObjectClass;l=([string]$_.PrincipalSource -eq 'Local')}})",
    "$u=@(Get-LocalUser|ForEach-Object{@{n=[string]$_.Name;s=[string]$_.SID;on=[bool]$_.Enabled;last=(&$d $_.LastLogon);set=(&$d $_.PasswordLastSet);need=[bool]$_.PasswordRequired}})",
    // The sixth setting net accounts prints, in every language: a number, or the word for never.
    "$lock=-1;$na=@(net accounts|Where-Object{$_ -match ':'});if($na.Count -ge 8){$x=($na[5] -split ':')[-1].Trim();$lock=if($x -match '^\\d+$'){[int]$x}else{0}}",
    "$smb=Get-SmbServerConfiguration;$sh=@(Get-SmbShare -Special $false|ForEach-Object{$s=$_;@{n=[string]$s.Name;p=[string]$s.Path;a=@(Get-SmbShareAccess -Name $s.Name|Where-Object{$_.AccessControlType -eq 'Allow'}|ForEach-Object{@{w=[string]$_.AccountName;r=[string]$_.AccessRight}})}})",
    "$l=@(Get-NetTCPConnection -State Listen|Where-Object{$_.LocalAddress -notmatch '^(127\\.|::1)'}|Sort-Object LocalPort -Unique|ForEach-Object{@{p=[int]$_.LocalPort;a=[string]$_.LocalAddress;n=[string](Get-Process -Id $_.OwningProcess).ProcessName}})",
    "$duo=Test-Path 'HKLM:\\SOFTWARE\\Duo Security\\DuoCredProv';$dc=([int](Get-CimInstance Win32_ComputerSystem).DomainRole) -ge 4",
    "$adm=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    "@{rdp=($deny -eq 0);nla=[int]$nla;port=[int]$tcp.PortNumber;rules=$rf;fw=$fw;nets=$np;admins=$m;users=$u;lock=$lock;smb1=[bool]$smb.EnableSMB1Protocol;sign=[bool]$smb.RequireSecuritySignature;shares=$sh;listen=$l;duo=$duo;dc=$dc;elevated=$adm}|ConvertTo-Json -Compress -Depth 6",
].join(";");
const arr = (x) => (Array.isArray(x) ? x : x === null || x === undefined ? [] : [x]);
/** Everyone, Users, Authenticated Users, Guests and Anonymous, by their names in English. Other languages are said to be unread. */
const ANYONE = /^(?:Everyone|(?:BUILTIN\\|NT AUTHORITY\\)?(?:Users|Authenticated Users|Guests|ANONYMOUS LOGON))$/i;
export function windowsWaysIn(json, now) {
    let v;
    try {
        v = JSON.parse((json ?? "").trim());
    }
    catch {
        return null;
    }
    if (!v || typeof v !== "object" || !("rdp" in v))
        return null;
    const findings = [];
    const skipped = [];
    const port = Number(v.port) || 3389;
    if (v.rdp === true) {
        const at = { ...base, algorithm: SIGN_IN, target: `Remote Desktop, port ${port}` };
        const any = arr(v.rules).some((r) => arr(r?.a).some((a) => /^Any$/i.test(String(a))));
        const fwOff = arr(v.fw).some((f) => f?.on === false);
        if (Number(v.nla) !== 1)
            findings.push({ ...at, ruleId: "rdp-no-nla", severity: "high", title: "Remote Desktop shows its sign-in screen to anyone, before they prove who they are", fix: "Turn on Network Level Authentication: Settings > System > Remote Desktop > Require devices to use Network Level Authentication. Most of the worst Remote Desktop holes need it to be off." });
        if (v.duo !== true)
            findings.push({ ...at, ruleId: "rdp-password-only", severity: any || fwOff ? "high" : "medium", title: `Remote Desktop asks for a password and no second step${any || fwOff ? ", and answers any address" : ""}`, fix: `Put Remote Desktop behind a VPN or a gateway with a second step, or add one to Windows itself (Duo and others do this). ${any || fwOff ? "Until then, let only your own addresses in: Windows Defender Firewall > Inbound Rules > Remote Desktop > Scope. " : ""}A second step at a gateway in front can't be seen from here.` });
        if (Number(v.lock) === 0)
            findings.push({ ...at, ruleId: "no-lockout", severity: "medium", title: "Windows never locks an account, however many wrong passwords are tried", fix: "Set a limit: net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15. On a domain, set it in the domain's password policy." });
    }
    const off = arr(v.fw).filter((f) => f?.on === false).map((f) => String(f.n));
    if (off.length)
        findings.push({ ...base, algorithm: NO_FIREWALL, ruleId: "firewall-off", severity: "high", target: `Windows Firewall: ${off.join(", ")}`, title: `Windows Firewall is off for ${off.length === 3 ? "every network" : `${off.join(" and ").toLowerCase()} networks`}`, fix: `Turn it on: Set-NetFirewallProfile -Profile ${off.join(",")} -Enabled True. Check first that the programs people use have their rules, in Windows Defender Firewall > Inbound Rules.` });
    const at = { ...base, algorithm: ADMINS };
    const users = new Map(arr(v.users).map((u) => [String(u?.s), u]));
    for (const m of arr(v.admins)) {
        const u = users.get(String(m?.s));
        const name = String(m?.n ?? "").split("\\").pop();
        if (m?.c === "Group" && /\\Domain Users$/i.test(String(m.n)))
            findings.push({ ...at, ruleId: "admin-domain-users", severity: "critical", target: String(m.n), title: "Everyone in the domain is an administrator of this machine", fix: "Remove Domain Users from the local Administrators group. One stolen password of anyone at all is enough to take this machine over." });
        if (!u || u.on !== true)
            continue;
        const last = Date.parse(String(u.last ?? ""));
        const set = Date.parse(String(u.set ?? ""));
        const idle = Number.isFinite(last) ? now - last : Number.isFinite(set) ? now - set : NaN;
        if (idle >= UNUSED_DAYS * DAY)
            findings.push({ ...at, ruleId: "admin-unused", severity: "medium", target: `${name}: ${Number.isFinite(last) ? `last signed in ${u.last}` : `never signed in, password set ${u.set}`}`, title: "Administrator accounts that nobody has used in six months", fix: `Ask who it belongs to. If nobody needs it, turn it off: Disable-LocalUser -Name "${name}". An old account whose password leaked somewhere else opens this machine with full rights.` });
        if (u.need === false)
            findings.push({ ...at, ruleId: "account-no-password", severity: "high", target: name, title: "An administrator account is allowed to have no password", fix: `Set a password, then run: net user "${name}" /passwordreq:yes` });
    }
    if ([...users.values()].some((u) => /-501$/.test(String(u?.s)) && u?.on === true))
        findings.push({ ...base, algorithm: SIGN_IN, ruleId: "guest-on", severity: "high", target: "Guest", title: "The Guest account is turned on", fix: "Turn it off: Disable-LocalUser -SID S-1-5-21-...-501, or in Computer Management > Local Users. It lets people in, shared folders included, without an account of their own." });
    if (v.smb1 === true)
        findings.push({ ...base, algorithm: OPEN_SERVICE, ruleId: "smb1-on", severity: "high", target: "SMB 1", title: "Windows file sharing still accepts its 1990s version (SMB 1)", fix: "Turn it off: Set-SmbServerConfiguration -EnableSMB1Protocol $false. Old scanners and printers that save to a folder may need an update or a setting for SMB 2 first." });
    if (v.sign === false && arr(v.shares).length)
        findings.push({ ...base, algorithm: OPEN_SERVICE, ruleId: "smb-unsigned", severity: "medium", target: "Windows file sharing", title: "File sharing accepts connections that aren't signed", fix: "Without signing, someone on the same network can pass a colleague's sign-in on to this server and use it. Turn it on: Set-SmbServerConfiguration -RequireSecuritySignature $true. Old devices that can't sign lose access." });
    for (const s of arr(v.shares)) {
        const open = arr(s?.a).filter((a) => ANYONE.test(String(a?.w)));
        const write = open.some((a) => /Full|Change/i.test(String(a.r)));
        if (!open.length)
            continue;
        const backup = BACKUP_WORD.test(String(s.n)) || BACKUP_WORD.test(String(s.p).replace(/\\/g, "/"));
        if (backup && write)
            findings.push({ ...base, algorithm: BACKUPS, ruleId: "backup-folder-writable", severity: "high", target: `${s.n} (${s.p})`, title: "Everyone may change or delete the backups in this shared folder", fix: "Let only the backup program's own account write there: open the folder's Properties > Sharing > Advanced Sharing > Permissions, and remove Everyone. Check the Security tab too. Keep a copy this machine can't change." });
        else if (write)
            findings.push({ ...base, algorithm: OPEN_SERVICE, ruleId: "share-everyone-writes", severity: "low", target: `${s.n} (${s.p})`, title: "The shared folder's own permissions let everyone change files", fix: "Often fine, when the folder's Security tab limits it, which Benthic doesn't read yet. Check that tab, or set the share to the people who need it." });
    }
    const on = new Set(arr(v.fw).filter((f) => f?.on === true).map((f) => String(f.n)));
    for (const l of arr(v.listen)) {
        const known = RISKY[Number(l?.p)];
        if (!known || [139, 445, 3389, 5985].includes(Number(l.p)))
            continue; // Windows' own, judged above
        findings.push({ ...base, algorithm: OPEN_SERVICE, ruleId: known.open ? "service-open-no-password" : "service-open", severity: on.size === 3 ? "low" : known.open ? "high" : "medium", target: `${l.n ? `${l.n}, ` : ""}port ${l.p}`, title: `${known.name[0].toUpperCase()}${known.name.slice(1)} waits for connections from other machines`, fix: `If only programs on this machine use it, make it listen on 127.0.0.1. ${on.size === 3 ? "Windows Firewall is on, and blocks it unless a rule lets it in. Check Inbound Rules for it." : "Otherwise let Windows Firewall admit only the machines that need it."}` });
    }
    if (v.dc === true)
        skipped.push({ target: "Domain controller", reason: "only this machine's own settings were read. Accounts and policies of the whole domain aren't checked yet" });
    const listening = Array.isArray(v.listen) ? arr(v.listen).map((l) => ({ port: Number(l.p), address: String(l.a ?? ""), wide: true, program: l.n ? String(l.n) : undefined })) : null;
    return { findings, skipped, elevated: v.elevated === true, listening, lockout: Number(v.lock) >= 0 };
}
// ---------- everything together ----------
/** Which keys open which accounts, and which programs other machines can reach. Kept in memory for the attack paths. */
function gatherDoors(io, res, ssh, listening) {
    const clues = (res.clues ??= {});
    const accounts = readPasswd(io.read("/etc/passwd") ?? "");
    const wide = (listening ?? []).filter((l) => l.wide);
    const best = (l) => ["open", "unseen", "limited"].find((r) => l.some((x) => x.reach === r)) ?? "closed";
    if (ssh && ssh("pubkeyauthentication", "yes").toLowerCase() !== "no") {
        const port = Number(ssh("port", "22")) || 22;
        clues.ssh = listening ? best(wide.filter((l) => l.port === port)) : "unseen";
        const root = ssh("permitrootlogin", "prohibit-password").toLowerCase();
        const files = ssh("authorizedkeysfile", ".ssh/authorized_keys .ssh/authorized_keys2").split(/\s+/).filter((f) => f && f !== "none");
        clues.doors = accounts.filter((a) => CAN_SIGN_IN(a.shell) && !(a.uid === 0 && root === "no")).flatMap((a) => files.flatMap((f) => {
            const p = f.replace(/%h/g, a.home).replace(/%u/g, a.name).replace(/%%/g, "%");
            return allowedKeys(io.read(p.startsWith("/") ? p : `${a.home}/${p}`) ?? "").map((k) => ({ ...k, command: k.command || (a.uid === 0 && root === "forced-commands-only"), account: a.name }));
        }));
    }
    const byUid = new Map(accounts.map((a) => [a.uid, a.name]));
    const seen = new Set();
    clues.services = wide.filter((l) => l.reach !== "closed" && l.program && !seen.has(`${l.port} ${l.program}`) && seen.add(`${l.port} ${l.program}`)).map((l) => {
        // A server often opens its port as root and answers visitors from processes with fewer rights. Those count.
        const uids = (l.pids ?? []).map((p) => Number(/^Uid:\s+\d+\s+(\d+)/m.exec(io.read(`/proc/${p}/status`) ?? "")?.[1] ?? Number.NaN)).filter((n) => !Number.isNaN(n));
        const uid = uids.find((u) => u !== 0) ?? uids[0];
        return { port: l.port, program: l.program, account: uid === undefined ? null : byUid.get(uid) ?? `user ${uid}`, reach: l.reach, holes: [], pid: l.pids?.[0], ...(l.port === 2375 ? { hands: "Docker's control port gives whoever reaches it the whole machine, unless it was set up to ask for a certificate" } : {}) };
    });
}
export function checkWaysIn(io, log, res, now = Date.now()) {
    if (!io.stat)
        return; // a container image
    if (io.platform === "win32") {
        const answer = io.run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", WAYS_PS], 90_000);
        const r = windowsWaysIn(answer, now);
        const ssh = checkSsh(io, log, res, r?.listening ?? null);
        const keys = ssh && ssh("pubkeyauthentication", "yes") !== "no" ? allowedKeys(io.read("C:/ProgramData/ssh/administrators_authorized_keys") ?? "") : [];
        if (keys.length)
            res.clues = { ...res.clues, ssh: r?.listening && !r.listening.some((l) => l.port === (Number(ssh("port", "22")) || 22)) ? "closed" : "unseen", rights: { Administrators: "root" }, doors: keys.map((k) => ({ ...k, account: "Administrators" })) };
        log.record("host", "Remote Desktop, firewall, administrators and shared folders", "read how this machine can be reached and by whom");
        if (!r) {
            for (const c of ["Remote Desktop", "Administrator accounts", "Open ports and firewall", "Shared folders"])
                cover(res, c, "no", "Windows didn't answer");
            return;
        }
        res.findings.push(...r.findings);
        res.skipped.push(...r.skipped);
        res.checked.push("Remote Desktop, firewall, administrators and shared folders");
        const why = r.elevated ? undefined : "run as administrator to read all of it";
        for (const c of ["Remote Desktop", "Administrator accounts", "Open ports and firewall", "Shared folders"]) {
            const lock = c === "Remote Desktop" && !r.lockout ? "whether accounts lock after wrong passwords couldn't be read" : undefined;
            cover(res, c, r.elevated && !lock ? "done" : "part", [why, lock].filter(Boolean).join("; ") || undefined, [!r.elevated && "*", Boolean(lock) && "no-lockout"]);
        }
        cover(res, "Backups within reach", r.elevated ? "done" : "part", "only shared folders named like backups");
        return;
    }
    if (io.platform !== "linux")
        return;
    const ports = checkPorts(io, log, res);
    const ssh = checkSsh(io, log, res, ports);
    checkAdmins(io, log, res, now);
    gatherDoors(io, res, ssh, ports);
    checkBackups(io, log, res);
}
