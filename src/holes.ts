// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Three pieces of software with holes made public in the last days of December 2026, read from the files that install or
// set them up. Files say which release somebody chose, never whether a stranger can reach it, and the findings say so.
//
// Adminer, a database admin page in one PHP file: every release through 6.3.3 (GHSA-ppcf-545x-q33p, December 25).
// PaperCut NG and MF, print servers under attack since December 2026: 26.0.8 and 25.0.15 came out on December 28, 2026
// (23:00 UTC) and close seven holes, two of which need no account (CVE-2026-160619, CVE-2026-160620). Version 24 and
// earlier get no fix. Hive, Pocket, Mobility Print and Print Deploy aren't affected.
// File sharing (SMB) signed with AES-GMAC (CVE-2026-126983): somebody on the network path can forge signed traffic when a
// session uses more than one connection. Samba dropped that method in 4.25.3, 4.24.10 and 4.23.14. Windows had no patch
// when this was read, only settings.
//
// PaperCut's releases and CVE numbers were read again on December 29, 2026, in published copies of the CVE records.
// Read on December 25, 2026 at Adminer's and Samba's own advisories, at Tenable for PaperCut's notice, and at
// published accounts of Microsoft's advisory ADV260003, whose own page couldn't be read.

export const ADMINER_FIXED = "6.3.4";
export const PAPERCUT_FIXED = ["25.0.15", "26.0.8"];
/** The first fixed release on each Samba line that got one. */
export const SAMBA_FIXED = ["4.23.14", "4.24.10", "4.25.3"];
export const SAMBA_FROM = "4.15.0";
/** Names the findings carry. On the sharing list (share.ts). */
export const ADMINER_FINDING = "Adminer without the December 2026 fix";
export const PAPERCUT_FINDING = "PaperCut without the December 2026 fix";
export const SAMBA_FINDING = "Samba without the December 2026 fix";
export const GMAC_FINDING = "File sharing signed with AES-GMAC";
/** How many lines of a PHP file are read for Adminer's header, and how far a list of signing methods may run on. */
export const ADMINER_HEAD = 13;
export const ORDER_REACH = 5;

export interface Held { index: number; name: string; title: string; fix: string; severity: "critical" | "high" | "medium" }

const nums = (v: string) => v.replace(/^v/i, "").split(".").map(Number);
function before(a: string, b: string): boolean {
  const [x, y] = [nums(a), nums(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  return false;
}
// "26.0" and "6.3" depend on the day they were fetched. A shorter version is judged only when every release it could mean is old.
const full = (v: string) => nums(v).length >= 3;

export const adminerLacksFix = (v: string) => before(v, full(v) ? ADMINER_FIXED : "6.3.0");
export function papercutLacksFix(v: string): boolean {
  if (nums(v)[0] < 25) return true;
  return full(v) && before(v, PAPERCUT_FIXED[nums(v)[0] === 25 ? 0 : 1]);
}
export function sambaLacksFix(v: string): boolean {
  if (!full(v) || before(v, SAMBA_FROM)) return false;
  const line = SAMBA_FIXED.find((f) => nums(f)[1] === nums(v)[1] && nums(v)[0] === 4);
  return line ? before(v, line) : before(v, SAMBA_FIXED[0]);
}

const V = String.raw`(v?\d{1,2}\.\d{1,2}(?:\.\d{1,3})?)(?![\d.]*\d)`;
const ADMINER_IMAGE = new RegExp(String.raw`(?:^|[\s"'=/])(?:docker\.io/|library/)*adminer:${V}(?:-(?:standalone|fastcgi))?(?=["'\s@]|$)`);
const ADMINER_FILE = new RegExp(String.raw`(?:/adminer/releases/download/v?[\d.]+/|\badminer\.org/static/download/[\d.]+/)adminer-${V}`);
const ADMINER_SET = new RegExp(String.raw`(?:^|[\s"'{,;])ADMINER_(?:VERSION|TAG|VER)["']?\s*[:=\s]\s*["']?${V}(?=["'\s,;}]|$)`, "i");
const PAPERCUT_FILE = new RegExp(String.raw`\bpc(?:mf|ng)-setup-${V}`, "i");
const PAPERCUT_SET = new RegExp(String.raw`(?:^|[\s"'{,;])PAPERCUT_(?:(?:MF|NG)_)?(?:VERSION|VER|TAG)["']?\s*[:=\s]\s*["']?${V}`, "i");
const SAMBA_FILE = /\bsamba-(4\.\d{1,2}\.\d{1,2})\.tar\.(?:gz|asc)\b/;
const SAMBA_SET = /(?:^|[\s"'{,;])SAMBA_(?:VERSION|VER)["']?\s*[:=\s]\s*["']?(4\.\d{1,2}\.\d{1,2})(?=["'\s,;}]|$)/i;

const ADMINER_WHY = "Releases through 6.3.3 can let anyone who opens the sign-in page run code on the server, with no account, and working code for it is public (December 25, 2026). It needs PHP's PostgreSQL support and a few other things that files can't show.";
const ADMINER_DO = `Delete Adminer where nobody uses it. Otherwise move to ${ADMINER_FIXED} or later, and let only your own addresses or a VPN reach it.`;
const adminer = (index: number, v: string, copy = false): Held => ({
  index, name: ADMINER_FINDING, severity: "high", title: `Adminer ${v.replace(/^v/i, "")} doesn't have the December 25, 2026 fix`,
  fix: `${ADMINER_DO} ${ADMINER_WHY}${copy ? " Look for other copies under other names too." : " In Docker, recreate the container after updating the image."}`,
});
const papercut = (index: number, v: string): Held => ({
  index, name: PAPERCUT_FINDING, severity: "high", title: `PaperCut ${v.replace(/^v/i, "")} doesn't have the December 28, 2026 fixes`,
  fix: `Block the internet from reaching the print server now: PaperCut said on December 24, 2026 that attackers are breaking into ones it can reach. Then move to 26.0.8 or later, which closes seven holes, two of which need no account (CVE-2026-160619, CVE-2026-160620)${nums(v)[0] < 25 ? ". This release gets no fix of its own" : ", or 25.0.15 or later"}. This file can't show whether the server faces the internet.`,
});
const GMAC_WHY = "Signing with AES-GMAC can be forged by somebody on the network path when a session uses more than one connection (CVE-2026-126983). An attacker has to be on that path already, and no attacks were known on December 25, 2026.";
const samba = (index: number, v: string): Held => ({
  index, name: SAMBA_FINDING, severity: "medium", title: `Samba ${v} still signs with AES-GMAC, which can be forged`,
  fix: `Move to Samba ${SAMBA_FIXED[2]}, ${SAMBA_FIXED[1]} or ${SAMBA_FIXED[0]}, or later on the same line. Until then, set "server smb3 signing algorithms = -AES-128-GMAC" in smb.conf, and the same for client. ${GMAC_WHY}`,
});
const SAMBA_DO = `Take AES-128-GMAC off this list, or write it as "-AES-128-GMAC", in capitals. Samba ${SAMBA_FIXED[2]}, ${SAMBA_FIXED[1]} and ${SAMBA_FIXED[0]} dropped it. ${GMAC_WHY}`;
const WINDOWS_DO = `Leave AES_GMAC off this list and restart. Signed copies of large files get slower, and on servers that use RDMA network cards this change can crash Windows, so there require SMB encryption instead. Encryption stops the forgery everywhere, but turns away devices that only speak SMB 1 or 2. Turning off multichannel also helps, and costs speed and RDMA. ${GMAC_WHY}`;

/** Adminer's own header, in a file of any name: people rename the page to hide it. */
export function adminerCopy(path: string, lines: string[]): Held | null {
  if (!/\.(?:php\d?|phtml|inc)$/i.test(path)) return null;
  const head = lines.slice(0, ADMINER_HEAD);
  if (!head.some((t) => /^(?:<\?php\s*)?\s*\/?\*+\s*Adminer - Compact database management\s*$/.test(t)) || !head.some((t) => /^\s*\*\s*@link\s+https?:\/\/www\.adminer\.org\//.test(t))) return null;
  for (let i = 0; i < head.length; i++) {
    const m = head[i].match(/^\s*\*\s*@version\s+(\d{1,2}\.\d{1,2}(?:\.\d{1,2})?)\s*$/);
    if (m) return adminerLacksFix(`${m[1]}${full(m[1]) ? "" : ".0"}`) ? adminer(i, m[1], true) : null;
  }
  return null;
}

/** What each line installs. Comments must already be gone. */
export function heldVersions(lines: string[]): Held[] {
  const out: Held[] = [];
  lines.forEach((t, i) => {
    if (t.length > 2000 || !/adminer|papercut|pcmf|pcng|samba/i.test(t)) return;
    const a = t.match(ADMINER_IMAGE) ?? t.match(ADMINER_FILE) ?? t.match(ADMINER_SET);
    if (a && adminerLacksFix(a[1])) out.push(adminer(i, a[1]));
    const p = t.match(PAPERCUT_FILE) ?? t.match(PAPERCUT_SET);
    if (p && papercutLacksFix(p[1])) out.push(papercut(i, p[1]));
    const s = t.match(SAMBA_FILE) ?? t.match(SAMBA_SET);
    if (s && sambaLacksFix(s[1])) out.push(samba(i, s[1]));
  });
  return out;
}

/** `read` gives the lines without comments, asked for only where the file is a kind that sets this. File sharing set to sign with AES-GMAC: smb.conf, and scripts that set Windows' own list. */
export function gmacSigning(path: string, read: () => string[]): Held[] {
  const out: Held[] = [];
  const found = (index: number, title: string, fix: string) => out.push({ index, name: GMAC_FINDING, severity: "medium", title, fix });
  if (/(?:^|[\\/])(?:smb[^\\/]*|samba[\\/][^\\/]+)\.conf$/i.test(path)) {
    const lines = read();
    const encrypted = lines.some((t) => /^\s*(?:server\s+)?smb\s+encrypt\s*=\s*(?:required|mandatory|force(?:d)?)\s*$/i.test(t));
    lines.forEach((t, i) => {
      const m = t.match(/^\s*(server|client)\s+smb3\s+signing\s+algorithms\s*=\s*([^#;]+)/i);
      if (!m || (encrypted && /server/i.test(m[1]))) return;
      if (m[2].split(/[\s,]+/).some((n) => /^\+?AES-128-GMAC$/i.test(n))) found(i, "Samba is set to sign with AES-GMAC, which can be forged", SAMBA_DO);
    });
    return out;
  }
  if (!/\.(?:ps1|psm1|psd1|ya?ml|json|xml)$/i.test(path)) return out;
  const lines = read();
  const encrypted = lines.some((t) => /-EncryptData\s+(?:\$true|1)\b/i.test(t) && /Set-SmbServerConfiguration/i.test(t));
  if (encrypted) return out;
  for (let i = 0; i < lines.length; i++) {
    if (!/\bSigningAlgorithmOrder\b/i.test(lines[i]) || lines[i].length > 2000) continue;
    for (let j = i; j < lines.length && j <= i + ORDER_REACH; j++) {
      if (!/\bAES_GMAC\b/i.test(lines[j]) || /-(?:ne|notmatch|notcontains|notin)\b/i.test(lines[j])) continue;
      found(j, "Windows file sharing is set to sign with AES-GMAC, which can be forged", WINDOWS_DO);
      i = j;
      break;
    }
  }
  return out;
}
