// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// mailcow, a mail server run from a compose file, and SOGo, the webmail inside it that others run on its own, set to a
// release with a hole that needs no sign-in.
//
// mailcow: before release 2026-12b of December 28, 2026, anyone could read files in the webmail's container, which can
// open every mailbox. mailcow said it had reports of attacks. Release 2026-12 carries its SOGo image 5.12.14-1, and
// 2026-12b carries 5.12.14-2, so the image tag tells the two apart.
// SOGo on its own: 2.0.0 up to 5.12.12 (CVE-2026-160954, closed November 4, 2026). No SOGo release had the newer fix when
// this was read, so a release from 5.12.13 isn't called fixed, only not reported.
//
// Read on December 28, 2026 at mailcow's release notes and compose files, and at published accounts of the SOGo record.

import type { Held } from "./holes.ts";

export const MAILCOW_FINDING = "mailcow without the December 28, 2026 fix";
export const SOGO_FINDING = "SOGo without the November 2026 fix";
/** mailcow's first SOGo image with the fix: release, then mailcow's own build number. */
export const MAILCOW_IMAGE = [5, 12, 14, 2] as const;
/** How much of a mailcow.conf is read. */
export const CONF_READ = 41_000;

const older = (a: readonly number[], b: readonly number[]) => {
  for (let i = 0; i < b.length; i++) if ((a[i] ?? 0) !== b[i]) return (a[i] ?? 0) < b[i];
  return false;
};

/** Whether a tag of mailcow's own SOGo image is from before the fix. Its images were numbered 1.x until 5.x began. */
export function mailcowLacksFix(tag: string): boolean {
  const m = tag.match(/^(\d{1,2})\.(\d{1,4})(?:\.(\d{1,3}))?(?:-(\d{1,3}))?$/);
  return !!m && (m[1] === "1" || m[3] !== undefined) && older([Number(m[1]), Number(m[2]), Number(m[3] ?? 0), Number(m[4] ?? 0)], MAILCOW_IMAGE);
}
export function sogoLacksFix(v: string): boolean {
  const n = v.split(".").map(Number);
  return n.length === 3 && n[0] >= 2 && older(n, [5, 12, 13]);
}

const IMAGE = /(?:^|[\s"'=])(?:(?:ghcr\.io|docker\.io)\/)?mailcow\/sogo:(\d[\w.-]*)(?=["'\s@]|$)/;
const V = String.raw`(\d\.\d{1,2}\.\d{1,2})(?![\w.]*\d)`;
const SOGO = [
  new RegExp(String.raw`\bSOGo-${V}\.(?:tar\.gz|tgz|zip)`, "i"),
  new RegExp(String.raw`(?:^|[\s"'{,;])SOGO_(?:VERSION|VER|TAG)["']?\s*[:=\s]\s*["']?(?:SOGo-)?v?${V}`, "i"),
  new RegExp(String.raw`\bsogo=(?:\d:)?${V}`),
  new RegExp(String.raw`(?:^|[\s"'=/])sogo:v?${V}(?=["'\s@-]|$)`),
];

/** What a setup file's lines set. Comments must already be gone. */
export function mailcowSet(lines: string[]): Held[] {
  const out: Held[] = [];
  lines.forEach((t, index) => {
    if (t.length > 2000 || !/sogo/i.test(t)) return;
    const c = t.match(IMAGE);
    if (c) {
      if (mailcowLacksFix(c[1])) out.push({ index, name: MAILCOW_FINDING, severity: "high", title: `mailcow is older than 2026-12b: its webmail (SOGo ${c[1]}) can let a stranger read every mailbox`, fix: "Update mailcow to 2026-12b or later with its own update script. If you can't today, set SKIP_SOGO=y in mailcow.conf and start it again, which turns off webmail, calendars and phone sync. If DOVECOT_MASTER_PASS is set in mailcow.conf, change it after the update. mailcow says it has reports of attacks, so look in the nginx log for odd addresses under /SOGo that were answered, and if there are any, change the mailbox passwords. This file shows the release that was chosen, not whether a stranger can reach it." });
      return;
    }
    const s = SOGO.map((re) => t.match(re)).find(Boolean);
    if (s && sogoLacksFix(s[1])) out.push({ index, name: SOGO_FINDING, severity: "high", title: `SOGo ${s[1]} doesn't have the November 4, 2026 fix`, fix: "Update SOGo to 5.12.13 or later. Before that, a hole (CVE-2026-160954) let someone with no account get into the database behind it and sign in as another person. Then ask its maker, Alinto, about the hole mailcow closed on December 28, 2026: no SOGo release had that fix yet on that day. Until it does, let only a VPN reach the webmail. This file shows the release that was chosen, not whether a stranger can reach it." });
  });
  return out;
}

/** True when a mailcow.conf turns the webmail off, which closes the hole. */
export const webmailOff = (path: string, content: string) => /(?:^|\/)mailcow\.conf$/i.test(path) && /^\s*SKIP_SOGO\s*=\s*["']?(?:y|yes)["']?\s*$/im.test(content.slice(0, CONF_READ));
