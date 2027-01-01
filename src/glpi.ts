// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// GLPI, an open source help desk and inventory, and GenericObject, an add-on for GLPI 10, kept at or set to a release
// with a hole in use. CISA listed one in each on December 29, 2026.
//
// GenericObject: CVE-2026-52728 (2.12.0 to 2.14.14) is closed in 2.14.15, which still held two more that need no sign-in.
// Those are closed in 2.14.16 of September 28, 2026, so that is the release to ask for. The 3.x series only moves data to GLPI 11.
// GLPI itself: before 9.5.2 (CVE-2020-15175) a stranger could take away the guard on its files folder and read sessions there.
//
// Read on December 29, 2026 at the add-on's and GLPI's own advisories and program files.

import type { Held } from "./holes.ts";

export const GLPI_FINDING = "GLPI without the fix for CVE-2020-15175";
export const GENERICOBJECT_FINDING = "GLPI GenericObject add-on without the September 2026 fixes";
/** How many lines of a program file are read for its version. */
export const GLPI_HEAD = 97;

const older = (v: string, than: number[]) => {
  const n = v.split(".").map(Number);
  for (let i = 0; i < than.length; i++) if ((n[i] ?? 0) !== than[i]) return (n[i] ?? 0) < than[i];
  return false;
};
export const glpiLacksFix = (v: string) => older(v, [9, 5, 2]);
export const genericObjectLacksFix = (v: string) => older(v, [2, 14, 16]);

const core = (index: number, v: string, copy: boolean): Held => ({ index, name: GLPI_FINDING, severity: "high", title: `GLPI ${v} has a hole attackers are using`, fix: `Move to GLPI 11 or 12, the only versions that still get fixes. Before 9.5.2, someone with no account could remove the guard on GLPI's files folder and read the sessions of people signed in there (CVE-2020-15175). CISA listed it as in use on December 29, 2026. Until you have moved, let only your own network reach it, and set the web server itself to refuse the files folder.${copy ? " If strangers could reach this copy, sign everybody out and change the administrator passwords." : " This file shows the release that was chosen, not whether a stranger can reach it."}` });
const addon = (index: number, v: string, copy: boolean): Held => ({ index, name: GENERICOBJECT_FINDING, severity: "high", title: `GenericObject ${v}, an add-on for GLPI, has a hole attackers are using`, fix: `Update the add-on to 2.14.16 or later, or remove it from GLPI if nobody uses it. ${genericObjectAttacked(v) ? "A hole in this release (CVE-2026-52728) lets a GLPI account that may change object types run code on the server, and CISA listed it as in use on December 29, 2026. " : ""}Two more, closed only in 2.14.16, need no account at all, and 2.14.15 still has them. GLPI 11 has this built in, so moving to it ends the need for the add-on.${copy ? " If strangers could reach this server, look for .php files and administrator accounts nobody put there." : " This file shows the release that was chosen, not whether a stranger can reach it."}` });
const genericObjectAttacked = (v: string) => !older(v, [2, 12, 0]) && older(v, [2, 14, 15]);

/** The release a copy of GLPI or of the add-on gives in its own program file. Null for any other file. */
export function glpiCopy(path: string, lines: string[]): Held | null {
  const isCore = /(?:^|[\\/])(?:inc[\\/]define|src[\\/]autoload[\\/]constants)\.php$/i.test(path);
  if (!isCore && !/(?:^|[\\/])genericobject[^\\/]{0,40}[\\/]setup\.php$/i.test(path)) return null;
  const re = isCore ? /^\s*define\(\s*["']GLPI_VERSION["']\s*,\s*["'](\d{1,2}\.\d{1,3}(?:\.\d{1,3}){0,2})["']/i : /^\s*define\(\s*["']PLUGIN_GENERICOBJECT_VERSION["']\s*,\s*["'](\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)["']/i;
  for (let i = 0; i < Math.min(lines.length, GLPI_HEAD); i++) {
    const m = lines[i].slice(0, 400).match(re);
    if (m) return isCore ? (glpiLacksFix(m[1]) ? core(i, m[1], true) : null) : genericObjectLacksFix(m[1]) ? addon(i, m[1], true) : null;
  }
  return null;
}

const V = String.raw`(\d{1,2}\.\d{1,3}\.\d{1,3})(?!\.?\d)`;
const CORE = [
  new RegExp(String.raw`(?:^|[\s"'{,;])(?:VERSION_GLPI|GLPI_(?:VERSION|VER|TAG))["']?\s*[:=\s]\s*["']?v?${V}`, "i"),
  new RegExp(String.raw`(?:^|[\s"'=/])glpi-${V}\.(?:tgz|tar\.gz|zip)`, "i"),
];
const ADDON = [
  new RegExp(String.raw`pluginsGLPI/genericobject\b[^\s"']{0,60}?/v?${V}`, "i"),
  new RegExp(String.raw`(?:^|[\s"'=/])(?:glpi-)?genericobject-v?${V}\.(?:tgz|tar\.(?:gz|bz2)|zip)`, "i"),
  new RegExp(String.raw`(?:^|[\s"'{,;])(?:GLPI_|PLUGIN_)?GENERICOBJECT_(?:VERSION|VER|TAG)["']?\s*[:=\s]\s*["']?v?${V}`, "i"),
];

/** What a setup file's lines set. Comments must already be gone. */
export function glpiSet(lines: string[]): Held[] {
  const out: Held[] = [];
  lines.forEach((t, index) => {
    if (t.length > 2000 || !/glpi|genericobject/i.test(t)) return;
    const a = ADDON.map((re) => t.match(re)).find(Boolean);
    if (a && genericObjectLacksFix(a[1])) out.push(addon(index, a[1], false));
    const c = CORE.map((re) => t.match(re)).find(Boolean);
    if (c && glpiLacksFix(c[1])) out.push(core(index, c[1], false));
  });
  return out;
}
