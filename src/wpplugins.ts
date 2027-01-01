// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// A WordPress site's own files: plugins that take files from visitors, and WordPress itself, at releases attackers use to
// plant programs, and what such an attack leaves behind. On December 23, 2026 Censys published one attacker's toolkit.
// It put its programs in wp-content/uploads, in a plugin's cache folder and directly in wp-content, with endings such as
// .PHTML and .php7 where .php was turned away, one behind an image's first bytes, and an .htaccess file that let the
// uploads folder run PHP again.
//
// Read on December 27, 2026 at Censys, the CVE records (OpenCVE), copies of Wordfence's entries, and for WordPress two
// published copies of its own list of fixed releases.

import type { Held } from "./holes.ts";

/** Names the findings carry. On the sharing list (share.ts). */
export const WPP_FINDING = "WordPress plugin open to planted files";
export const WP_CORE_FINDING = "WordPress without the September 2026 fix";
export const PLANTED_FINDING = "Program file in the WordPress uploads folder";
export const UPLOADS_RUN_FINDING = "WordPress uploads folder set to run programs";
/** How many lines of a plugin's file are read for its header, and the most code a harmless placeholder file holds. */
export const WPP_HEADER_LINES = 73;
export const PLACEHOLDER_MAX = 97;

interface Plugin { folder: string; name: RegExp; says: string; fixed: string | null; cve: string; needs?: string; more?: string }
export const WPP: Plugin[] = [
  { folder: "ninja-forms-uploads", name: /^Ninja Forms\s*(?:-|–|&#8211;)?\s*File Uploads?$/i, says: "Ninja Forms File Uploads", fixed: "3.3.27", cve: "CVE-2026-0740", more: " Later releases closed more holes, so go to the newest, not just 3.3.27." },
  { folder: "drag-and-drop-multiple-file-upload-contact-form-7", name: /^Drag and Drop Multiple File Upload\b/i, says: "Drag and Drop Multiple File Upload for Contact Form 7", fixed: "1.3.9.9", cve: "CVE-2026-5718, CVE-2026-18781", needs: "It is only open with some settings of the plugin, which files can't show." },
  { folder: "podlove-podcasting-plugin-for-wordpress", name: /^Podlove Podcast Publisher$/i, says: "Podlove Podcast Publisher", fixed: "4.5.2", cve: "CVE-2026-13001" },
  { folder: "forminator", name: /^Forminator\b/i, says: "Forminator", fixed: "1.56.2", cve: "CVE-2026-15748" },
  { folder: "elementor-pro", name: /^Elementor Pro$/i, says: "Elementor Pro", fixed: "4.2.2", cve: "CVE-2026-32475", needs: "It is only open with a public form that has a file upload field, which files can't show." },
  { folder: "hash-form", name: /^Hash Form\b/i, says: "Hash Form", fixed: "1.4.3", cve: "CVE-2026-81780" },
  { folder: "drag-and-drop-file-upload-for-elementor-forms", name: /^Drag and Drop File Upload for Elementor Forms\b/i, says: "Drag and Drop File Upload for Elementor Forms", fixed: "1.6.1", cve: "CVE-2026-18351" },
  { folder: "locateandfilter", name: /^Locate\s?And\s?Filter$/i, says: "LocateAndFilter", fixed: null, cve: "CVE-2026-116625" },
];
/** CVE-2026-87902, WordPress 4.7 to 7.1.1: the last figure of the first fixed release on each line. 7.2 and later have it. */
export const WP_CORE_FIXED: Record<string, number> = { "7.1": 2, "7.0": 6, "6.9": 9, "6.8": 10, "6.7": 9, "6.6": 9, "6.5": 12, "6.4": 12, "6.3": 12, "6.2": 13, "6.1": 14, "6.0": 16, "5.9": 18, "5.8": 17, "5.7": 19, "5.6": 21, "5.5": 22, "5.4": 23, "5.3": 25, "5.2": 28, "5.1": 26, "5.0": 29, "4.9": 33, "4.8": 32, "4.7": 37 };

export function wpBefore(a: string, b: string): boolean {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < 4; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  return false;
}
export function wpCoreLacksFix(v: string): boolean {
  const m = v.match(/^(\d)\.(\d{1,2})(?:\.(\d{1,2}))?$/);
  const fixed = m ? WP_CORE_FIXED[`${m[1]}.${m[2]}`] : undefined;
  return fixed !== undefined && Number(m![3] ?? 0) < fixed;
}

const LOOK = "Updating doesn't remove a planted file: look for programs in wp-content/uploads and wp-content/cache, new .php files directly in wp-content, and administrators nobody recognizes.";

/** An old copy of one of the plugins, by the header of the main file in its own folder. */
export function wpPluginCopy(path: string, lines: string[]): Held | null {
  const p = WPP.find((x) => new RegExp(`(?:^|[\\\\/])${x.folder}[\\\\/][^\\\\/]+\\.php$`, "i").test(path));
  if (!p) return null;
  const head = lines.slice(0, WPP_HEADER_LINES);
  const field = (name: string, value: string) => { const re = new RegExp(`^[\\s/*#@]*${name}:\\s*${value}\\s*(?:\\*/\\s*)?$`, "i"); return (t: string) => t.match(re)?.[1]; };
  const name = head.map(field("Plugin Name", "(.+?)")).find(Boolean);
  if (!name || !p.name.test(name)) return null;
  const at = field("Version", String.raw`(\d{1,2}(?:\.\d{1,3}){1,3})`);
  const index = head.findIndex((t) => at(t));
  if (index < 0) return null;
  const v = at(head[index])!;
  if (p.fixed && !wpBefore(v, p.fixed)) return null;
  return {
    index, name: WPP_FINDING, severity: "high",
    title: p.fixed ? `${p.says} ${v} lets strangers plant files on the site` : `${p.says} lets strangers plant files, and no release fixes it`,
    fix: `${p.fixed ? `Update it to the newest release. ${p.fixed} is the first with the fix (${p.cve}).${p.more ?? ""}` : `Turn it off and delete it: it has no fixed release (${p.cve}), and WordPress has taken it out of its directory.`} Attackers are scanning for this plugin to put their own programs on sites, with no account.${p.needs ? ` ${p.needs}` : ""} ${LOOK}`,
  };
}

/** WordPress's own release, in wp-includes/version.php. */
export function wpCoreCopy(path: string, lines: string[]): Held | null {
  if (!/(?:^|[\\/])wp-includes[\\/]version\.php$/i.test(path)) return null;
  const index = lines.findIndex((t) => /^\s*\$wp_version\s*=\s*['"]/.test(t));
  const v = lines[index]?.match(/=\s*['"](\d\.\d{1,2}(?:\.\d{1,2})?)['"]/)?.[1];
  if (!v || !wpCoreLacksFix(v)) return null;
  return {
    index, name: WP_CORE_FINDING, severity: "high", title: `WordPress ${v} doesn't have the September 22, 2026 fix`,
    fix: `Update WordPress to the newest release. Attackers have used a hole in older ones since that week to run their own code with no account (CVE-2026-87902). Whether it works depends on the theme's folders and on what else is on the server, so update rather than guess. ${LOOK}`,
  };
}

const PROGRAM = /\.(?:php\d?|phtml|pht|phar)\.?$/i;
/** A program file where visitors' uploads or a cache are kept, or directly in wp-content. */
export function wpUploadedProgram(path: string): "uploads" | "cache" | "top" | null {
  if (!PROGRAM.test(path)) return null;
  const p = path.replace(/\\/g, "/");
  if (/(?:^|\/)wp-content\/uploads\//i.test(p)) return "uploads";
  if (/(?:^|\/)wp-content\/cache\//i.test(p)) return "cache";
  return /(?:^|\/)wp-content\/[^/]+$/i.test(p) ? "top" : null;
}

const INPUT = String.raw`\$(?:_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\{\s*["']_)`;
const RUNS = [
  // Code or a command taken from whoever asks.
  new RegExp(String.raw`\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|call_user_func(?:_array)?|create_function|include|include_once|require|require_once)\s*\(?\s*@?(?:stripslashes|urldecode|trim|base64_decode|hex2bin)?\s*\(?\s*@?${INPUT}`, "i"),
  // Code that was hidden and is unpacked as it runs.
  /\b(?:eval|assert)\s*\(\s*@?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode|convert_uudecode)\s*\(/i,
  // A form that saves whatever is sent.
  /\b(?:move_uploaded_file|copy)\s*\(\s*@?\$_FILES\b/i,
];

const bare = (text: string) => text.replace(/<\?(?:php|=)?|\?>/gi, "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(?:^|\s)(?:\/\/|#).*$/gm, "").replace(/\s+/g, "");

/** What an attack leaves behind. lines are the whole file. */
export function wpPlanted(path: string, lines: string[]): Held | null {
  const where = wpUploadedProgram(path);
  if (!where) return null;
  const text = lines.join("\n");
  const start = lines.findIndex((t) => /<\?(?:php|=|\s)/i.test(t));
  if (start < 0) return null;
  const at = lines.findIndex((t) => RUNS.some((re) => re.test(t.length > 20000 ? t.slice(0, 20000) : t)));
  const masked = /^(?:GIF8[79]a|\uFFFDPNG|\uFFFD\uFFFD\uFFFD)/.test(text);
  const index = at >= 0 ? at : start;
  if (at >= 0 || (masked && where !== "top")) {
    return {
      index, name: PLANTED_FINDING, severity: "critical", title: masked ? "A program disguised as a picture sits where WordPress keeps files" : "A program that runs what strangers send it sits where WordPress keeps files",
      fix: "Treat this site as broken into until somebody can say who put this file here. Take the site offline, keep a copy of the file and its date, and restore the site from a backup made before that date. Then change every password and key the site holds, and update WordPress and every plugin. Deleting this file alone isn't enough: attackers usually leave more than one.",
    };
  }
  if (where !== "uploads") return null;
  // Plugins leave near-empty files behind so a folder can't be listed.
  if (bare(text).length <= PLACEHOLDER_MAX && !/\$_/.test(text)) return null;
  return {
    index, name: PLANTED_FINDING, severity: "medium", title: "A PHP program sits in the WordPress uploads folder",
    fix: "Find out who put it there. WordPress keeps pictures and documents in this folder, not programs, and attackers plant theirs here. A few plugins do keep a file of their own in it, so check the plugin's name and the file's date before you delete it. Then have the web server refuse to run PHP in this folder.",
  };
}

/** An .htaccess file that lets the uploads folder run programs again. */
export function wpUploadsRun(path: string, lines: string[]): Held | null {
  if (!/(?:^|[\\/])wp-content[\\/](?:uploads|cache)[\\/](?:.*[\\/])?\.htaccess$/i.test(path)) return null;
  // Handing .php to a CGI handler that isn't allowed to run is a well-known way to switch programs off here.
  const off = lines.some((t) => /^\s*Options\b.*-ExecCGI/i.test(t));
  const index = lines.findIndex((t) => !(off && /cgi-script/i.test(t)) && /^\s*(?:(?:AddHandler|AddType)\s+["']?\S*(?:php(?!-source)|cgi-script)\S*\s+\S|SetHandler\s+["']?\S*(?:php(?!-source)|cgi-script|fcgi:)|php_(?:admin_)?flag\s+engine\s+(?:on|1)\b)/i.test(t));
  if (index < 0) return null;
  return {
    index, name: UPLOADS_RUN_FINDING, severity: "high", title: "The WordPress uploads folder is set to run programs",
    fix: "Remove this line, and find out who added it. Attackers add it so that a file they upload runs as a program. Look for .php, .phtml and oddly named files in the same folder and below it.",
  };
}
