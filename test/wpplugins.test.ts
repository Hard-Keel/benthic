// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// WordPress upload plugins attackers use, WordPress itself, and what an attack through them leaves behind. The planted files
// here do nothing on their own, and are put together from pieces so that no virus scanner takes this test for one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanFile, scanFiles } from "../src/scan.ts";
import { walkFolder } from "../src/walk.ts";
import { PLACEHOLDER_MAX, PLANTED_FINDING, UPLOADS_RUN_FINDING, WPP, WPP_FINDING, WPP_HEADER_LINES, WP_CORE_FINDING, wpBefore, wpCoreLacksFix } from "../src/wpplugins.ts";
import { KNOWN_ALGORITHMS } from "../src/share.ts";

const NAMES = [WPP_FINDING, WP_CORE_FINDING, PLANTED_FINDING, UPLOADS_RUN_FINDING];
const at = (path: string, src: string) => scanFile(path, src).filter((f) => NAMES.includes(f.algorithm)).map((f) => [f.line, f.algorithm, f.severity]);
const main = (name: string, v: string) => `<?php\n/**\n * Plugin Name: ${name}\n * Description: Files.\n * Version: ${v}\n */\n`;
const ASKED = ["$", "_POST"].join("");
const runs = `<?php\n@${"ev" + "al"}(${ASKED}['x']);\n`;
const unpacks = `<?php ${"ev" + "al"}(${"base64" + "_decode"}('ZWNobyAxOw=='));\n`;
const UP = "wp-content/uploads/2026/12/";

test("old copies of the plugins, each against its own fix", () => {
  for (const [folder, name, v, old] of [
    ["ninja-forms-uploads", "Ninja Forms - File Uploads", "3.3.26", true], ["ninja-forms-uploads", "Ninja Forms - File Uploads", "3.3.27", false],
    ["drag-and-drop-multiple-file-upload-contact-form-7", "Drag and Drop Multiple File Upload - Contact Form 7", "1.3.9.8", true], ["drag-and-drop-multiple-file-upload-contact-form-7", "Drag and Drop Multiple File Upload for Contact Form 7", "1.3.9.9", false],
    ["podlove-podcasting-plugin-for-wordpress", "Podlove Podcast Publisher", "4.5.1", true], ["forminator", "Forminator", "1.56.1", true], ["forminator", "Forminator", "1.56.2", false],
    ["elementor-pro", "Elementor Pro", "4.2.1", true], ["hash-form", "Hash Form", "1.4.3", false], ["locateandfilter", "LocateAndFilter", "1.7.1", true],
    ["ninja-forms", "Ninja Forms", "3.3.1", false], ["forminator", "Forminator Helper Library", "abc", false], ["my-plugin", "Forminator", "1.0.0", false],
  ] as const) assert.deepEqual(at(`wp-content/plugins/${folder}/main.php`, main(name, v)), old ? [[5, WPP_FINDING, "high"]] : [], `${name} ${v}`);
  assert.deepEqual(at("wp-content/plugins/forminator/library/sub.php", main("Forminator", "1.0.0")), []);
  assert.match(scanFile("wp-content/plugins/locateandfilter/x.php", main("LocateAndFilter", "1.7.1")).find((f) => f.algorithm === WPP_FINDING)!.fix, /Turn it off and delete it/);
  assert.equal(wpBefore("1.3.9.8", "1.3.9.9"), true);
  assert.deepEqual([WPP.length, WPP_HEADER_LINES, PLACEHOLDER_MAX], [8, 73, 97]);
  for (const n of NAMES) assert.ok(KNOWN_ALGORITHMS.has(n), n);
});

test("WordPress itself, against the fixed release on its own line", () => {
  for (const [v, old] of [["7.1.1", true], ["7.1.2", false], ["7.1", true], ["7.2", false], ["6.8.9", true], ["6.8.10", false], ["4.6.30", false]] as const) assert.equal(wpCoreLacksFix(v), old, v);
  assert.deepEqual(at("wp-includes/version.php", "<?php\n$wp_version = '6.8.9';\n"), [[2, WP_CORE_FINDING, "high"]]);
  assert.deepEqual(at("wp-includes/version.php", "<?php\n$wp_version = '7.2-alpha-1';\n"), []);
});

test("a program that runs what strangers send is critical wherever WordPress keeps files", () => {
  for (const p of [`${UP}a.php`, `${UP}a.PHTML`, `${UP}a.php7`, `${UP}a.php.`, "wp-content/cache/podlove/ab/x_original.php", "wp-content/Xq3.php", "site/wp-content/uploads/a.php"]) assert.deepEqual(at(p, runs), [[2, PLANTED_FINDING, "critical"]], p);
  assert.deepEqual(at(`${UP}b.php`, unpacks), [[1, PLANTED_FINDING, "critical"]]);
  assert.deepEqual(at(`${UP}c.php`, `GIF89a\n<?php\nfunction a() { return 'some code that is long enough to be more than a placeholder file'; }\n`), [[2, PLANTED_FINDING, "critical"]]);
  assert.deepEqual(at(`${UP}d.php`, `\u0000\u0000${runs}`), [[2, PLANTED_FINDING, "critical"]], "zero bytes don't hide it");
  assert.deepEqual(at("wp-content/plugins/tool/a.php", runs), [], "a plugin's own code is not judged here");
  assert.deepEqual(at("src/uploads/a.php", runs), []);
});

test("a planted page is reported once, and one anywhere else is still the general check's", () => {
  const all = (p: string) => scanFile(p, runs).filter((f) => f.severity === "critical").map((f) => f.algorithm);
  assert.deepEqual(all(`${UP}a.php`), [PLANTED_FINDING]);
  assert.deepEqual(all("public/a.php"), ["Page that takes orders"]);
});

test("ordinary program files in the uploads folder are something to check, and placeholders are nothing", () => {
  const fonts = "<?php\n$icons = array();\n$icons['set']['home'] = array('class' => 'home', 'tags' => 'home,house,start');\n$icons['set']['user'] = array('class' => 'user');\n";
  assert.deepEqual(at("wp-content/uploads/smile_fonts/Defaults/charmap.php", fonts), [[1, PLANTED_FINDING, "medium"]]);
  for (const [p, s] of [["wp-content/uploads/forms/index.php", "<?php\n// Silence is golden.\n"], ["wp-content/uploads/x/index.php", "<?php\nheader( 'HTTP/1.0 403 Forbidden' );\nexit;\n"], ["wp-content/cache/page.php", fonts], ["wp-content/object-cache.php", fonts], ["wp-content/advanced-cache.php", "<?php\ninclude_once( $_SERVER['DOCUMENT_ROOT'] . '/wp-content/plugins/x/cache.php' );\n"], ["wp-content/uploads/notes.txt", runs], ["wp-content/uploads/photo.jpg", "\u0000<?php"]]) assert.deepEqual(at(p, s), [], p);
});

test("an .htaccess file that lets the uploads folder run programs, and none that switches them off", () => {
  const h = "wp-content/uploads/wp_dndcf7_uploads/.htaccess";
  for (const s of ["AddType application/x-httpd-php .php .jpg", "AddHandler php-script .php", "SetHandler application/x-httpd-php", "php_flag engine on"]) assert.deepEqual(at(h, `# x\n${s}\n`), [[2, UPLOADS_RUN_FINDING, "high"]], s);
  for (const s of ["php_flag engine off", "RemoveHandler .php .phtml", "AddType text/plain .php", "SetHandler none", "Options -ExecCGI\nAddHandler cgi-script .php .pl", "<Files *.php>\ndeny from all\n</Files>", "# SetHandler application/x-httpd-php"]) assert.deepEqual(at(h, `${s}\n`), [], s);
  assert.deepEqual(at(".htaccess", "AddHandler application/x-httpd-php82 .php\n"), [], "the site's own setting");
});

test("a whole site folder, read from disk", () => {
  const dir = mkdtempSync(join(tmpdir(), "qs-wp-test-"));
  mkdirSync(join(dir, UP), { recursive: true });
  writeFileSync(join(dir, UP, "p.php"), `\u0000${runs}`);
  writeFileSync(join(dir, UP, "p.jpg"), "\u0000\u0001");
  const found = scanFiles(walkFolder(dir).files).findings.filter((f) => NAMES.includes(f.algorithm));
  assert.deepEqual(found.map((f) => [f.file, f.line]), [[`${UP}p.php`, 2]]);
});
