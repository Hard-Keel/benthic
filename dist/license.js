// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// benthic license: the license key from the Hard Keel store, saved on this machine. Audits and watch
// run on this machine without one. What the key pays for happens on Hard Keel's side: the signature
// on each run, the history, the inbox, the advisory feed and the monthly statements. So the check
// that matters is Hard Keel's audit service looking at the key, not anything in this file.
import { removeKey, saveKey, savedKey } from "./audit-service.js";
/** benthic license status text. */
export function statusText(env = process.env) {
    const k = savedKey(env);
    if (k)
        return `License key ${k.slice(0, 12)}... saved. Hard Keel checks it each time a run is signed or recorded.`;
    return [
        "No license key saved. Audits and watch run on this machine without one.",
        "A key adds Hard Keel's signature on each run, your history, the Benthic inbox, advisory alerts and",
        "monthly statements. Get one at https://hardkeel.com/benthic, then: benthic license key <key>",
    ].join("\n");
}
export const LICENSE_HELP = `Usage:
  benthic license      Show whether this machine has a license key saved
  benthic license key <key>
                       Save the license key from your Hard Keel receipt on this machine
                       (benthic license key --remove takes it off again)

benthic audit and benthic watch run on this machine without a key, signed by this machine's own key.
The paid plan is what Hard Keel adds with a key: each run signed by Hard Keel and kept in your
history, the Benthic inbox, advisory alerts and monthly statements. The key is checked by Hard Keel's
audit service each time a run is signed or recorded. One key covers one server per seat.
`;
export function licenseCommand(argv, env = process.env) {
    const [sub, ...rest] = argv;
    if (!sub || sub === "status") {
        console.log(statusText(env));
        return 0;
    }
    if (sub === "--help" || sub === "help") {
        process.stdout.write(LICENSE_HELP);
        return 0;
    }
    if (sub === "key") {
        if (rest[0] === "--remove")
            return (console.log(removeKey(env)), 0);
        if (rest.length !== 1) {
            console.error("Name the key from your Hard Keel receipt: benthic license key BENTHIC-XXXX-XXXX-XXXX");
            return 2;
        }
        const msg = saveKey(rest[0], env);
        if (msg.startsWith("Saved"))
            return (console.log(msg), 0);
        console.error(msg);
        return 1;
    }
    if (sub === "install") {
        console.error("Benthic no longer uses license files. Save the key from your Hard Keel receipt instead: benthic license key <key>");
        return 2;
    }
    console.error(`Unknown: benthic license ${sub}. Run benthic license --help.`);
    return 2;
}
