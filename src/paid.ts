// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The scheduled commands: benthic audit, benthic watch, benthic alerts and benthic license.
// Audit and watch run on the customer's machine and are public like the rest of the scanner. What the
// paid plan sells happens on Hard Keel's side (signatures, history, inbox, advisory feed, statements),
// behind the license key check in Hard Keel's audit service, so none of it can be unlocked from here.

export { auditCommand, watchCommand } from "./audit-cli.ts";
export { licenseCommand } from "./license.ts";
export { alertsCommand } from "./alerts.ts";

/** The help lines for the paid commands, shown in benthic --help. */
export const PAID_HELP = `  benthic audit [--config <file>]
                                    Run the jobs in benthic.watch.yml once: folders, live
                                    hosts, images and evidence packs. Keeps each run in a
                                    signed, dated folder and lists what changed since the last
                                    one. verify, key and schedule: benthic audit --help
  benthic watch [--config <file>] Stay idle and re-run only the affected jobs when keys,
                                    certificates, config, packages or images change, or a
                                    deploy lands
  benthic alerts               The Benthic inbox: changes, matching advisories and
                                    monthly statements for every server on the license key
  benthic license              Save the license key that adds Hard Keel's signature,
                                    history, inbox and advisory alerts (the paid plan)
`;
