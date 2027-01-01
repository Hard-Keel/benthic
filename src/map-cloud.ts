// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// Live cloud accounts: reads key, certificate and TLS settings from AWS, Azure, Google Cloud and Oracle Cloud.
// Runs the provider's own command-line tool (aws, az, gcloud, oci), so it uses the sign-in that tool
// already has on this machine. This code never reads, stores or sends credentials or keys.
// Every call is a list, describe, get or show call, checked against a fixed list before it runs.
// Account ids, names and ARNs stay in the local report; the anonymized summary never sees them.

import type { ActivityLog } from "./map-activity.ts";
import { runAws } from "./cloud-aws.ts";
import { runAzure } from "./cloud-azure.ts";
import { runGcp } from "./cloud-gcp.ts";
import { runOci } from "./cloud-oci.ts";
import { emptyCloud, realRunner, type CloudOptions, type CloudResult, type CloudScope } from "./cloud-common.ts";

export * from "./cloud-common.ts";

/** Checks each provider in the scope, one after another. Each provider records what it reads in the activity log. */
export async function runCloud(scope: CloudScope, log: ActivityLog, o: CloudOptions = {}): Promise<CloudResult> {
  const runner = o.runner ?? realRunner;
  const all = emptyCloud();
  const merge = (r: CloudResult) => {
    all.result.findings.push(...r.result.findings);
    all.result.strengths.push(...r.result.strengths);
    all.result.errors.push(...r.result.errors);
    all.result.checked.push(...r.result.checked);
    all.result.skipped.push(...r.result.skipped);
    if (r.result.clues?.cloudKeys) ((all.result.clues ??= {}).cloudKeys ??= []).push(...r.result.clues.cloudKeys);
    all.inventory.push(...r.inventory);
    all.notes.push(...r.notes);
  };
  const opts = { runner, concurrency: o.concurrency ?? 4, now: o.now ?? new Date(), ociConfig: o.ociConfig, leakedKeys: o.leakedKeys };
  if (scope.aws) merge(await runAws(scope.aws, log, opts));
  if (scope.azure) merge(await runAzure(scope.azure, log, opts));
  if (scope.gcp) merge(await runGcp(scope.gcp, log, opts));
  if (scope.oci) merge(await runOci(scope.oci, log, opts));
  return all;
}

