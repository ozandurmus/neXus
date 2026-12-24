// Old query-string addresses the route walk opens, shared with tests/e2eLegacyRewrites.test.ts so the pipeline sees a
// changed redirect or heading before the nightly run does. [legacy address, canonical path, canonical search, heading]
export const LEGACY_REWRITES: ReadonlyArray<readonly [string, string, string, string]> = [
  ["/?screen=inventory", "/m/inventory/devices", "", "Devices"],
  ["/?screen=configuration", "/m/inventory/devices", "", "Devices"],
  ["/?screen=inventory&view=lifecycle", "/m/inventory/lifecycle", "", "Lifecycle and security"],
  ["/?screen=administration&tab=scheduled-jobs", "/admin/collection", "", "Scheduled jobs"],
  ["/?screen=operations&tab=jobs", "/m/operations/jobs", "", "Operations"],
  ["/?screen=path_analysis&target_ref=forged", "/m/policy/trace", "?mode=path", "Trace"],
  ["/?screen=backups&section=deviations", "/m/recovery/deviations", "", "Deviations and anomalies"],
];
