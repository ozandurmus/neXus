/** The four Recovery rail entries (module contract section 6.3): one context each, one address each.
 * The fleet keeps the heading "Backups" that the end-to-end waits and bookmarks know. */
export type RecoveryEntry = "fleet" | "deviations" | "retention" | "jobs";

export const RECOVERY_ENTRIES: Readonly<Record<RecoveryEntry, { readonly title: string; readonly subtitle: string }>> = {
  fleet: { title: "Backups", subtitle: "" },
  deviations: {
    title: "Deviations and anomalies",
    subtitle: "Major configuration changes between two stored backups and backup sizes that left their normal range.",
  },
  retention: {
    title: "Retention and quotas",
    subtitle: "The backup schedule, how long backups are kept and how full each backup store is.",
  },
  jobs: {
    title: "Recovery and jobs",
    subtitle: "Every backup job, newest first, with its outcome and transcript. Download a stored backup from its row in Backup fleet.",
  },
};

const ENTRY_PATH = /^\/m\/recovery\/(fleet|deviations|retention|jobs)\/?$/;

/**
 * The entry a canonical `/m/recovery/<entry>` path names; a legacy `?section=` (from `/backups?section=...`) is read
 * when the path is not a canonical one. Anything else is the fleet, the screen's address before the split.
 */
export function recoveryEntryOf(pathname: string, search = ""): RecoveryEntry {
  const fromPath = ENTRY_PATH.exec(pathname)?.[1];
  if (fromPath) return fromPath as RecoveryEntry;
  const section = new URLSearchParams(search).get("section");
  return section === "deviations" || section === "retention" || section === "jobs" ? section : "fleet";
}
