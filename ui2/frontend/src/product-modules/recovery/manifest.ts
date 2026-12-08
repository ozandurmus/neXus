import type { ModuleManifest } from "../../contracts/modules";

export { BackupScreen } from "./BackupScreen";

export const RECOVERY_MANIFEST: ModuleManifest = {
  id: "recovery",
  displayName: "Overwatch Recovery",
  screens: ["backups"],
  codeModules: ["backup"],
  railEntries: [
    {
      id: "recovery-fleet",
      label: "Backup fleet",
      canonicalPath: "/m/recovery/fleet",
      legacyHref: "?screen=backups",
      screen: "backups",
    },
    {
      id: "recovery-deviations",
      label: "Deviations and anomalies",
      canonicalPath: "/m/recovery/deviations",
      legacyHref: "?screen=backups&section=deviations",
      screen: "backups",
    },
    {
      id: "recovery-retention",
      label: "Retention and quotas",
      canonicalPath: "/m/recovery/retention",
      legacyHref: "?screen=backups&section=retention",
      screen: "backups",
    },
    {
      id: "recovery-jobs",
      label: "Recovery and jobs",
      canonicalPath: "/m/recovery/jobs",
      legacyHref: "?screen=backups&section=jobs",
      screen: "backups",
    },
  ],
};
