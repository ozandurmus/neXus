import { isAdminCanonicalPage } from "../contracts/links";
import { SCREEN_OWNER_BY_ID, type ProductModuleId } from "../contracts/modules";
import { isScreenId, type ScreenId } from "../contracts/screens";

/**
 * Permanent legacy route compatibility and canonical Schema v1 URL resolution
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 2.1, 6.1-6.3, and 9 row 7).
 *
 * Every historical query-string address (`?screen=...`, `?job=...`, `LEGACY_ADMIN_TABS`, etc.) and historical
 * path (`/`, `/devices/<id>`, `/compliance`, `/backups`) rewrites deterministically to its canonical
 * `/m/<module>/<entry>`, `/m/inventory/devices/<device_id>`, `/admin/<page>`, `/home`, or `/reports` URL
 * with its own opaque IDs, filter/sub-view parameters, `&from=`, `&correlation_id=`, and `#fragment` preserved.
 * Untrusted `target_ref` query parameters are stripped fail-closed (§6.1/§6.2).
 */

export const ADMIN_GROUP_SLUGS = ["registry", "access", "scheduled-jobs", "platform", "platform-status", "audit", "product"] as const;
export type AdminGroupSlug = (typeof ADMIN_GROUP_SLUGS)[number];

export const LEGACY_ADMIN_TABS: Readonly<Record<string, { readonly group: AdminGroupSlug; readonly section: string }>> = {
  "device-management": { group: "registry", section: "device-management" },
  "inventory-exclusions": { group: "registry", section: "inventory-exclusions" },
  credentials: { group: "registry", section: "credentials" },
  "ssh-trust": { group: "registry", section: "ssh-trust" },
  "local-identities": { group: "access", section: "local-identities" },
  sessions: { group: "access", section: "sessions" },
  "roles-permissions": { group: "access", section: "roles-permissions" },
  "ldap-settings": { group: "access", section: "ldap-settings" },
  notifications: { group: "platform", section: "notifications" },
  "system-logs": { group: "platform", section: "system-logs" },
  "delivery-plan": { group: "product", section: "delivery-plan" },
  "audit-logs": { group: "audit", section: "audit-logs" },
};

const RULE_USAGE_LEGACY_MODE = "policy";

/** The normalized query string (no leading `?`) for a pre-modular query address, or `null` when `search` needs no query-level rewrite. */
export function rewriteLegacyRoute(search: string): string | null {
  const params = new URLSearchParams(search);
  const before = params.toString();
  const key = params.get("preview") ? "preview" : "screen";
  const screen = params.get(key);
  const tab = params.get("tab");

  if (screen === "path_analysis") {
    params.set(key, "trace");
    if (!params.get("mode")) params.set("mode", "path");
  } else if (screen === "offline_analysis") {
    params.set(key, "rule_usage");
    if (!params.get("mode")) params.set("mode", RULE_USAGE_LEGACY_MODE);
  } else if (screen === "policy" && key === "screen") {
    if (tab === "lookup") {
      params.set("screen", "trace");
      params.set("mode", "lookup");
      params.delete("tab");
    } else if (tab === "offline" || tab === "offline-analysis") {
      params.set("screen", "rule_usage");
      params.delete("tab");
      if (!params.get("mode")) params.set("mode", RULE_USAGE_LEGACY_MODE);
    } else if (tab === "installation") {
      params.set("tab", "rules");
    } else if (tab === "hygiene") {
      // Hygiene was merged into Insights (PO 2026-12-09, design section 9 item 3): the old address lands on the one screen.
      params.set("tab", "insights");
    } else if (tab === "changes") {
      params.set("screen", "changes");
      params.set("view", "policy");
      params.delete("tab");
    }
  } else if (screen === "operations" && key === "screen") {
    if (tab === "changes") {
      params.set("screen", "changes");
      params.set("view", "feed");
      params.delete("tab");
    } else if (tab === "policy-install") {
      params.set("screen", "changes");
      params.set("view", "install");
      params.delete("tab");
    } else if (tab === "diagnostics") {
      params.set("screen", "diagnostics");
      params.delete("tab");
    } else if (tab === "platform-status" || (tab === "health" && params.get("focus") === "platform")) {
      params.set("screen", "administration");
      params.set("tab", "platform-status");
      params.delete("focus");
    } else if (tab === "schedules") {
      params.set("screen", "administration");
      params.set("tab", "scheduled-jobs");
    }
  } else if (screen === "administration" && key === "screen") {
    if (tab === "job-logs" || (!tab && params.get("job"))) {
      params.set("screen", "operations");
      params.set("tab", "jobs");
    } else if (tab === "system" || (tab === "platform" && params.get("section") === "system")) {
      params.set("tab", "platform-status");
      params.delete("section");
    } else if (tab === "platform" && params.get("section") === "scheduled-jobs") {
      params.set("tab", "scheduled-jobs");
      params.delete("section");
    } else if (tab && LEGACY_ADMIN_TABS[tab]) {
      const home = LEGACY_ADMIN_TABS[tab];
      params.set("tab", home.group);
      params.set("section", home.section);
    }
  }
  const after = params.toString();
  return after === before ? null : after;
}

export interface CanonicalRouteResolution {
  readonly pathname: string;
  readonly search: string;
  readonly hash: string;
  readonly href: string;
  readonly rewritten: boolean;
  readonly preview: boolean;
  readonly screen: ScreenId;
  readonly owner: ProductModuleId;
  readonly leafId: string;
  readonly railId: string;
  readonly deviceWorkspaceId: string | null;
}

function finalizeResolution(
  rawPathname: string,
  rawSearch: string,
  rawHash: string,
  targetPathname: string,
  params: URLSearchParams,
  meta: {
    readonly preview?: boolean;
    readonly screen: ScreenId;
    readonly owner: ProductModuleId;
    readonly leafId: string;
    readonly railId: string;
    readonly deviceWorkspaceId?: string | null;
  },
): CanonicalRouteResolution {
  const qs = params.toString();
  const nextSearch = qs ? `?${qs}` : "";
  const normalizedRawSearch = rawSearch ? (rawSearch.startsWith("?") ? rawSearch : `?${rawSearch}`) : "";
  const normalizedRawPath = rawPathname || "/";
  const rewritten = targetPathname !== normalizedRawPath || nextSearch !== normalizedRawSearch;
  return {
    pathname: targetPathname,
    search: nextSearch,
    hash: rawHash,
    href: `${targetPathname}${nextSearch}${rawHash}`,
    rewritten,
    preview: Boolean(meta.preview),
    screen: meta.screen,
    owner: meta.owner,
    leafId: meta.leafId,
    railId: meta.railId,
    deviceWorkspaceId: meta.deviceWorkspaceId ?? null,
  };
}

/** The Tufin query tab of Reports is a destination of its own; every other Reports address is the Reports entry. */
function reportsLeaf(params: URLSearchParams): string {
  return params.get("tab") === "tufin" ? "tufin-query" : "reports";
}

/**
 * Resolves any legacy or canonical `(pathname, search, hash)` address to its single canonical Schema v1
 * `/m/<module>/<entry>`, `/admin/<page>`, `/home`, or `/reports` route and navigation metadata.
 */
export function rewriteToCanonicalUrl(
  pathname: string,
  search: string,
  hash = "",
): CanonicalRouteResolution {
  const rawPathname = pathname || "/";
  const cleanPath = rawPathname.length > 1 && rawPathname.endsWith("/") ? rawPathname.slice(0, -1) : rawPathname;
  const normalizedSearch = search ? (search.startsWith("?") ? search : `?${search}`) : "";
  const legacyQuery = rewriteLegacyRoute(normalizedSearch);
  const params = new URLSearchParams(legacyQuery ?? normalizedSearch);

  // §6.1 / §6.2: cross-module URLs never rely on or propagate query-string `target_ref`.
  params.delete("target_ref");

  // Preview mode (`?preview=<screen>`): stays on `/` with preview banner (§2.1 row U6).
  const previewParam = params.get("preview");
  if (isScreenId(previewParam)) {
    const owner = SCREEN_OWNER_BY_ID[previewParam];
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/", params, {
      preview: true,
      screen: previewParam,
      owner,
      leafId: previewParam === "rule_usage" ? "rule-usage" : previewParam === "rule_activity" ? "rule-activity" : previewParam === "zone_matrix" ? "zone-matrix" : previewParam,
      railId: previewParam === "rule_usage" ? "rule-usage" : previewParam === "rule_activity" ? "rule-activity" : previewParam === "zone_matrix" ? "zone-matrix" : previewParam,
    });
  }

  // If a legacy `?screen=...` query parameter is explicitly present, fall through to section 4 so it always
  // rewrites to that screen's canonical Schema v1 path even when resolved relative to an existing path.
  const hasLegacyScreenParam = params.has("screen");

  // 1. Canonical Shell routes: /home, /reports, /admin/<page>
  if (!hasLegacyScreenParam && cleanPath === "/home") {
    params.delete("screen");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/home", params, {
      screen: "overview",
      owner: "shell",
      leafId: "overview",
      railId: "overview",
    });
  }

  if (!hasLegacyScreenParam && cleanPath === "/reports") {
    params.delete("screen");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/reports", params, {
      screen: "reports",
      owner: "shell",
      leafId: reportsLeaf(params),
      railId: "reports",
    });
  }

  const adminMatch = !hasLegacyScreenParam ? /^\/admin\/([^/]+)$/.exec(cleanPath) : null;
  if (adminMatch && isAdminCanonicalPage(adminMatch[1])) {
    const slug = adminMatch[1];
    params.delete("screen");
    params.delete("tab");
    if (slug === "collection") {
      if (params.get("section") === "event-trigger") {
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/collection", params, {
          screen: "operations",
          owner: "shell",
          leafId: "operations-event-trigger",
          railId: "admin-collection",
        });
      }
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/collection", params, {
        screen: "administration",
        owner: "shell",
        leafId: "admin-scheduled-jobs",
        railId: "admin-collection",
      });
    }
    const section = params.get("section");
    if (slug === "platform" && (section === "log-fleet-findings" || section === "log-rare-events")) {
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/platform", params, {
        screen: "administration",
        owner: "operations",
        leafId: "admin-platform",
        railId: "admin-platform",
      });
    }
    return finalizeResolution(rawPathname, normalizedSearch, hash, `/admin/${slug}`, params, {
      screen: "administration",
      owner: "shell",
      leafId: `admin-${slug}`,
      railId: `admin-${slug}`,
    });
  }

  // 2. Canonical Business Module routes: /m/<module>/<entry>
  if (!hasLegacyScreenParam && cleanPath === "/m/inventory/devices") {
    params.delete("screen");
    if (params.get("view") === "labels") {
      params.delete("view");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/labels", params, {
        screen: "inventory",
        owner: "inventory",
        leafId: "labels",
        railId: "labels",
      });
    }
    if (params.get("view") === "lifecycle") {
      params.delete("view");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/lifecycle", params, {
        screen: "inventory",
        owner: "inventory",
        leafId: "lifecycle",
        railId: "lifecycle",
      });
    }
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/devices", params, {
      screen: "inventory",
      owner: "inventory",
      leafId: "devices",
      railId: "devices",
    });
  }

  const invWorkspaceMatch = !hasLegacyScreenParam ? /^\/m\/inventory\/devices\/([^/]+)$/.exec(cleanPath) : null;
  if (invWorkspaceMatch) {
    params.delete("screen");
    const decoded = decodeURIComponent(invWorkspaceMatch[1]);
    return finalizeResolution(
      rawPathname,
      normalizedSearch,
      hash,
      `/m/inventory/devices/${encodeURIComponent(decoded)}`,
      params,
      {
        screen: "inventory",
        owner: "inventory",
        leafId: "devices",
        railId: "devices",
        deviceWorkspaceId: decoded,
      },
    );
  }

  if (!hasLegacyScreenParam && cleanPath === "/m/inventory/lifecycle") {
    params.delete("screen");
    params.delete("view");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/lifecycle", params, {
      screen: "inventory",
      owner: "inventory",
      leafId: "lifecycle",
      railId: "lifecycle",
    });
  }

  if (!hasLegacyScreenParam && cleanPath === "/m/inventory/labels") {
    params.delete("screen");
    params.delete("view");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/labels", params, {
      screen: "inventory",
      owner: "inventory",
      leafId: "labels",
      railId: "labels",
    });
  }

  if (!hasLegacyScreenParam && cleanPath === "/m/inventory/compliance") {
    params.delete("screen");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/compliance", params, {
      screen: "compliance",
      owner: "inventory",
      leafId: "compliance",
      railId: "compliance",
    });
  }

  const policyMatch = !hasLegacyScreenParam
    ? /^\/m\/policy\/(rules|trace|changes|rule-usage|rule-activity|zone-matrix|cutover)$/.exec(cleanPath)
    : null;
  if (policyMatch) {
    params.delete("screen");
    const entry = policyMatch[1];
    switch (entry) {
      case "rules":
        // Step 8b: the Policy screen's fifth Changes tab is Changes and install > Policy rule revisions; its shipped
        // `/m/policy/rules?tab=changes` form rewrites there for good, `policy_id` kept as the starting scope.
        if (params.get("tab") === "hygiene") params.set("tab", "insights");
        if (params.get("tab") === "changes") {
          params.delete("tab");
          params.set("view", "policy");
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/changes", params, {
            screen: "changes",
            owner: "policy",
            leafId: "changes",
            railId: "changes",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rules", params, {
          screen: "policy",
          owner: "policy",
          leafId: "policy",
          railId: "policy",
        });
      case "trace":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/trace", params, {
          screen: "trace",
          owner: "policy",
          leafId: "trace",
          railId: "trace",
        });
      case "changes":
        if (params.get("view") === "install") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/changes", params, {
            screen: "changes",
            owner: "policy",
            leafId: "operations-policy-install",
            railId: "changes",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/changes", params, {
          screen: "changes",
          owner: "policy",
          leafId: "changes",
          railId: "changes",
        });
      case "rule-usage":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rule-usage", params, {
          screen: "rule_usage",
          owner: "policy",
          leafId: "rule-usage",
          railId: "rule-usage",
        });
      case "rule-activity":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rule-activity", params, {
          screen: "rule_activity",
          owner: "policy",
          leafId: "rule-activity",
          railId: "rule-activity",
        });
      case "zone-matrix":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/zone-matrix", params, {
          screen: "zone_matrix",
          owner: "policy",
          leafId: "zone-matrix",
          railId: "zone-matrix",
        });
      case "cutover":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/cutover", params, {
          screen: "cutover",
          owner: "policy",
          leafId: "cutover",
          railId: "cutover",
        });
    }
  }

  const recoveryMatch = !hasLegacyScreenParam
    ? /^\/m\/recovery\/(fleet|deviations|retention|jobs)$/.exec(cleanPath)
    : null;
  if (recoveryMatch) {
    params.delete("screen");
    params.delete("section");
    const entry = recoveryMatch[1];
    return finalizeResolution(rawPathname, normalizedSearch, hash, `/m/recovery/${entry}`, params, {
      screen: "backups",
      owner: "recovery",
      leafId: "backups",
      railId: `recovery-${entry}`,
    });
  }

  const opsMatch = !hasLegacyScreenParam
    ? /^\/m\/operations\/(ha|jobs|health|automation|diagnostics|forensics)$/.exec(cleanPath)
    : null;
  if (opsMatch) {
    params.delete("screen");
    const entry = opsMatch[1];
    const tab = params.get("tab");
    switch (entry) {
      case "ha":
        if (tab === "ha") params.delete("tab");
        if (tab === "jobs" || tab === "queue" || tab === "history") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
            screen: "operations",
            owner: "operations",
            leafId: "operations-jobs",
            railId: "operations-jobs",
          });
        }
        if (tab === "health") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
            screen: "operations",
            owner: "operations",
            leafId: "operations-health",
            railId: "operations-health",
          });
        }
        if (tab === "routes") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
            screen: "operations",
            owner: "operations",
            leafId: "operations-routes",
            railId: "operations-automation",
          });
        }
        if (tab === "script-execution" || tab === "scripts") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
            screen: "operations",
            owner: "operations",
            leafId: "operations-script-execution",
            railId: "operations-automation",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
          screen: "operations",
          owner: "operations",
          leafId: "operations-ha",
          railId: "operations-ha",
        });
      case "jobs":
        if (tab === "jobs") params.delete("tab");
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/jobs", params, {
          screen: "operations",
          owner: "operations",
          leafId: "operations-jobs",
          railId: "operations-jobs",
        });
      case "health":
        if (tab === "health") params.delete("tab");
        if (tab === "log-fleet-findings" || tab === "log-rare-events") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/health", params, {
            screen: "operations",
            owner: "operations",
            leafId: "operations-health",
            railId: "operations-health",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/health", params, {
          screen: "operations",
          owner: "operations",
          leafId: "operations-health",
          railId: "operations-health",
        });
      case "automation":
        if (tab === "script-execution" || tab === "scripts") {
          params.set("tab", "scripts");
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/automation", params, {
            screen: "operations",
            owner: "operations",
            leafId: "operations-script-execution",
            railId: "operations-automation",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/automation", params, {
          screen: "operations",
          owner: "operations",
          leafId: "operations-routes",
          railId: "operations-automation",
        });
      case "diagnostics":
        if (tab === "support-bundles") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/diagnostics", params, {
            screen: "support_bundles",
            owner: "operations",
            leafId: "support-bundles",
            railId: "operations-diagnostics",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/diagnostics", params, {
          screen: "diagnostics",
          owner: "operations",
          leafId: "diagnostics",
          railId: "operations-diagnostics",
        });
      case "forensics":
        if (tab === "sanitizer") {
          return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/forensics", params, {
            screen: "sanitizer",
            owner: "operations",
            leafId: "sanitizer",
            railId: "operations-forensics",
          });
        }
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/forensics", params, {
          screen: "packet_analysis",
          owner: "operations",
          leafId: "packet-analysis",
          railId: "operations-forensics",
        });
    }
  }

  // Rule changes: the list, the new job page and one page per job. It is a screen of the Operations rail.
  const ruleJobMatch = !hasLegacyScreenParam ? /^\/m\/change\/rule-jobs(?:\/([^/]+))?$/.exec(cleanPath) : null;
  if (ruleJobMatch) {
    params.delete("screen");
    const target = ruleJobMatch[1]
      ? `/m/change/rule-jobs/${encodeURIComponent(decodeURIComponent(ruleJobMatch[1]))}`
      : "/m/change/rule-jobs";
    return finalizeResolution(rawPathname, normalizedSearch, hash, target, params, {
      screen: "rule_changes",
      owner: "operations",
      leafId: "rule-changes",
      railId: "operations-rule-changes",
    });
  }

  if (!hasLegacyScreenParam && /^\/m\/change(?:\/|$)/.test(cleanPath)) {
    params.delete("screen");
    const proposalMatch = /^\/m\/change\/proposals\/([^/]+)$/.exec(cleanPath);
    const targetPath = proposalMatch
      ? `/m/change/proposals/${encodeURIComponent(decodeURIComponent(proposalMatch[1]))}`
      : "/m/change/proposals";
    return finalizeResolution(rawPathname, normalizedSearch, hash, targetPath, params, {
      screen: "overview",
      owner: "change",
      leafId: "overview",
      railId: "overview",
    });
  }

  // Fail-closed module prefix fallback: an unrecognised sub-path under `/m/<known-module>/...` stays inside that
  // module's ownership boundary so unentitled roles still receive RestrictedPanel rather than falling back to Home.
  const unknownModuleSubpath = !hasLegacyScreenParam
    ? /^\/m\/(inventory|policy|operations|recovery)(?:\/|$)/.exec(cleanPath)
    : null;
  if (unknownModuleSubpath) {
    params.delete("screen");
    const mod = unknownModuleSubpath[1] as "inventory" | "policy" | "operations" | "recovery";
    switch (mod) {
      case "inventory":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/devices", params, {
          screen: "inventory",
          owner: "inventory",
          leafId: "devices",
          railId: "devices",
        });
      case "policy":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rules", params, {
          screen: "policy",
          owner: "policy",
          leafId: "policy",
          railId: "policy",
        });
      case "operations":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
          screen: "operations",
          owner: "operations",
          leafId: "operations-ha",
          railId: "operations-ha",
        });
      case "recovery":
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/recovery/fleet", params, {
          screen: "backups",
          owner: "recovery",
          leafId: "backups",
          railId: "recovery-fleet",
        });
    }
  }

  // 3. Legacy path addresses: /devices/<id>, /compliance, /backups
  const legacyDeviceMatch = !hasLegacyScreenParam ? /^\/devices\/([^/]+)$/.exec(cleanPath) : null;
  if (legacyDeviceMatch) {
    params.delete("screen");
    const decoded = decodeURIComponent(legacyDeviceMatch[1]);
    return finalizeResolution(
      rawPathname,
      normalizedSearch,
      hash,
      `/m/inventory/devices/${encodeURIComponent(decoded)}`,
      params,
      {
        screen: "inventory",
        owner: "inventory",
        leafId: "devices",
        railId: "devices",
        deviceWorkspaceId: decoded,
      },
    );
  }

  if (!hasLegacyScreenParam && cleanPath === "/compliance") {
    params.delete("screen");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/compliance", params, {
      screen: "compliance",
      owner: "inventory",
      leafId: "compliance",
      railId: "compliance",
    });
  }

  if (!hasLegacyScreenParam && cleanPath === "/backups") {
    params.delete("screen");
    const sec = params.get("section");
    if (sec === "deviations" || sec === "retention" || sec === "jobs") {
      params.delete("section");
      return finalizeResolution(rawPathname, normalizedSearch, hash, `/m/recovery/${sec}`, params, {
        screen: "backups",
        owner: "recovery",
        leafId: "backups",
        railId: `recovery-${sec}`,
      });
    }
    if (sec === "fleet") params.delete("section");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/recovery/fleet", params, {
      screen: "backups",
      owner: "recovery",
      leafId: "backups",
      railId: "recovery-fleet",
    });
  }

  // 4. Legacy query-string addresses (`/?screen=...`, `/?job=...`, bare `/`)
  const screen = params.get("screen");
  params.delete("screen");

  if (!screen) {
    if (params.get("job")) {
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/jobs", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-jobs",
        railId: "operations-jobs",
      });
    }
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/home", params, {
      screen: "overview",
      owner: "shell",
      leafId: "overview",
      railId: "overview",
    });
  }

  if (screen === "overview") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/home", params, {
      screen: "overview",
      owner: "shell",
      leafId: "overview",
      railId: "overview",
    });
  }

  if (screen === "reports") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/reports", params, {
      screen: "reports",
      owner: "shell",
      leafId: reportsLeaf(params),
      railId: "reports",
    });
  }

  if (screen === "inventory" || screen === "devices" || screen === "configuration") {
    if (screen === "configuration" && (params.get("device_id") || params.get("cluster_ref"))) {
      if (!params.get("tab")) params.set("tab", "configuration");
    }
    if (params.get("view") === "labels") {
      params.delete("view");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/labels", params, {
        screen: "inventory",
        owner: "inventory",
        leafId: "labels",
        railId: "labels",
      });
    }
    if (params.get("view") === "lifecycle") {
      params.delete("view");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/lifecycle", params, {
        screen: "inventory",
        owner: "inventory",
        leafId: "lifecycle",
        railId: "lifecycle",
      });
    }
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/devices", params, {
      screen: "inventory",
      owner: "inventory",
      leafId: "devices",
      railId: "devices",
    });
  }

  if (screen === "compliance") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/inventory/compliance", params, {
      screen: "compliance",
      owner: "inventory",
      leafId: "compliance",
      railId: "compliance",
    });
  }

  if (screen === "policy") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rules", params, {
      screen: "policy",
      owner: "policy",
      leafId: "policy",
      railId: "policy",
    });
  }

  if (screen === "trace") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/trace", params, {
      screen: "trace",
      owner: "policy",
      leafId: "trace",
      railId: "trace",
    });
  }

  if (screen === "changes") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/changes", params, {
      screen: "changes",
      owner: "policy",
      leafId: params.get("view") === "install" ? "operations-policy-install" : "changes",
      railId: "changes",
    });
  }

  if (screen === "rule_usage") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rule-usage", params, {
      screen: "rule_usage",
      owner: "policy",
      leafId: "rule-usage",
      railId: "rule-usage",
    });
  }

  if (screen === "rule_activity") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/rule-activity", params, {
      screen: "rule_activity",
      owner: "policy",
      leafId: "rule-activity",
      railId: "rule-activity",
    });
  }

  if (screen === "zone_matrix") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/zone-matrix", params, {
      screen: "zone_matrix",
      owner: "policy",
      leafId: "zone-matrix",
      railId: "zone-matrix",
    });
  }

  if (screen === "cutover") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/cutover", params, {
      screen: "cutover",
      owner: "policy",
      leafId: "cutover",
      railId: "cutover",
    });
  }

  if (screen === "rule_changes") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/change/rule-jobs", params, {
      screen: "rule_changes",
      owner: "operations",
      leafId: "rule-changes",
      railId: "operations-rule-changes",
    });
  }

  if (screen === "backups") {
    const sec = params.get("section");
    if (sec === "deviations" || sec === "retention" || sec === "jobs") {
      params.delete("section");
      return finalizeResolution(rawPathname, normalizedSearch, hash, `/m/recovery/${sec}`, params, {
        screen: "backups",
        owner: "recovery",
        leafId: "backups",
        railId: `recovery-${sec}`,
      });
    }
    if (sec === "fleet") params.delete("section");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/recovery/fleet", params, {
      screen: "backups",
      owner: "recovery",
      leafId: "backups",
      railId: "recovery-fleet",
    });
  }

  if (screen === "diagnostics") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/diagnostics", params, {
      screen: "diagnostics",
      owner: "operations",
      leafId: "diagnostics",
      railId: "operations-diagnostics",
    });
  }

  if (screen === "support_bundles") {
    params.set("tab", "support-bundles");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/diagnostics", params, {
      screen: "support_bundles",
      owner: "operations",
      leafId: "support-bundles",
      railId: "operations-diagnostics",
    });
  }

  if (screen === "packet_analysis") {
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/forensics", params, {
      screen: "packet_analysis",
      owner: "operations",
      leafId: "packet-analysis",
      railId: "operations-forensics",
    });
  }

  if (screen === "sanitizer") {
    params.set("tab", "sanitizer");
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/forensics", params, {
      screen: "sanitizer",
      owner: "operations",
      leafId: "sanitizer",
      railId: "operations-forensics",
    });
  }

  if (screen === "operations") {
    const tab = params.get("tab");
    if (tab === "policy-install") {
      params.delete("tab");
      params.set("view", "install");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/policy/changes", params, {
        screen: "changes",
        owner: "policy",
        leafId: "operations-policy-install",
        railId: "changes",
      });
    }
    if (tab === "event-trigger") {
      params.delete("tab");
      params.set("section", "event-trigger");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/collection", params, {
        screen: "operations",
        owner: "shell",
        leafId: "operations-event-trigger",
        railId: "admin-collection",
      });
    }
    if (tab === "jobs") {
      params.delete("tab");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/jobs", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-jobs",
        railId: "operations-jobs",
      });
    }
    if (tab === "queue" || tab === "history") {
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/jobs", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-jobs",
        railId: "operations-jobs",
      });
    }
    if (tab === "health") {
      params.delete("tab");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/health", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-health",
        railId: "operations-health",
      });
    }
    if (tab === "routes") {
      params.set("tab", "routes");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/automation", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-routes",
        railId: "operations-automation",
      });
    }
    if (tab === "script-execution" || tab === "scripts") {
      params.set("tab", "scripts");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/automation", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-script-execution",
        railId: "operations-automation",
      });
    }
    if (tab === "ha") {
      params.delete("tab");
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-ha",
        railId: "operations-ha",
      });
    }
    if (!tab && params.get("job")) {
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/jobs", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-jobs",
        railId: "operations-jobs",
      });
    }
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/ha", params, {
      screen: "operations",
      owner: "operations",
      leafId: "operations-ha",
      railId: "operations-ha",
    });
  }

  if (screen === "administration") {
    const tab = params.get("tab");
    const section = params.get("section");
    params.delete("tab");
    if (tab === "platform" && (section === "log-fleet-findings" || section === "log-rare-events")) {
      params.delete("section");
      params.set("tab", section);
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/m/operations/health", params, {
        screen: "operations",
        owner: "operations",
        leafId: "operations-health",
        railId: "operations-health",
      });
    }
    if (tab === "scheduled-jobs" || tab === "collection") {
      if (section === "event-trigger") {
        return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/collection", params, {
          screen: "operations",
          owner: "shell",
          leafId: "operations-event-trigger",
          railId: "admin-collection",
        });
      }
      return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/collection", params, {
        screen: "administration",
        owner: "shell",
        leafId: "admin-scheduled-jobs",
        railId: "admin-collection",
      });
    }
    if (isAdminCanonicalPage(tab)) {
      return finalizeResolution(rawPathname, normalizedSearch, hash, `/admin/${tab}`, params, {
        screen: "administration",
        owner: "shell",
        leafId: `admin-${tab}`,
        railId: `admin-${tab}`,
      });
    }
    return finalizeResolution(rawPathname, normalizedSearch, hash, "/admin/registry", params, {
      screen: "administration",
      owner: "shell",
      leafId: "admin-registry",
      railId: "admin-registry",
    });
  }

  return finalizeResolution(rawPathname, normalizedSearch, hash, "/home", params, {
    screen: "overview",
    owner: "shell",
    leafId: "overview",
    railId: "overview",
  });
}

export const lookupInPolicyHref = (policyId: string) =>
  `/m/policy/trace?mode=lookup&policy_id=${encodeURIComponent(policyId)}`;

export type ChangesView = "feed" | "policy" | "install" | "investigation";
export const changesHref = (view: ChangesView) => `/m/policy/changes?view=${view}`;
/** Changes and install > Policy rule revisions, starting scoped to one policy (the old Policy screen Changes tab). */
export const policyRevisionsHref = (policyId: string) =>
  `/m/policy/changes?view=policy&policy_id=${encodeURIComponent(policyId)}`;
