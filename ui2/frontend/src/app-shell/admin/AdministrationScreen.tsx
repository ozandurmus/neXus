import { SshHostKeyPanel } from "../../shared-domain/SshHostKeyPanel";
import { useSession } from "../../auth/SessionContext";
import { useState } from "react";
import type { ReactNode } from "react";
import Box from "@mui/material/Box";

import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { PRODUCT_NAME } from "../../brand/product";
import { M3Tabs } from "../../ui-kit/M3Widgets";
import { AddDeviceDialogTrigger, ImportFromManagerTrigger } from "../../shared-domain/AddDeviceDialog";
import { Icon } from "../../ui-kit/Icon";
import { RestrictedPanel } from "../../ui-kit/States";
import { PanelErrorBoundary } from "../../ui-kit/PanelErrorBoundary";
import { useEngineeringSurfaces } from "../actionAccess";
import { LEGACY_ADMIN_TABS, type AdminGroupSlug } from "../legacyRoutes";
import { useLocationPathname, useLocationSearch, navigateTo, writeUrlParams } from "../urlParams";
import { CredentialsPanel } from "./CredentialsPanel";
import { LocalIdentitiesPanel } from "./LocalIdentitiesPanel";
import { SessionsPanel } from "./SessionsPanel";
import { ApiAccountsPanel } from "./ApiAccountsPanel";
import { DeviceManagementPane, InventoryExclusionsPanel } from "./DeviceRegistryPanel";
import { ProjectPlanPanel } from "./ProjectPlanPanel";
import { ScheduledJobsPanel } from "./ScheduledJobsPanel";
import { SystemStatusPanel } from "./SystemStatusPanel";

import { CustomRolesPanel } from "./CustomRolesPanel";
import { AuditLogsPanel } from "./AuditLogsPanel";
import { DirectorySettingsPanel } from "./settings/DirectorySettingsPanel";
import { LocalSignInScopePanel } from "./settings/LocalSignInScopePanel";
import { LocalPasswordPolicyPanel } from "./settings/LocalPasswordPolicyPanel";
import { SamlSettingsPanel } from "./settings/SamlSettingsPanel";
import { NotificationSettingsPanel } from "./settings/NotificationSettingsPanel";
import { SystemLogSettingsPanel } from "./settings/SystemLogSettingsPanel";
import { ChangeFeedSettingsPanel } from "./settings/ChangeFeedSettingsPanel";
import { TufinSettingsPanel } from "./settings/TufinSettingsPanel";
import { SplunkSettingsPanel } from "./settings/SplunkSettingsPanel";
import { PolicyScheduleSettingsPanel } from "./settings/PolicyScheduleSettingsPanel";
import { OverviewAttentionSettingsPanel } from "./settings/OverviewAttentionSettingsPanel";
import { LogDetectionCatalogPanel } from "./settings/LogDetectionCatalogPanel";
import { LogDetectionPipelinePanel } from "./settings/LogDetectionPipelinePanel";
import { LogRareEventsPanel } from "../../shared-domain/LogRareEventsPanel";
import { LogFleetFindingsPanel } from "../../shared-domain/LogFleetFindingsPanel";
import { SnmpPollingPanel } from "./settings/SnmpPollingPanel";

interface AdminSectionDef {
  readonly slug: string;
  readonly label: string;
  readonly panel: ReactNode;
  /** Needs the server's administration-read grant (`canReadAdministration`); without it the section reads as locked. */
  readonly administratorOnly?: boolean;
}

interface AdminPageDef {
  readonly slug: AdminGroupSlug;
  /** The page's heading; the same words as its entry in the navigation (`app-shell/navModel.ts`). */
  readonly label: string;
  /** The name of the page's one tab strip. A page with a single section has none and shows that section directly. */
  readonly tabList?: string;
  readonly blurb: string;
  readonly sections: readonly AdminSectionDef[];
  /** An engineering surface (PO 2026-12-07): not rendered, not addressable, for any session without the Engineering plane. */
  readonly engineeringOnly?: boolean;
}

/**
 * Administration is seven pages, and the pages are the children of the Administration group in the left navigation
 * (navigation redesign 2026-11-12, PO approved, amended 2026-11-13; it amends UI review 2026-11-05, C4): Device registry,
 * Access and identity, Scheduled jobs, Notifications and logging, Platform status, Audit log and Delivery plan (the last one an engineering surface, listed for the aiview persona alone). The screen no longer carries a second side menu or a "Product" heading. Each page
 * is one screen: its heading is its menu label, and its sections are one tab strip, the one Operations uses. Only the open
 * tab is mounted, so a page that groups four heavy panels still reads one thing at a time. A page with a single section
 * (Scheduled jobs, Platform status, Audit log, Delivery plan) has no tab strip.
 *
 * The address is unchanged: `?screen=administration&tab=<page>&section=<slug>`; `section` now selects a tab, and a tab
 * switch writes it back. The screen reads the address on every change, so Back and Forward move between pages and tabs. Every older slug (`?tab=ssh-trust`) lands on its page with that tab open (`LEGACY_ADMIN_TABS`).
 *
 * Nothing is hidden from a reader who may not use it: a section the session may not read keeps its tab, with a lock, and
 * opens to the shared Restricted state (never a blank, never an error, never Retry), because the aiview persona is the
 * inspection persona and an inspector who cannot see that a page exists cannot verify the structure. The server still
 * decides every request; this only states the result. The header actions ("Import from manager", "Add device") show on
 * the Device management tab of Device registry only.
 */
const PAGES: readonly AdminPageDef[] = [
  {
    slug: "registry",
    label: "Device registry",
    tabList: "Device registry sections",
    blurb: "Enrollment is the one place a device enters the product: the registry, what is excluded from collection, the credentials collection uses, and per-device SSH trust.",
    sections: [
      { slug: "device-management", label: "Device management", panel: <DeviceManagementPane /> },
      { slug: "inventory-exclusions", label: "Inventory exclusions", panel: <InventoryExclusionsPanel /> },
      { slug: "credentials", administratorOnly: true, label: "Credentials", panel: <CredentialsPanel /> },
      // SNMP device metrics (SNMP_DEVICE_METRICS_DESIGN_2026_11_24.md, option B): which stored SNMPv3 credential polls where.
      { slug: "snmp-polling", administratorOnly: true, label: "SNMP polling", panel: <SnmpPollingPanel /> },
      // A per-device trust setting belongs with the registry, not with access control (UI review 2026-10-18, 2.7).
      { slug: "ssh-trust", label: "SSH trust", panel: <SshHostKeyPanel settings /> },
    ],
  },
  {
    slug: "access",
    label: "Access and identity",
    tabList: "Access and identity sections",
    blurb: "Who can sign in and what they may do: local identities, live sessions, roles and permissions, and the directory.",
    sections: [
      { slug: "local-identities", administratorOnly: true, label: "Local identities", panel: <LocalIdentitiesPanel /> },
      { slug: "sessions", administratorOnly: true, label: "Sessions", panel: <SessionsPanel /> },
      { slug: "roles-permissions", administratorOnly: true, label: "Roles and permissions", panel: <CustomRolesPanel /> },
      { slug: "ldap-settings", administratorOnly: true, label: "LDAP settings", panel: <DirectorySettingsPanel /> },
      { slug: "saml-settings", administratorOnly: true, label: "SAML sign-in", panel: <SamlSettingsPanel /> },
      { slug: "local-sign-in", administratorOnly: true, label: "Local sign-in", panel: <LocalSignInScopePanel /> },
      { slug: "password-policy", administratorOnly: true, label: "Password policy", panel: <LocalPasswordPolicyPanel /> },
      // Read-only API accounts for other systems (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md).
      { slug: "api-accounts", administratorOnly: true, label: "API accounts", panel: <ApiAccountsPanel /> },
    ],
  },
  {
    slug: "scheduled-jobs",
    label: "Scheduled jobs",
    // Back from Operations (PO 2026-11-13 amendment of F2): which job families run is product configuration. Every
    // signed-in role reads the list; the server decides who may switch a family, and the panel offers no switch otherwise.
    blurb: "Which scheduled job families run, and who stopped one and why. Device jobs still run only inside the job window.",
    sections: [
      { slug: "scheduled-jobs", label: "Scheduled jobs", panel: <ScheduledJobsPanel /> },
    ],
  },
  {
    slug: "platform",
    // "Notifications and logging" since 2026-11-13 (was "Platform"); the address slug stays `platform`, so no address changes.
    label: "Notifications and logging",
    tabList: "Notifications and logging sections",
    // System and Scheduled jobs are pages of their own (PO 2026-11-13 amendment); old addresses are rewritten in `legacyRoutes`.
    blurb: "The product's own settings: where notifications go, which system logs are collected from the devices, the Tufin and Splunk connections, and the log detection engine and template catalog.",
    sections: [
      { slug: "notifications", administratorOnly: true, label: "Notifications", panel: <NotificationSettingsPanel /> },
      { slug: "system-logs", administratorOnly: true, label: "Log collection", panel: <SystemLogSettingsPanel /> },
      { slug: "change-tracking", administratorOnly: true, label: "Change tracking", panel: <ChangeFeedSettingsPanel /> },
      // How many days ahead a schedule end counts as expiring (backlog policy_collection_gaps__expiring_horizon_setting).
      { slug: "policy-schedules", administratorOnly: true, label: "Policy schedules", panel: <PolicyScheduleSettingsPanel /> },
      // The thresholds of the Home attention list (backlog overview_attention__thresholds_as_settings).
      { slug: "home-attention", administratorOnly: true, label: "Home attention", panel: <OverviewAttentionSettingsPanel /> },
      // The Tufin SecureTrack connection (PO 2026-12-23).
      { slug: "tufin-integration", administratorOnly: true, label: "Tufin integration", panel: <TufinSettingsPanel /> },
      // The Splunk connection (PO 2026-12-27).
      { slug: "splunk-integration", administratorOnly: true, label: "Splunk integration", panel: <SplunkSettingsPanel /> },
      { slug: "log-detection", administratorOnly: true, label: "Template catalog", panel: <LogDetectionCatalogPanel /> },
      { slug: "log-detection-pipeline", administratorOnly: true, label: "Log detection pipeline", panel: <LogDetectionPipelinePanel /> },
      { slug: "log-rare-events", administratorOnly: true, label: "Rare log events", panel: <LogRareEventsPanel /> },
      { slug: "log-fleet-findings", administratorOnly: true, label: "Fleet log findings", panel: <LogFleetFindingsPanel /> },
    ],
  },
  {
    slug: "platform-status",
    label: "Platform status",
    // neXus' own health (PO 2026-11-13 amendment of F1): readable by every signed-in role, as it was under Operations;
    // the indicator in the top bar summarises it on every screen and links here.
    blurb: `${PRODUCT_NAME} itself: what the evidence takes on disk and the state of the product's own service pods.`,
    sections: [
      { slug: "platform-status", label: "Platform status", panel: <SystemStatusPanel /> },
    ],
  },
  {
    slug: "audit",
    label: "Audit log",
    blurb: "The record of who did what in the product.",
    sections: [
      { slug: "audit-logs", administratorOnly: true, label: "Audit log", panel: <AuditLogsPanel /> },
    ],
  },
  {
    slug: "product",
    label: "Delivery plan",
    blurb: "Where the product build stands against its declared roadmap. For the Product Owner and engineers.",
    // The product's own plan is an engineering surface, shown to the aiview persona alone (PO 2026-12-07); the server refuses
    // `GET /project-plan` with 403 for every other role, so a customer session never lists, opens or reads this page.
    engineeringOnly: true,
    sections: [
      { slug: "delivery-plan", label: "Delivery plan", panel: <ProjectPlanPanel /> },
    ],
  },
];

export const ADMIN_PAGE_ROUTES = PAGES.map((p) => ({
  pageSlug: p.slug,
  pageTitle: p.label,
  engineeringOnly: Boolean(p.engineeringOnly),
  sectionSlugs: p.sections.map((s) => s.slug),
}));

function findPage(slug: string | null): AdminPageDef | null {
  return slug ? PAGES.find((p) => p.slug === slug) ?? null : null;
}

/** An address names a page (`tab=registry`) or, from before the regrouping, a former page (`tab=ssh-trust`); either lands on its page. */
export function resolveAdminRoute(tab: string | null, section: string | null, engineering = false): { readonly page: AdminPageDef; readonly section: string | null } {
  // An engineering page is not there for a session without the grant: its address lands on the default page, like an unknown one.
  const open = (page: AdminPageDef | null) => (page && (engineering || !page.engineeringOnly) ? page : null);
  const normalizedTab = tab === "collection" ? "scheduled-jobs" : tab;
  const direct = open(findPage(normalizedTab));
  if (direct) {
    return { page: direct, section: section && direct.sections.some((s) => s.slug === section) ? section : null };
  }
  const legacy = normalizedTab ? LEGACY_ADMIN_TABS[normalizedTab] : undefined;
  const legacyPage = legacy ? open(findPage(legacy.group)) : null;
  if (legacy && legacyPage) return { page: legacyPage, section: legacy.section };
  return { page: PAGES[0], section: null };
}

/** Presentation only. A section follows the server's administration-read grant where it is marked; the Delivery plan is not locked, it is absent (engineering surface). */
function useSectionLocked(): (section: AdminSectionDef) => boolean {
  const session = useSession();
  return (section) => Boolean(section.administratorOnly && session && !session.canReadAdministration);
}

const LOCK_TITLE = "Restricted for this account";

/** One section's content: its panel, or the shared Restricted state where the session may not read it. */
function SectionBody({ section, locked }: { readonly section: AdminSectionDef; readonly locked: boolean }) {
  return (
    <Box component="section" id={`admin-section-${section.slug}`} aria-label={section.label} data-locked={locked ? "true" : "false"}
      sx={{ display: "flex", flexDirection: "column", gap: 2, flex: 1, minWidth: 0 }}>
      {locked
        ? <RestrictedPanel area={section.label} nextStep="Ask an administrator to grant your account access to this page." />
        : <PanelErrorBoundary label={`Administration > ${section.label}`} resetKey={section.slug}>{section.panel}</PanelErrorBoundary>}
    </Box>
  );
}

/** One Administration page. `/admin/registry` (or legacy `?screen=administration`) opens Device registry; enrollment is the one place a device enters the product. */
export function AdministrationScreen() {
  // The address is the state: the page and the open tab are read from it on every change (a tab switch here, the
  // browser's Back and Forward, any in-app link), so the screen, its tab and the lit navigation entry stay in step.
  const pathname = useLocationPathname();
  const search = useLocationSearch();
  const params = new URLSearchParams(search);
  const adminPathMatch = /^\/admin\/([^/]+)$/.exec(pathname);
  const effectiveTab = adminPathMatch
    ? decodeURIComponent(adminPathMatch[1])
    : pathname === "/m/operations/health"
      ? "platform"
      : params.get("tab");
  const effectiveSection =
    pathname === "/m/operations/health"
      ? params.get("section") ?? params.get("tab")
      : params.get("section");
  const route = resolveAdminRoute(effectiveTab, effectiveSection, useEngineeringSurfaces());
  const page = route.page;
  const addressTab = Math.max(0, page.sections.findIndex((s) => s.slug === route.section));
  const locationKey = `${pathname}${search}`;
  // Where the address cannot be written (not a browser, or the history API refuses), the click still selects in memory.
  const [picked, setPicked] = useState<{ readonly locationKey: string; readonly page: AdminGroupSlug; readonly tab: number } | null>(null);
  const tab = picked && picked.locationKey === locationKey && picked.page === page.slug ? picked.tab : addressTab;
  const locked = useSectionLocked();

  const select = (next: number) => {
    const nextSection = page.sections[next].slug;
    if (adminPathMatch) {
      const canonicalSlug = page.slug === "scheduled-jobs" ? "collection" : page.slug;
      if (pathname !== `/admin/${canonicalSlug}`) {
        navigateTo(`/admin/${canonicalSlug}?section=${encodeURIComponent(nextSection)}`, "replace");
      } else {
        writeUrlParams({ screen: null, tab: null, section: nextSection });
      }
    } else if (pathname === "/m/operations/health") {
      if (nextSection === "log-fleet-findings" || nextSection === "log-rare-events") {
        writeUrlParams({ screen: null, section: null, tab: nextSection });
      } else {
        navigateTo(`/admin/platform?section=${encodeURIComponent(nextSection)}`, "replace");
      }
    } else {
      // Standalone unit-test mount at `/`: preserve query-string tab selection.
      writeUrlParams({ screen: "administration", tab: page.slug, section: nextSection });
    }
    const nextKey = typeof window === "undefined" ? locationKey : `${window.location.pathname}${window.location.search}`;
    setPicked({ locationKey: nextKey, page: page.slug, tab: next });
  };
  // Enrollment belongs to the registry list itself: its buttons show on Device management only, not beside Credentials.
  const enrollment = page.slug === "registry" && page.sections[tab]?.slug === "device-management";

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader
        overline="Administration"
        title={page.label}
        subtitle={page.blurb}
        actions={
          enrollment ? (
            <>
              <ImportFromManagerTrigger />
              <AddDeviceDialogTrigger />
            </>
          ) : undefined
        }
      />
      {page.tabList ? (
        <M3Tabs
          key={page.slug}
          ariaLabel={page.tabList}
          value={tab}
          onChange={select}
          tabs={page.sections.map((section) => ({
            label: section.label,
            adornment: locked(section)
              ? <Box component="span" data-lock-badge title={LOCK_TITLE} sx={{ display: "inline-flex" }}><Icon name="lock" size={14} /></Box>
              : undefined,
            panel: <SectionBody section={section} locked={locked(section)} />,
          }))}
        />
      ) : (
        <SectionBody key={page.slug} section={page.sections[0]} locked={locked(page.sections[0])} />
      )}
    </ScreenRoot>
  );
}
