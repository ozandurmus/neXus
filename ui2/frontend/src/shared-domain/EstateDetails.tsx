import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Link from "@mui/material/Link";
import Typography from "@mui/material/Typography";

import { PRODUCT_NAME } from "../brand/product";
import { Icon, type IconName } from "../ui-kit/Icon";
import { Donut, UNKNOWN_COLOR } from "../ui-kit/Charts";
import { RankedBars, majorVersionVerdict, rankRows, reportedVersionVerdict } from "../ui-kit/RankedBars";
import { formatCount } from "../ui-kit/format";
import { StatePanel, Ts, vendorDisplayName } from "../ui-kit/States";
import { relativeAge } from "../ui-kit/time";
import type { FreshnessLevel } from "../ui-kit/freshness";
import { m3 } from "../theme/m3Theme";
import { operationsJobsHref } from "../contracts/links";
import type { DeviceSummary, OverviewView, VersionSlice } from "../auth/adminApi";

const CARD = { borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, p: 2.25, boxShadow: "none" } as const;
const q = (params: Record<string, string>) => `?${new URLSearchParams(params).toString()}`;

/** The inventory read ages when the section was built and carries every bucket; null (UNKNOWN) otherwise, never zeros. */
export function readAges(age: OverviewView["inventory_age"] | null | undefined): { lt24h: number; h24_72: number; gt72h: number; never: number; of: number } | null {
  if (!age || (age.state ?? "OK") !== "OK") return null;
  const { lt24h, h24_72, gt72h, never, of } = age;
  return typeof lt24h === "number" && typeof h24_72 === "number" && typeof gt72h === "number" && typeof never === "number" && typeof of === "number"
    ? { lt24h, h24_72, gt72h, never, of } : null;
}

/**
 * Software versions of a vendor the overview payload carries no version breakdown for (Fortinet, Cisco ASA), read
 * from the device list exactly as the devices report them: no recommended build, no judgement of age. A device that
 * reports no version is counted as Unknown. A management server (FortiManager) runs a different product and is left out.
 */
export function reportedVersions(devices: readonly DeviceSummary[], vendor: string, includeManagers = false): Array<{ label: string | null; count: number }> {
  const counts = new Map<string | null, number>();
  for (const d of devices) {
    if (d.vendor_hint !== vendor || d.enrollment_state !== "ENROLLED" || (!includeManagers && d.role === "management_server")) continue;
    const label = d.software_version?.trim() || null;
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  return [...counts.entries()].map(([label, count]) => ({ label, count }));
}

function SectionTitle({ icon, title, hint, right }: { readonly icon: IconName; readonly title: string; readonly hint?: string; readonly right?: ReactNode }) {
  return (
    <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", mb: 1.5, gap: 1, flexWrap: "wrap" }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1.25 }}>
        <Box sx={{ width: 30, height: 30, borderRadius: "8px", bgcolor: m3.primaryContainer, color: m3.primary, display: "grid", placeItems: "center" }}>
          <Icon name={icon} size={17} />
        </Box>
        <Box>
          <Typography sx={{ fontSize: 16, lineHeight: "24px", fontWeight: 600, color: m3.onSurface }}>{title}</Typography>
          {hint && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{hint}</Typography>}
        </Box>
      </Box>
      {right}
    </Box>
  );
}

/** Legend text only: the full label stays in the tooltip and the link. */
function shortLabel(vendor: "check_point" | "palo_alto", kind: "major" | "minor" | "model", label: string): string {
  if (vendor === "check_point" && kind === "minor") return label.replace(/\s*Jumbo\s+Take\s+/i, " · Take ");
  if (vendor === "check_point" && kind === "model") return label.replace(/^Check Point\s+/i, "");
  return label;
}

function VendorVersions({ vendor, name, majorTitle, minorTitle, modelTitle, versions, fallbackMinor, total }: {
  readonly vendor: "check_point" | "palo_alto"; readonly name: string; readonly majorTitle: string; readonly minorTitle: string;
  readonly modelTitle: string;
  readonly versions: { major: VersionSlice[]; minor: VersionSlice[]; model?: VersionSlice[] } | undefined;
  readonly fallbackMinor?: Array<{ level: string | null; count: number }>;
  readonly total: number | undefined;
}) {
  const accent = vendor === "check_point" ? m3.cp : m3.pan;
  const all = q({ screen: "inventory", vendor });
  const link = (kind: "major" | "minor" | "model", label: string | null) => {
    const value = label ?? "unknown";
    if (kind === "major") return q({ screen: "inventory", vendor, sw_major: value });
    if (kind === "model") return q({ screen: "inventory", vendor, hw_model: value });
    return vendor === "check_point" ? q({ screen: "inventory", vendor, hotfix_level: value }) : q({ screen: "inventory", vendor, sw_version: value });
  };
  const minorRaw = versions?.minor ?? (fallbackMinor ?? []).map((h) => ({ label: h.level, count: h.count }));
  const part = (kind: "major" | "minor" | "model", title: string, raw: readonly VersionSlice[]) => (
    <RankedBars key={kind} title={title} rows={rankRows(raw.map((s) => ({ ...s, href: link(kind, s.label) })), { otherHref: all })
      .map((r) => (r.kind === "named" ? { ...r, display: shortLabel(vendor, kind, r.display) } : r))} />
  );
  return (
    <Card sx={CARD}>
      <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", mb: 1.5 }}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
          <Box sx={{ width: 9, height: 9, borderRadius: "2px", bgcolor: accent }} />
          <Typography sx={{ fontSize: 16, fontWeight: 600 }}>{name}</Typography>
        </Box>
        <Link href={all} sx={{ fontSize: 13 }}>{formatCount(total)} devices</Link>
      </Box>
      <Typography data-testid="version-verdict" sx={{ fontSize: 13.5, fontWeight: 600, color: m3.onSurface, mb: 1.5 }}>
        {majorVersionVerdict(vendor, versions?.major ?? [])}
      </Typography>
      <Box sx={{ display: "grid", gap: 2.5, gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
        {part("major", majorTitle, versions?.major ?? [])}
        {part("minor", minorTitle, minorRaw)}
        {part("model", modelTitle, versions?.model ?? [])}
      </Box>
    </Card>
  );
}

function PolicyInstallCard({ p, hideOpenLink = false }: { readonly p: OverviewView["policy_install"]; readonly hideOpenLink?: boolean }) {
  const buckets: Array<[string, number | undefined]> = [
    ["Today", p?.today], ["Yesterday", p?.yesterday], ["2–7 days ago", p?.days_2_7], ["Earlier", p?.older], ["Not read yet", p?.unknown],
  ];
  return (
    <Card sx={CARD}>
      <SectionTitle icon="config" title="Policy installed" hint={`as each gateway reports it · read every evening 23:00${p?.last_read_at ? ` · last read ${relativeAge(p.last_read_at)}` : ""}`}
        right={hideOpenLink ? undefined : <Link href="?screen=inventory" sx={{ fontSize: 13 }}>Open Configuration</Link>} />
      {!p || p.state !== "OK" ? (
        <StatePanel variant="not_evaluated" title="Not read yet" body="The first read runs at 23:00 with the nightly inventory collection." />
      ) : (
        <>
          <Box sx={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))", gap: 1.5 }}>
            {buckets.map(([label, n]) => (
              <Box key={label} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: "8px", px: 1.5, py: 1 }}>
                <Typography sx={{ fontSize: 12, color: m3.onSurfaceVar }}>{label}</Typography>
                <Typography sx={{ fontSize: 20, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{formatCount(n)}</Typography>
              </Box>
            ))}
          </Box>
          <Box data-testid="policy-install-meta" sx={{ mt: 1.5, pt: 1.25, borderTop: `1px solid ${m3.outlineVar}`, display: "flex", flexWrap: "wrap", columnGap: 3, rowGap: 0.75, alignItems: "baseline" }}>
            <Box sx={{ display: "inline-flex", alignItems: "baseline", gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Gateways</Typography>
              <Typography sx={{ fontSize: 13, fontWeight: 600, color: m3.onSurface, fontVariantNumeric: "tabular-nums" }}>{formatCount(p.of)}</Typography>
            </Box>
            <Box sx={{ display: "inline-flex", alignItems: "baseline", gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Oldest install</Typography>
              <Ts at={p.oldest_at} />
            </Box>
            <Box sx={{ display: "inline-flex", alignItems: "baseline", gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Newest install</Typography>
              <Ts at={p.newest_at} />
            </Box>
          </Box>
        </>
      )}
    </Card>
  );
}

/** The vendors whose versions come only from the device list (no platform donut): one bar each on the Fleet summary (1.5). */
export const REPORTED_VERSION_VENDORS = ["fortinet", "cisco_asa", "bluecoat", "radware", "infoblox"] as const;

/**
 * Freshness donut colours (UI review 2026-12-07, Lane J & PO UD-2c):
 * never green (freshness is an age, not corroborated health) and never red (stale over 72 h is `warn`, not a fault).
 */
export const FRESHNESS_DONUT_COLOR: Readonly<Record<FreshnessLevel, string>> = {
  fresh: "#3b6ea5",
  ageing: "#e8c468",
  stale: "#d98200",
  unknown: UNKNOWN_COLOR,
};

const OTHER_VENDOR_SWATCH: Readonly<Record<string, string>> = {
  fortinet: m3.ftnt,
  cisco_asa: m3.asa,
};

function ReportedVersionBars({ fleet }: { readonly fleet: readonly DeviceSummary[] }) {
  const bars = REPORTED_VERSION_VENDORS.map((vendor) => ({ vendor, slices: reportedVersions(fleet, vendor, true) })).filter((b) => b.slices.length > 0);
  if (bars.length === 0) return null;
  return (
    <Card sx={{ ...CARD, display: "flex", flexDirection: "column", gap: 1.75 }} data-reported-versions>
      <SectionTitle icon="grid" title="Other vendors · version as reported" hint="From the device list · enrolled devices · each slice opens the device list" />
      <Box data-testid="reported-versions-grid" sx={{ display: "grid", gap: 2.5, gridTemplateColumns: { xs: "1fr", lg: "1fr 1fr" }, alignItems: "start" }}>
        {bars.map(({ vendor, slices }) => {
          const total = slices.reduce((n, x) => n + x.count, 0);
          return (
            <Box key={vendor} sx={{ minWidth: 0 }}>
              <Box sx={{ display: "flex", alignItems: "center", gap: 1, mb: 0.25 }}>
                <Box sx={{ width: 9, height: 9, borderRadius: "2px", bgcolor: OTHER_VENDOR_SWATCH[vendor] ?? m3.outline, flex: "none" }} />
                <Typography sx={{ fontSize: 13, fontWeight: 600 }}>{vendorDisplayName(vendor)} · {formatCount(total)} {total === 1 ? "device" : "devices"}</Typography>
              </Box>
              <Typography data-testid="version-verdict" sx={{ fontSize: 12.5, color: m3.onSurfaceVar, mb: 0.75 }}>{reportedVersionVerdict(slices)}</Typography>
              <RankedBars title="Version as reported" rows={rankRows(
                slices.map((x) => ({ label: x.label, count: x.count, href: x.label ? q({ screen: "inventory", vendor, sw_version: x.label }) : q({ screen: "inventory", vendor }) })),
                { otherHref: q({ screen: "inventory", vendor }), unknownWord: "Unknown" })} />
            </Box>
          );
        })}
      </Box>
    </Card>
  );
}

/** Running-jobs summary value: never claims "oldest none" when jobs are actually running. */
export function runningJobsSummary(running: number | null | undefined, oldestSubmittedAt: string | null | undefined): string {
  if (typeof running !== "number") return "UNKNOWN";
  if (running === 0) return "0";
  return oldestSubmittedAt
    ? `${formatCount(running)} · oldest started ${relativeAge(oldestSubmittedAt)}`
    : `${formatCount(running)} · oldest start UNKNOWN`;
}

export function EstateDetails({ data, onDevicesScreen = false, fleet }: {
  readonly data: OverviewView;
  readonly onDevicesScreen?: boolean;
  readonly fleet?: readonly DeviceSummary[];
}) {
  const age = readAges(data.inventory_age);
  const p = data.platform ?? {};
  const n = data.nexus ?? {};
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <PolicyInstallCard p={data.policy_install} hideOpenLink={onDevicesScreen} />

      <Box>
        <SectionTitle icon="grid" title="Software and hardware" hint={`Per vendor, from the latest reads · facts ${relativeAge(p.evidence_at)} · each slice opens the device list`} />
        <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", lg: "1fr 1fr" } }}>
          <VendorVersions vendor="check_point" name={vendorDisplayName("check_point")} majorTitle="Major version" minorTitle="Jumbo hotfix"
            modelTitle="Appliance" versions={p.versions?.check_point} fallbackMinor={p.hotfix_levels} total={p.check_point} />
          <VendorVersions vendor="palo_alto" name={vendorDisplayName("palo_alto")} majorTitle="PAN-OS major" minorTitle="Exact version"
            modelTitle="Model" versions={p.versions?.palo_alto} total={p.palo_alto} />
        </Box>
      </Box>
      {fleet && <ReportedVersionBars fleet={fleet} />}

      <Card sx={CARD} data-testid="freshness-card">
        <SectionTitle icon="devices" title="Data freshness per device"
          hint={age ? `${formatCount(age.of)} active devices · newest read per device` : "UNKNOWN active devices · newest read per device"}
          right={<Link href={operationsJobsHref()} underline="hover" sx={{ fontSize: 13 }}>{PRODUCT_NAME} jobs →</Link>} />
        <Box sx={{ display: "grid", gap: 3, gridTemplateColumns: { xs: "1fr", md: "minmax(0, 1.15fr) minmax(0, 1fr)" }, alignItems: "center" }}>
          <Box sx={{ minWidth: 0 }}>
            {age ? (
              <Donut title="Last successful inventory" centerLabel="devices" slices={[
                { label: "under 24 h", display: "under 24 h", count: age.lt24h, color: FRESHNESS_DONUT_COLOR.fresh, href: q({ screen: "inventory", inventory_age: "lt24h" }) },
                { label: "24–72 h", display: "24–72 h", count: age.h24_72, color: FRESHNESS_DONUT_COLOR.ageing, href: q({ screen: "inventory", inventory_age: "24h_72h" }) },
                { label: "over 72 h", display: "over 72 h", count: age.gt72h, color: FRESHNESS_DONUT_COLOR.stale, href: q({ screen: "inventory", inventory_age: "gt72h" }) },
                { label: "never", display: "never", count: age.never, color: FRESHNESS_DONUT_COLOR.unknown, href: q({ screen: "inventory", inventory_age: "never" }) },
              ].filter((s) => s.count > 0)} />
            ) : (
              <Typography data-testid="read-ages-unknown" variant="body2" sx={{ color: m3.neutralInk }}>UNKNOWN — the read ages of the devices could not be read.</Typography>
            )}
          </Box>
          <Box data-testid="collection-activity" sx={{ minWidth: 0, display: "flex", flexDirection: "column", gap: 0.75,
            borderLeft: { xs: "none", md: `1px solid ${m3.outlineVar}` }, borderTop: { xs: `1px solid ${m3.outlineVar}`, md: "none" },
            pl: { xs: 0, md: 3 }, pt: { xs: 1.5, md: 0 } }}>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar, letterSpacing: "0.06em", fontWeight: 600 }}>COLLECTION ACTIVITY</Typography>
            {[
              ["Completed (24 h)", formatCount(n.completed_24h)],
              ["Running now", runningJobsSummary(n.running, n.oldest_running_submitted_at)],
              ["Last Check Point inventory", relativeAge(n.last_inventory?.check_point)],
              ["Last Palo Alto inventory", relativeAge(n.last_inventory?.palo_alto)],
            ].map(([label, value]) => (
              <Box key={label} sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 1.5 }}>
                <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>{label}</Typography>
                <Typography sx={{ fontSize: 12.5, fontWeight: 600, color: value === "UNKNOWN" ? m3.neutralInk : m3.onSurface, fontVariantNumeric: "tabular-nums", textAlign: "right" }}>
                  {value}
                </Typography>
              </Box>
            ))}
          </Box>
        </Box>
      </Card>
    </Box>
  );
}
