import { useState } from "react";
import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { EmptyPanel } from "../../ui-kit/ScreenLayout";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { Stamp } from "../../ui-kit/PresentedText";
import { m3 } from "../../theme/m3Theme";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import {
  getProjectPlan,
  type ProjectPlanBacklogItem,
  type ProjectPlanBuild,
  type ProjectPlanFeature,
  type ProjectPlanTrack,
  type ProjectPlanView,
} from "../../auth/adminApi";
import { describeApiError } from "../../ui-kit/apiErrorText";
import type { Tone } from "../../ui-kit/tone";

// Automated and real-environment validation remain open until delivery is closed.
const TERMINAL_BACKLOG_STATUSES = new Set(["done", "complete", "complete_with_followup", "deferred"]);

const ROADMAP_STATUS_TONE: Record<string, Tone> = {
  done: "ok",
  complete: "ok",
  complete_with_followup: "ok",
  automated_validated: "ok",
  real_env_validated: "ok",
  in_progress: "attn",
  blocked: "bad",
  deferred: "warn",
};

function roadmapStatusTone(status: string | null | undefined): Tone {
  return ROADMAP_STATUS_TONE[status ?? ""] ?? "neutral";
}

function roadmapStatusLabel(status: string | null | undefined): string {
  const value = (status || "planned").replaceAll("_", " ");
  return value.replace(/\b\w/g, (c) => c.toUpperCase());
}

function formatPercent(value: number | null | undefined): string {
  return `${(value ?? 0).toFixed(1)}%`;
}

const cardSx = {
  bgcolor: m3.scLowest,
  boxShadow: m3.e1,
  borderRadius: "16px",
  p: 2.5,
  display: "flex",
  flexDirection: "column",
  gap: 1,
} as const;

function ProgressBar({ value }: { readonly value: number | null | undefined }) {
  const pct = Math.max(0, Math.min(100, value ?? 0));
  return (
    <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
      <Box sx={{ flex: 1, height: 8, borderRadius: 4, bgcolor: m3.scHigh, overflow: "hidden" }}>
        <Box sx={{ width: `${pct}%`, height: "100%", bgcolor: m3.primary, borderRadius: 4 }} />
      </Box>
      <Typography variant="body2" sx={{ minWidth: 44, textAlign: "right" }}>
        {formatPercent(pct)}
      </Typography>
    </Box>
  );
}

/** The plan is a long page (UI review 2026-10-18, F-20): every section has an anchor and the index above jumps to it. */
const sectionId = (title: string) => `plan-section-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
const PLAN_SECTIONS = [
  "Java UI2 product roadmap", "Now / Next / Upcoming", "Major tracks", "Java feature backlog",
  "Java technical debt, security & release gates", "Converted Python lessons — historical / derived", "Completed features", "Java product build history",
] as const;

function SectionIndex() {
  return (
    <Box component="nav" aria-label="Delivery plan sections"
      sx={{ position: "sticky", top: 0, zIndex: 2, display: "flex", flexWrap: "wrap", alignItems: "center", gap: 0.75, px: 1.5, py: 1,
        bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, borderRadius: "10px" }}>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600, letterSpacing: "0.06em", textTransform: "uppercase", mr: 0.5 }}>On this page</Typography>
      {PLAN_SECTIONS.map((title) => (
        <Box key={title} component="button" type="button" onClick={() => document.getElementById(sectionId(title))?.scrollIntoView?.({ behavior: "smooth", block: "start" })}
          sx={{ border: "none", cursor: "pointer", font: "inherit", fontSize: 13, color: m3.primary, bgcolor: "transparent", px: 1, py: 0.25, borderRadius: "6px",
            "&:hover": { bgcolor: m3.scLow } }}>
          {title}
        </Box>
      ))}
    </Box>
  );
}

function Section({ title, children }: { readonly title: string; readonly children: ReactNode }) {
  return (
    <Box id={sectionId(title)} sx={{ display: "flex", flexDirection: "column", gap: 1.25, scrollMarginTop: 64 }}>
      <Typography variant="h3">{title}</Typography>
      {children}
    </Box>
  );
}

function HeroCards({ plan }: { readonly plan: ProjectPlanView }) {
  const openBacklogCount = plan.backlog.filter((item) => !TERMINAL_BACKLOG_STATUSES.has(item.status)).length;
  return (
    <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))" }}>
      <Card sx={cardSx}>
        <Typography variant="body2" sx={{ textTransform: "uppercase", letterSpacing: "0.5px" }}>
          Declared roadmap completion
        </Typography>
        <Typography variant="h1" aria-label="Declared roadmap completion percent">
          {formatPercent(plan.overall_progress_percent)}
        </Typography>
        <ProgressBar value={plan.overall_progress_percent} />
        <Typography variant="body2">
          Across the declared product roadmap. This is acceptance-criterion completion, not a time estimate.
        </Typography>
      </Card>
      <Card sx={cardSx}>
        <Typography variant="body2" sx={{ textTransform: "uppercase", letterSpacing: "0.5px" }}>
          Current major track
        </Typography>
        <Typography variant="h4">{plan.current_track ?? "—"}</Typography>
        <Typography variant="h2" aria-label="Current track completion percent">
          {formatPercent(plan.current_track_progress_percent)}
        </Typography>
        <ProgressBar value={plan.current_track_progress_percent} />
        <Typography variant="body2">
          {plan.progress_contract ?? "Roadmap progress is computed from completed acceptance criteria."}
        </Typography>
      </Card>
      <Card sx={cardSx}>
        <Typography variant="body2" sx={{ textTransform: "uppercase", letterSpacing: "0.5px" }}>
          Open backlog
        </Typography>
        <Typography variant="h1" aria-label="Open backlog count">{openBacklogCount}</Typography>
        {/* The big number is the sum of the OPEN statuses listed right under it; closed statuses are listed apart, so the
            card reconciles (Astra review 2026-09-23: "Open backlog 92" sat above counts that added up to 97). */}
        {(["open", "closed"] as const).map((group) => {
          const rows = Object.entries(plan.backlog_counts).filter(([status]) => (group === "closed") === TERMINAL_BACKLOG_STATUSES.has(status));
          if (rows.length === 0) return null;
          return (
            <Stack key={group} spacing={0.5}>
              <Typography variant="caption" sx={{ textTransform: "uppercase", letterSpacing: "0.06em", fontWeight: 600 }}>
                {group === "open" ? `Open · ${rows.reduce((n, [, c]) => n + c, 0)}` : `Closed · ${rows.reduce((n, [, c]) => n + c, 0)}`}
              </Typography>
              {rows.map(([status, count]) => (
                <Box key={status} sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 1 }}>
                  <Typography variant="body2">{roadmapStatusLabel(status)}</Typography>
                  <StatusChip tone={roadmapStatusTone(status)} label={String(count)} dense />
                </Box>
              ))}
            </Stack>
          );
        })}
      </Card>
    </Box>
  );
}

function NowNextSection({ plan }: { readonly plan: ProjectPlanView }) {
  const nowNext = plan.now_next;
  const upcoming = nowNext.upcoming ?? [];
  return (
    <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))" }}>
      <Card sx={cardSx}>
        <Typography variant="body2" sx={{ fontWeight: 700 }}>CURRENT RECORDED MOVEMENT</Typography>
        <Typography variant="h4">{nowNext.now?.build ?? "—"}</Typography>
        <Typography variant="body1">{nowNext.now?.title ?? "Current build"}</Typography>
        <StatusChip tone={roadmapStatusTone(nowNext.now?.status)} label={roadmapStatusLabel(nowNext.now?.status)} dense />
        {nowNext.now?.goal ? <Typography variant="body2">{nowNext.now.goal}</Typography> : null}
      </Card>
      <Card sx={cardSx}>
        <Typography variant="body2" sx={{ fontWeight: 700 }}>NEXT</Typography>
        <Typography variant="h4">{nowNext.next?.build ?? "—"}</Typography>
        <Typography variant="body1">{nowNext.next?.title ?? "Unassigned — pending Product Owner sequencing"}</Typography>
        {nowNext.next?.goal ? <Typography variant="body2">{nowNext.next.goal}</Typography> : null}
      </Card>
      <Card sx={cardSx}>
        <Typography variant="body2" sx={{ fontWeight: 700 }}>UPCOMING</Typography>
        <Stack spacing={1}>
          {upcoming.map((item, index) => (
            <Box key={`${item.build}-${index}`} sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 1 }}>
              <Typography variant="body2" sx={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {item.title}
              </Typography>
              <StatusChip tone={roadmapStatusTone(item.status)} label={roadmapStatusLabel(item.status)} dense />
            </Box>
          ))}
        </Stack>
      </Card>
    </Box>
  );
}

function TracksSection({
  tracks,
  currentTrackId,
}: {
  readonly tracks: ProjectPlanTrack[];
  readonly currentTrackId: string | null;
}) {
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  const toggle = (id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  return (
    <Stack spacing={1.5}>
      {tracks.map((track) => {
        const isCurrent = track.id === currentTrackId;
        const isExpanded = expanded.has(track.id);
        return (
          <Card
            key={track.id}
            sx={{ ...cardSx, boxShadow: "none", border: `1px solid ${isCurrent ? m3.primary : m3.outlineVar}` }}
          >
            <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 1 }}>
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="body2">
                  {track.id}
                  {track.theme ? ` · ${track.theme}` : ""}
                </Typography>
                <Typography variant="h4">{track.title}</Typography>
              </Box>
              <Stack direction="row" spacing={0.75} alignItems="center">
                {isCurrent ? <StatusChip tone="ok" label="Current" dense /> : null}
                <StatusChip tone={roadmapStatusTone(track.status)} label={roadmapStatusLabel(track.status)} dense />
              </Stack>
            </Box>
            <ProgressBar value={track.progress_percent} />
            <Typography variant="body2">
              {track.done_features} complete feature{track.done_features === 1 ? "" : "s"} · {track.feature_count} tracked
            </Typography>
            <Box
              role="button"
              tabIndex={0}
              aria-expanded={isExpanded}
              onClick={() => toggle(track.id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") toggle(track.id);
              }}
              sx={{ cursor: "pointer" }}
            >
              <Typography variant="body2" sx={{ color: m3.primary, fontWeight: 500 }}>
                {isExpanded ? "Hide feature map" : "Show feature map"}
              </Typography>
            </Box>
            {isExpanded && (
              <Stack spacing={1}>
                {track.features.map((feature) => (
                  <Box
                    key={feature.id}
                    sx={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 1,
                      px: 1.5,
                      py: 1,
                      border: "1px solid",
                      borderColor: "divider",
                      borderRadius: 1.5,
                    }}
                  >
                    <Box sx={{ minWidth: 0 }}>
                      <Typography variant="body2" sx={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {feature.title}
                      </Typography>
                      <Typography variant="caption" color="text.secondary">
                        {feature.target || feature.introduced || ""}
                      </Typography>
                    </Box>
                    <Stack direction="row" spacing={1} alignItems="center">
                      <StatusChip tone={roadmapStatusTone(feature.status)} label={roadmapStatusLabel(feature.status)} dense />
                      <Typography variant="body2">{formatPercent(feature.progress_percent)}</Typography>
                    </Stack>
                  </Box>
                ))}
              </Stack>
            )}
          </Card>
        );
      })}
    </Stack>
  );
}

/** WORKER.md AC-4: a group is expanded by default when it holds a P0 or an in_progress row. */
function backlogDefaultExpandedCategories(groups: ReadonlyMap<string, readonly ProjectPlanBacklogItem[]>): Set<string> {
  const result = new Set<string>();
  for (const [category, rows] of groups) {
    if (rows.some((row) => row.priority === "P0" || row.status === "in_progress")) {
      result.add(category);
    }
  }
  return result;
}

function BacklogSection({ items }: { readonly items: ProjectPlanBacklogItem[] }) {
  const groups = new Map<string, ProjectPlanBacklogItem[]>();
  for (const item of items) {
    const category = item.category || "Other";
    const rows = groups.get(category) ?? [];
    rows.push(item);
    groups.set(category, rows);
  }
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => backlogDefaultExpandedCategories(groups));
  const toggle = (category: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(category)) next.delete(category);
      else next.add(category);
      return next;
    });
  };
  return (
    <Stack spacing={1.25}>
      {[...groups.entries()].map(([category, rows]) => {
        const isExpanded = expanded.has(category);
        return (
          <Box key={category} sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
            <Box
              role="button"
              tabIndex={0}
              aria-expanded={isExpanded}
              aria-label={category}
              onClick={() => toggle(category)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") toggle(category);
              }}
              sx={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                cursor: "pointer",
                bgcolor: m3.scHigh,
                borderRadius: 2,
                px: 1.5,
                py: 1,
              }}
            >
              <Typography variant="body2">{category}</Typography>
              <StatusChip tone="neutral" label={String(rows.length)} dense />
            </Box>
            {isExpanded && (
              <Stack spacing={1}>
                {rows.map((row) => (
                  <Box
                    key={row.id}
                    sx={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 0.25,
                      px: 1.5,
                      py: 1,
                      border: "1px solid",
                      borderColor: "divider",
                      borderRadius: 1.5,
                    }}
                  >
                    <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 1 }}>
                      <Typography variant="body2">{row.title}</Typography>
                      <Stack direction="row" spacing={0.75} alignItems="center">
                        {row.priority ? <StatusChip tone="neutral" label={row.priority} dense /> : null}
                        <StatusChip tone={roadmapStatusTone(row.status)} label={roadmapStatusLabel(row.status)} dense />
                      </Stack>
                    </Box>
                    <Typography variant="caption" color="text.secondary">
                      Target: {row.target || "Unscheduled"}
                    </Typography>
                    {row.note ? <Typography variant="body2">{row.note}</Typography> : null}
                  </Box>
                ))}
              </Stack>
            )}
          </Box>
        );
      })}
    </Stack>
  );
}

function CompletedFeaturesSection({ features }: { readonly features: ProjectPlanFeature[] }) {
  return (
    <Stack spacing={1.25}>
      {features.map((feature) => (
        <Card key={feature.id} sx={{ ...cardSx, boxShadow: "none", border: `1px solid ${m3.outlineVar}` }}>
          <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 1 }}>
            <Box sx={{ minWidth: 0 }}>
              <Typography variant="body2">{feature.introduced || "Delivered"}</Typography>
              <Typography variant="h4">{feature.title}</Typography>
            </Box>
            <StatusChip tone="ok" label="Complete" dense />
          </Box>
          {feature.summary ? <Typography variant="body2">{feature.summary}</Typography> : null}
          {feature.why ? (
            <Box>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>Why it matters</Typography>
              <Typography variant="body2">{feature.why}</Typography>
            </Box>
          ) : null}
          {feature.evidence ? (
            <Box>
              <Typography variant="body2" sx={{ fontWeight: 500 }}>Validated evidence</Typography>
              <Typography variant="body2">{feature.evidence}</Typography>
            </Box>
          ) : null}
        </Card>
      ))}
    </Stack>
  );
}

function BuildHistorySection({
  builds,
  archivedCount,
}: {
  readonly builds: ProjectPlanBuild[];
  readonly archivedCount: number;
}) {
  return (
    <Stack spacing={1}>
      {builds.map((build) => (
        <Box
          key={build.build}
          sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 1.5, px: 1.5, py: 1, border: "1px solid", borderColor: "divider", borderRadius: 1.5 }}
        >
          <Typography variant="body2" sx={{ minWidth: 100 }}>{build.build}</Typography>
          <Box sx={{ flex: 1, minWidth: 0 }}>
            <Typography variant="body2" sx={{ fontWeight: 500 }}>{build.title}</Typography>
            {build.summary ? (
              <Typography variant="caption" color="text.secondary">{build.summary}</Typography>
            ) : null}
          </Box>
          <StatusChip tone={roadmapStatusTone(build.status)} label={roadmapStatusLabel(build.status)} dense />
        </Box>
      ))}
      {archivedCount > 0 ? (
        <Typography variant="caption" color="text.secondary">
          {archivedCount} build{archivedCount === 1 ? "" : "s"} archived (all historical lines)
        </Typography>
      ) : null}
    </Stack>
  );
}

function WarningsAndNotesSection({ warnings, notes }: { readonly warnings: string[]; readonly notes: string[] }) {
  return (
    <Stack spacing={1.5}>
      {warnings.length > 0 ? (
        <Card sx={{ bgcolor: m3.warningContainer, borderRadius: "16px", p: 2, display: "flex", flexDirection: "column", gap: 0.5, boxShadow: "none" }}>
          <Typography variant="h4" sx={{ color: m3.onWarningContainer }}>Roadmap metadata warning</Typography>
          {warnings.map((warning, index) => (
            <Typography key={index} variant="body2" sx={{ color: m3.onWarningContainer }}>
              {warning}
            </Typography>
          ))}
        </Card>
      ) : null}
      <Stack spacing={0.75}>
        {notes.map((note, index) => (
          <Box key={index} sx={{ display: "flex", gap: 1 }}>
            <Typography variant="body2">•</Typography>
            <Typography variant="body2">{note}</Typography>
          </Box>
        ))}
      </Stack>
    </Stack>
  );
}

/** Java product scope, delivery gates and separately labeled historical lessons. */
/** Says why the snapshot freshness reads as it does; UNKNOWN is only ever "no review date". */
export function freshnessExplanation(plan: ProjectPlanView): string {
  const meta = plan.source_metadata;
  const freshness = meta?.freshness ?? "UNKNOWN";
  const reviewedBuild = meta?.reviewed_current_build ?? null;
  if (freshness === "UNAVAILABLE") return "The Java product plan snapshot is unavailable.";
  if (reviewedBuild !== (plan.current_build ?? null)) {
    return `The review covers ${reviewedBuild ?? "no recorded build"}, but the recorded current build is ${plan.current_build ?? "UNKNOWN"}.`;
  }
  if (freshness === "UNKNOWN") return "The review date is absent or unreadable, so the age of the review is UNKNOWN.";
  return `The review covers the recorded current build ${plan.current_build ?? "UNKNOWN"}; freshness is the age of that review.`;
}

export function ProjectPlanPanel() {
  const { data: plan, error, rawError, refresh } = useFetchOnMount(() => getProjectPlan(), describeApiError);

  if (error && plan === null) {
    return isRestricted(rawError)
      ? <RestrictedPanel area="Delivery plan" />
      : <StatePanel variant="error" title="Delivery plan unavailable" body="The delivery plan could not be read." code={error}
          action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }

  if (plan === null) {
    return <StatePanel variant="empty" title="Delivery plan" body="Loading…" />;
  }

  if (plan.metadata_warnings.includes("No project-plan source is configured.")) {
    return <EmptyPanel title="Project plan unavailable" body="No project-plan source is configured." />;
  }

  return (
    <Stack spacing={3}>
      <SectionIndex />
      <Section title="Java UI2 product roadmap">
        <Typography variant="body2" component="div">Current recorded product build: {plan.current_product_build ?? "UNKNOWN"}. Deployed software version: {plan.deployed_commit ? <>{plan.deployed_commit.slice(0, 12)}{plan.deployed_at ? <> · deployed <Stamp at={plan.deployed_at} /></> : null}</> : "UNKNOWN"}.</Typography>
        <Typography variant="body2" component="div">Source review: <Stamp at={plan.source_metadata?.reviewed_at} /> · Freshness: {plan.source_metadata?.freshness ?? "UNKNOWN"}</Typography>
        <Typography variant="body2" component="div" data-testid="freshness-explanation">{freshnessExplanation(plan)}</Typography>
        <Typography variant="body2" sx={{ overflowWrap: "anywhere" }}>Source revision: {plan.source_metadata?.revision ?? "UNKNOWN"}</Typography>
        <Typography variant="body2">{plan.source_metadata?.update_policy}</Typography>
        <Box sx={{ alignSelf: "flex-start" }}><M3Button emphasis="outlined" onClick={refresh}>Refresh project plan</M3Button></Box>
      </Section>
      <HeroCards plan={plan} />
      <Section title="Now / Next / Upcoming">
        <NowNextSection plan={plan} />
      </Section>
      <Section title="Major tracks">
        <TracksSection tracks={plan.tracks} currentTrackId={plan.current_track} />
      </Section>
      <Section title="Java feature backlog">
        <BacklogSection items={plan.backlog.filter(item => item.classification === "java_feature")} />
      </Section>
      <Section title="Java technical debt, security & release gates">
        <BacklogSection items={plan.backlog.filter(item => item.classification !== "java_feature")} />
      </Section>
      <Section title="Converted Python lessons — historical / derived">
        <Typography variant="body2">Historical outcomes are provenance, never Java delivery or real-environment validation.</Typography>
        {(plan.converted_lessons ?? []).map(lesson => (
          <Card key={lesson.id} sx={cardSx}>
            <Typography variant="h4">{lesson.title}</Typography>
            <Typography variant="body2">Source: {lesson.source_id} · Historical status: {lesson.source_status}</Typography>
            <Typography variant="body2">{lesson.java_application}</Typography>
            <Typography variant="body2">Java target: {lesson.target}</Typography>
          </Card>
        ))}
      </Section>
      <Section title="Completed features">
        <CompletedFeaturesSection features={plan.completed_features} />
      </Section>
      <Section title="Java product build history">
        <BuildHistorySection builds={plan.build_history} archivedCount={plan.archived_build_count} />
      </Section>
      <Typography variant="body2">{plan.excluded_backlog_count ?? 0} historical, agent-operation or unclassified backlog records excluded from the product roadmap.</Typography>
      <WarningsAndNotesSection warnings={plan.metadata_warnings} notes={plan.roadmap_notes} />
    </Stack>
  );
}
