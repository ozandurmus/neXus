import type { PolicyCollectionSource, PolicyCollectionStatus } from "../../auth/adminApi";
import { failureLines, failureProblem, NOT_ITEMISED } from "./policyCollectionFailureWords";

/** How a source's newest collection ended (the closed words of the source card). */
export type CollectionOutcome = "RUNNING" | "CANCELLED" | "FAILED" | "PARTIAL" | "COMPLETED" | "UNKNOWN";
const runningStates = ["REQUESTED", "CLAIMED", "EXECUTING", "RECONCILING", "RUNNING"];
export const isRunning = (job: PolicyCollectionStatus) => runningStates.includes(job.state);
export function collectionOutcome(job: PolicyCollectionStatus): CollectionOutcome {
  if (isRunning(job)) return "RUNNING";
  if (job.state === "CANCELLED") return "CANCELLED";
  if (["FAILED", "REJECTED", "OUTCOME_UNKNOWN"].includes(job.state)) return "FAILED";
  if ((job.gapUnits ?? 0) > 0 || job.outcome === "PARTIAL" || job.reason?.startsWith("PARTIAL_SNAPSHOT")) return "PARTIAL";
  if (job.state === "COMPLETED") return "COMPLETED";
  return "UNKNOWN";
}

/** The newest collection of one source, reduced to what the Changes tab says about it. */
export interface SourceOutcome { outcome: CollectionOutcome; reason?: string; unitFailureCodes?: string[]; gapUnits?: number; collectedAt?: string }
/** `readFailed`: the sources answer could not be read, so no source has a known outcome. A source absent from `bySource` is UNKNOWN too. */
export interface SourceOutcomes { readFailed: boolean; bySource: ReadonlyMap<string, SourceOutcome> }

/** An unreadable sources answer: every policy's last collection outcome is UNKNOWN, never COMPLETED. */
export const UNREAD_SOURCE_OUTCOMES: SourceOutcomes = { readFailed: true, bySource: new Map() };
export function sourceOutcomesOf(sources: readonly PolicyCollectionSource[]): SourceOutcomes {
  const bySource = new Map<string, SourceOutcome>();
  for (const source of sources) {
    const job = source.collection;
    if (!job) continue;
    bySource.set(source.sourceId, { outcome: collectionOutcome(job), reason: job.reason, unitFailureCodes: job.unitFailureCodes, gapUnits: job.gapUnits, collectedAt: job.collectedAt });
  }
  return { readFailed: false, bySource };
}

/** The outcome of the source of one policy; a policy whose source has no collection in the answer is UNKNOWN. */
export function outcomeOf(sourceId: string, outcomes: SourceOutcomes | undefined): SourceOutcome | undefined {
  if (!outcomes) return undefined;
  return outcomes.readFailed ? { outcome: "UNKNOWN" } : outcomes.bySource.get(sourceId) ?? { outcome: "UNKNOWN" };
}
export const isCompleted = (outcome: SourceOutcome | undefined) => outcome === undefined || outcome.outcome === "COMPLETED";
/** Failed, then partial, then unknown, then the rest; completed last. */
export function outcomeRank(outcome: SourceOutcome | undefined): number {
  if (isCompleted(outcome)) return 9;
  return ["FAILED", "PARTIAL", "UNKNOWN", "CANCELLED", "RUNNING"].indexOf(outcome!.outcome);
}

/** The words for a policy line whose newest collection did not complete; nothing for a completed one. */
export function outcomeWords(outcome: SourceOutcome | undefined, readFailed: boolean): { headline: string; details: string[] } | null {
  if (isCompleted(outcome) || !outcome) return null;
  switch (outcome.outcome) {
    case "FAILED": return { headline: `last collection FAILED${outcome.reason ? ` — ${failureProblem(outcome.reason)}` : ""}`, details: [] };
    case "PARTIAL": {
      const codes = (outcome.unitFailureCodes ?? []).filter(code => code !== "VENDOR_NAME_NOT_UNIQUE");
      const lines = failureLines(codes, 2);
      return { headline: "last collection PARTIAL", details: codes.length === 0 ? [NOT_ITEMISED] : [...lines.lines.map(line => line.text), ...(lines.more > 0 ? [`+${lines.more} more codes`] : [])] };
    }
    case "CANCELLED": return { headline: "last collection CANCELLED", details: [] };
    case "RUNNING": return { headline: "a collection is running now; its outcome is not known yet", details: [] };
    default: return { headline: "last collection outcome UNKNOWN", details: readFailed ? [] : ["The sources answer carries no collection for this policy's source."] };
  }
}
