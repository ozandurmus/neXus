/** The words of the topology rebuild action (PATH_ANALYSIS_DESIGN.md §5: a build is a Security Administrator action, no device contacted). */
export const REBUILD_LABEL = "Rebuild topology from the stored inventory";
export const REBUILD_SENTENCE = "No device is contacted: the topology is built from the stored inventory.";
export const REBUILD_DONE = "Topology built.";

/** The refusal in its own words; nothing is built in any of these cases. */
export function rebuildFailureWord(error: unknown): string {
  const failure = (error ?? {}) as { status?: unknown; body?: { code?: unknown; error?: unknown } };
  const body = failure.body ?? {};
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : null;
  if (failure.status === 403 || code === "WRONG_ROLE") return "Only a Security Administrator can rebuild the topology.";
  if (code === "TOPOLOGY_REBUILD_IN_PROGRESS") return "A rebuild is already running. Evaluate again in a moment.";
  if (code === "TOPOLOGY_INPUT_TOO_LARGE") return "The stored inventory is too large to build a topology; nothing was built.";
  return `The rebuild failed (${code ?? "UNKNOWN"}); nothing was built.`;
}
