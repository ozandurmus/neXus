/** The words of the topology conflicts and overrides panel (TOPOLOGY_CONFLICTS_GUIDE_2026_11_05.md section 3; shortened, no new claims). */

export const TOPOLOGY_PANEL_TITLE = "Topology: conflicts and link overrides";
export const TOPOLOGY_PANEL_INTRO =
  "What the builder refused to guess in the held topology, and the link overrides an operator recorded. Read from the held topology; no device is contacted.";
export const TOPOLOGY_UNREADABLE = "UNKNOWN: the topology could not be read.";
export const OVERRIDES_UNREADABLE = "UNKNOWN: the link overrides could not be read.";
export const NOT_BUILT_WORDS = "NOT_BUILT: no topology is held, so there are no conflicts to list.";
export const NEWER_BUILD_WORDS = "A newer stored build exists than the one held; the lists below describe the held topology only.";
export const NO_CONFLICTS_WORDS = "The held topology records no conflicts.";
export const NO_OVERRIDES_WORDS = "No link override is stored.";
export const CREATE_HINT = "Overrides are created with the command topology-override-add (see the CLI reference).";
export const UNKNOWN_KIND_WORDS = "No description for this conflict kind.";
export const REVOKE_DONE = "Revoked; rebuild the topology to apply it.";
export const REVOKE_CONFIRM_TAIL = "The held topology changes only at the next rebuild.";
export const OPEN_WORDS = "OPEN";
export const OVERRIDDEN_WORDS = "resolved by an override in this build";

export const EXITS_TITLE = "Where paths leave the known network";
export const EXITS_INTRO =
  "Next-hop addresses that no known device holds, largest share of the routes first. The top rows are the switches and routers to add next.";
export const EXITS_UNREADABLE = "UNKNOWN: the exit addresses could not be read.";
export const NO_EXITS_WORDS = "No route read points at an address outside the known devices.";
export const VSX_LINK_WORDS = "VSX internal link";

export const EXIT_ROW_CAP = 25;
export const CONFLICT_ROW_CAP = 25;
export const OVERRIDE_ROW_CAP = 50;

/** One line per kind: the guide's "Meaning" and "Operator action". */
export const CONFLICT_KIND_WORDS: Readonly<Record<string, string>> = {
  DUPLICATE_PRIVATE_PREFIX:
    "The same private network number is used on nodes nothing proves to be one segment, so they stay separate. Leave it if they are different networks (or record a suppress-link override); if it is one network, record a force-link override.",
  OVERLAPPING_PREFIX:
    "Two neighbours hold nested prefixes of different lengths, often a mask mismatch. No override resolves it: check both interfaces' masks in the inventory.",
  DUPLICATE_ADDRESS:
    "One host address appears on two units inside one segment, more often a modelling artefact than a real address conflict. Enrol the pair as a cluster if it is one, re-collect, or suppress the link between the two ends.",
  HA_ROUTE_DRIFT:
    "The standby's route set differs from the active member's. Routing uses the active member only; informational, not overridable. Re-collect both members close in time if the standby should match.",
  CLUSTER_MEMBERS_DISAGREE:
    "Members of one enrolled cluster do not describe the same cluster. Fix the enrolment or re-collect both members; not overridable.",
  INTERFACE_WITHOUT_CONTEXT:
    "The collector could not tell which routing context an interface belongs to, so its networks are missing from the topology. Fix the collection or re-collect; no override in the product.",
  ADDRESS_PREFIX_UNKNOWN:
    "An address has no mask and no unique connected route, and the builder does not guess a prefix length. Make sure routes are collected for that context, or record a force-link override with an assumed subnet.",
  NEXT_HOP_UNREACHABLE:
    "A route points at a next hop that lies in no network attached to that node. Resolve the data conflicts above first; a force-link manual segment can model a tunnel or WAN hop.",
  NEXT_HOP_AMBIGUOUS:
    "The next-hop address is held by two or more other nodes on the same segment. Clear the duplicate address and this conflict goes.",
  OVERRIDE_NO_MATCH:
    "An override no longer matches the inventory and changes nothing. Revoke it or re-create it against the current inventory.",
};

export const OVERRIDE_STATUS_WORDS: Readonly<Record<string, string>> = {
  APPLIED: "The override shapes the held topology.",
  NO_EFFECT: "The override changes nothing in this build.",
  NO_MATCH: "The override matches nothing in the held topology. Revoke it or re-create it against the current inventory.",
  PENDING_REBUILD: "Not in the held topology until it is rebuilt.",
  REVOKED: "Revoked.",
};

/** The one sentence under a status word; an unknown status prints itself and says it has no description. */
export function overrideStatusSentence(status: string, noMatchReason?: string | null): string {
  const base = OVERRIDE_STATUS_WORDS[status];
  if (!base) return `${status || "UNKNOWN"}: no description for this override status.`;
  return status === "NO_MATCH" && noMatchReason ? `${base} Reason: ${noMatchReason}.` : base;
}

/** The refusal of a revoke in its own words; nothing is revoked in any of these cases. */
export function revokeFailureWord(error: unknown): string {
  const failure = (error ?? {}) as { status?: unknown; body?: { code?: unknown; error?: unknown } };
  const body = failure.body ?? {};
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : null;
  if (failure.status === 401 || code === "UNAUTHENTICATED") return "The session is not signed in; nothing was revoked.";
  if (failure.status === 403 || code === "WRONG_ROLE") return "Only a Security Administrator can revoke an override; nothing was revoked.";
  if (code === "OVERRIDE_ALREADY_REVOKED") return "This override was already revoked (OVERRIDE_ALREADY_REVOKED); reload to see it.";
  if (code === "OVERRIDE_NOT_FOUND") return "This override no longer exists (OVERRIDE_NOT_FOUND); nothing was revoked.";
  return `The revoke was refused (${code ?? "UNKNOWN"}); nothing was revoked.`;
}
