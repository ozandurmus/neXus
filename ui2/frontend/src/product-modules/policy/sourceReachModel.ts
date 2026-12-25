import type { SourceReachAnswer, SourceReachCell, SourceReachResult, SourceReachRow } from "../../auth/adminApi";

/** The words of a cell or a row's result; a colour never stands without one. */
export const VALUE_WORD: Readonly<Record<SourceReachResult, string>> = {
  PASSES: "passes", PARTLY: "partly", BLOCKED: "blocked", UNKNOWN: "unknown",
  NO_OTHER_FIREWALL: "no other firewall", NOT_THROUGH_ENTRY: "does not pass the entry firewall", TO_BE_CHECKED: "to be checked",
};

/** A result that says neither that the access works nor that it is stopped. */
export const isUndecided = (value: SourceReachResult | null) =>
  value === "UNKNOWN" || value === "TO_BE_CHECKED" || value === "NOT_THROUGH_ENTRY";

/** The firewall the destination sits behind, or one the path crosses on the way there. */
export const isOnPath = (row: SourceReachRow, policyId: string) => row.behind === policyId || row.crossed.includes(policyId);

/** One of the two groups: the rows the source address decides, or the ones that also need a user. */
export function groupOf(answer: SourceReachAnswer, needsUser: boolean): SourceReachAnswer {
  return { ...answer, rows: answer.rows.filter(row => row.needsUser === needsUser), moreRows: needsUser ? answer.userMoreRows : answer.moreRows };
}

const rowKey = (group: number, row: SourceReachRow) =>
  [group, row.ruleId, row.destination, row.addresses, row.services.join(",")].join("\u0000");

const earliest = (stamps: readonly (string | null)[]) => stamps.reduce<string | null>((oldest, stamp) =>
  stamp !== null && !Number.isNaN(Date.parse(stamp)) && (oldest === null || Date.parse(stamp) < Date.parse(oldest)) ? stamp : oldest, null);

/**
 * An answer of every firewall that came in parts: the later part states the results and counts over both, the earlier
 * one adds the cells of the firewalls it compared.
 */
export function mergeParts(earlier: SourceReachAnswer, later: SourceReachAnswer): SourceReachAnswer {
  const offset = later.cells.length;
  const cells = [...later.cells, ...earlier.cells];
  const before = new Map(earlier.rows.map(row => [rowKey(row.group, row), row]));
  const groupBefore = later.groups.map(group => earlier.groups.findIndex(old =>
    old.entryPolicyId === group.entryPolicyId && group.sources.every(source => old.sources.includes(source))));
  const rows = later.rows.map(row => {
    const old = before.get(rowKey(groupBefore[row.group] ?? -1, row));
    if (!old) return row;
    const have = new Set(row.others.map(index => cells[index]?.policyId));
    const added = old.others.filter(index => !have.has(earlier.cells[index]?.policyId)).map(index => index + offset);
    return { ...row, others: [...row.others, ...added] };
  });
  const columns = [...later.columns, ...earlier.columns.filter(column => !later.columns.some(c => c.policyId === column.policyId))]
    .sort((a, b) => Number(a.destinationsBehind === 0) - Number(b.destinationsBehind === 0) || a.label.localeCompare(b.label));
  return {
    ...later, rows, cells, columns,
    policiesNotRead: [...new Set([...earlier.policiesNotRead, ...later.policiesNotRead])].sort(),
    oldestSnapshot: earliest(columns.map(column => column.collectedAt)),
    snapshotsUsed: columns.length,
    snapshotsOfUnknownAge: columns.filter(column => column.collectedAt === null || Number.isNaN(Date.parse(column.collectedAt))).length,
  };
}

export const STATE_WORD: Readonly<Record<SourceReachRow["state"], string>> = {
  COMPARED: "compared", ICMP_ONLY: "ICMP only", MULTICAST: "multicast destination", SOURCE_SUBNET: "the source's own network",
};

export type FirewallScope = "behind" | "all";

export interface MatrixFilter {
  readonly scope: FirewallScope;
  readonly problemsOnly: boolean;
  readonly search: string;
}

export const DEFAULT_FILTER: MatrixFilter = { scope: "behind", problemsOnly: false, search: "" };

export type MatrixColumn = SourceReachAnswer["columns"][number];

/** What one row shows under one policy column. */
export type CellSlot =
  | { readonly kind: "cell"; readonly cell: SourceReachCell }
  /** The column is this row's entry policy: its answer stands in the entry column. */
  | { readonly kind: "entry" }
  | { readonly kind: "not-in-front" }
  | { readonly kind: "not-compared" }
  /** The first answer did not compare this row with this firewall. */
  | { readonly kind: "not-evaluated" }
  | { readonly kind: "not-read" };

export function slot(answer: SourceReachAnswer, row: SourceReachRow, policyId: string, scope: FirewallScope): CellSlot {
  if (row.state !== "COMPARED") return { kind: "not-compared" };
  if (answer.groups[row.group]?.entryPolicyId === policyId) return { kind: "entry" };
  if (scope === "behind" && !isOnPath(row, policyId)) return { kind: "not-in-front" };
  const found = row.others.map(index => answer.cells[index]).find(cell => cell?.policyId === policyId);
  if (found) return { kind: "cell", cell: found };
  return (!answer.allFirewalls || answer.resume !== undefined) && !isOnPath(row, policyId) ? { kind: "not-evaluated" } : { kind: "not-read" };
}

const isProblem = (value: SourceReachResult | null | undefined) => value === "BLOCKED" || value === "PARTLY";

function matches(answer: SourceReachAnswer, row: SourceReachRow, search: string): boolean {
  if (search === "") return true;
  const group = answer.groups[row.group];
  return [row.destination, row.addresses, row.ruleName, `rule ${row.ruleNumber}`, row.services.join(", "),
    group?.sources.join(", ") ?? "", group?.entryPolicy ?? ""].some(text => text.toLowerCase().includes(search));
}

/** A row is a problem when its result is, or any cell it shows is. */
function hasProblem(answer: SourceReachAnswer, row: SourceReachRow, scope: FirewallScope): boolean {
  if (isProblem(row.result) || (row.entry !== null && isProblem(answer.cells[row.entry]?.value))) return true;
  return row.others.some(index => {
    const cell = answer.cells[index];
    return cell !== undefined && (scope === "all" || isOnPath(row, cell.policyId)) && isProblem(cell.value);
  });
}

export function visibleRows(answer: SourceReachAnswer, filter: MatrixFilter): SourceReachRow[] {
  const search = filter.search.trim().toLowerCase();
  return answer.rows.filter(row => matches(answer, row, search) && (!filter.problemsOnly || hasProblem(answer, row, filter.scope)));
}

/** Policy columns after the entry column: every one read, or only those in front of a shown destination. */
export function visibleColumns(answer: SourceReachAnswer, rows: readonly SourceReachRow[], scope: FirewallScope): MatrixColumn[] {
  if (scope === "all") return [...answer.columns];
  const inFront = new Set(rows.flatMap(row => [row.behind, ...row.crossed]
    .filter(policyId => policyId !== null && policyId !== answer.groups[row.group]?.entryPolicyId)));
  return answer.columns.filter(column => inFront.has(column.policyId));
}
