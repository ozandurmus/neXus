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
const isOnPath = (row: SourceReachRow, policyId: string) => row.behind === policyId || row.crossed.includes(policyId);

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
  return !answer.allFirewalls && !isOnPath(row, policyId) ? { kind: "not-evaluated" } : { kind: "not-read" };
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
