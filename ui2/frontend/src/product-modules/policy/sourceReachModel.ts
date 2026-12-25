import type { SourceReachAnswer, SourceReachCell, SourceReachRow, SourceReachValue } from "../../auth/adminApi";

/** The words of a cell; a colour never stands without one. */
export const VALUE_WORD: Readonly<Record<SourceReachValue, string>> = {
  PASSES: "passes", PARTLY: "partly", BLOCKED: "blocked", UNKNOWN: "unknown",
};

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
  | { readonly kind: "not-read" };

export function slot(answer: SourceReachAnswer, row: SourceReachRow, policyId: string, scope: FirewallScope): CellSlot {
  if (row.state !== "COMPARED") return { kind: "not-compared" };
  if (answer.groups[row.group]?.entryPolicyId === policyId) return { kind: "entry" };
  if (scope === "behind" && row.behind !== policyId) return { kind: "not-in-front" };
  const found = row.others.map(index => answer.cells[index]).find(cell => cell?.policyId === policyId);
  return found ? { kind: "cell", cell: found } : { kind: "not-read" };
}

const isProblem = (value: SourceReachValue | null | undefined) => value === "BLOCKED" || value === "PARTLY";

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
    return cell !== undefined && (scope === "all" || cell.policyId === row.behind) && isProblem(cell.value);
  });
}

export function visibleRows(answer: SourceReachAnswer, filter: MatrixFilter): SourceReachRow[] {
  const search = filter.search.trim().toLowerCase();
  return answer.rows.filter(row => matches(answer, row, search) && (!filter.problemsOnly || hasProblem(answer, row, filter.scope)));
}

/** Policy columns after the entry column: every one read, or only those in front of a shown destination. */
export function visibleColumns(answer: SourceReachAnswer, rows: readonly SourceReachRow[], scope: FirewallScope): MatrixColumn[] {
  if (scope === "all") return [...answer.columns];
  const inFront = new Set(rows.filter(row => row.behind !== null && row.behind !== answer.groups[row.group]?.entryPolicyId)
    .map(row => row.behind));
  return answer.columns.filter(column => inFront.has(column.policyId));
}
