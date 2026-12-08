import { useEffect, useState, type RefObject } from "react";

/**
 * Column priorities of UI Design Language v2 (`DataTable fitColumns`):
 *  1 -- always shown, the first one is the sticky identity column;
 *  2 -- hidden first when the table is narrower than {@link COMPACT_WIDTH};
 *  3 -- never a row column: its value is in the row's detail.
 * A hidden column is never lost: priorities 2 (while hidden) and 3 are listed in the detail of the row.
 */
export type ColumnPriority = 1 | 2 | 3;

/** Below this table width (px) the priority-2 columns leave the row. */
export const COMPACT_WIDTH = 1180;

export interface FitResult<C> {
  /** The columns drawn in the row, in their original order. */
  readonly shown: readonly C[];
  /** The columns whose value is in the row's detail instead. */
  readonly detail: readonly C[];
}

/**
 * Splits columns by priority for a measured width. A width of 0 or less means "not measured yet" (a first render, a
 * test without layout): every column is shown, so nothing disappears on a guess. A column without a priority counts as 1.
 */
export function fitColumns<C extends { readonly priority?: ColumnPriority }>(columns: readonly C[], width: number): FitResult<C> {
  if (width <= 0) return { shown: columns, detail: [] };
  const compact = width < COMPACT_WIDTH;
  const shown: C[] = [];
  const detail: C[] = [];
  for (const column of columns) {
    const priority = column.priority ?? 1;
    if (priority === 3 || (priority === 2 && compact)) detail.push(column);
    else shown.push(column);
  }
  // Never draw an empty row: when every column was moved out, the first column stays as the identity.
  if (shown.length === 0 && columns.length > 0) {
    const first = columns[0]!;
    return { shown: [first], detail: detail.filter((c) => c !== first) };
  }
  return { shown, detail };
}

/** The content width of an element in px, kept current with a ResizeObserver; 0 until measured or without layout. */
export function useElementWidth(ref: RefObject<HTMLElement | null>, enabled = true): number {
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const element = ref.current;
    if (!enabled || !element) return;
    const read = () => setWidth(Math.round(element.getBoundingClientRect().width));
    read();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(read);
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref, enabled]);
  return enabled ? width : 0;
}
