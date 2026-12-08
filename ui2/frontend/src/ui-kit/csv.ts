/**
 * Pure browser CSV escaping and file-download helpers (zero external dependencies).
 */

/** One CSV cell: quoted when needed; a leading =, +, @ (or - not followed by a digit) is neutralised for spreadsheets. */
export function csvCell(value: string | number | null | undefined): string {
  let v = value === null || value === undefined ? "" : String(value);
  if (/^[=+@]/.test(v) || /^-[^\d]/.test(v)) v = `'${v}`;
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

export function toCsv(rows: ReadonlyArray<ReadonlyArray<string | number | null | undefined>>): string {
  return rows.map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

/** Always-quoted CSV cell variant used by rule-usage and HA readiness exports. */
export function quotedCsvCell(cell: unknown): string {
  const text = String(cell ?? "");
  return `"${(/^[\s]*[=+@-]/.test(text) ? "'" : "") + text.replace(/"/g, '""')}"`;
}

/** Hand a text file built in the browser to the viewer (no network request: content is already in memory). */
export function downloadText(fileName: string, text: string, type = "text/csv;charset=utf-8"): void {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
