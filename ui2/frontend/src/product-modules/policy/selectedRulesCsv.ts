/**
 * "Export selected rules": the server's rules CSV of each selected policy, joined into one file. The server file is the only writer
 * of rule columns (label, counters as the manager reports them, schedule status, ledger evidence), so this module only joins files and
 * counts their rows; it builds no row of its own.
 */

/** The cap line the server appends after the rows when a policy holds more rules than one file may. */
const CAP_LINE = /(^|\r\n)("capped at \d+ rules; narrow the query"\r\n)$/;

/** Reads a Blob as text through the platform's own reader (a leading byte order mark is not part of the text). */
export function readBlobText(blob: Blob): Promise<string> {
  if (typeof blob.text === "function") return blob.text();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

/** The records of a CSV text, counted with its quoting (a quoted cell may hold a line break); a final record without a line end counts. */
export function countCsvRecords(text: string): number {
  let records = 0, quoted = false, open = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quoted) { if (char === "\"") { if (text[i + 1] === "\"") i++; else quoted = false; } open = true; continue; }
    if (char === "\"") { quoted = true; open = true; }
    else if (char === "\r" && text[i + 1] === "\n") { records++; open = false; i++; }
    else open = true;
  }
  return open ? records + 1 : records;
}

export type JoinedRules =
  | { ok: true; text: string; rows: number; capped: boolean }
  | { ok: false; reason: "no-files" | "different-columns" };

/**
 * The files joined in the order given: the first whole, each later file without its header line and byte order mark. The header ends at the
 * first CRLF (the server's header has no quoted line break); a later header that is not byte-identical joins nothing. A policy's cap line is
 * dropped from a joined file and one cap line closes the result when any file was capped, so a cap line never sits between rows.
 */
export function joinRuleFiles(files: { text: string; capped: boolean }[]): JoinedRules {
  if (files.length === 0) return { ok: false, reason: "no-files" };
  const stripped = files.map(file => ({ text: file.text.replace(/^﻿/, ""), capped: file.capped }));
  const header = (text: string) => { const end = text.indexOf("\r\n"); return end < 0 ? text : text.slice(0, end); };
  const first = header(stripped[0].text);
  if (stripped.some(file => header(file.text) !== first)) return { ok: false, reason: "different-columns" };
  if (stripped.length === 1) {
    const only = stripped[0].text;
    return { ok: true, text: only, rows: Math.max(0, countCsvRecords(only.replace(CAP_LINE, "$1")) - 1), capped: stripped[0].capped };
  }
  const parts: string[] = []; let capLine = "";
  stripped.forEach((file, index) => {
    let text = file.text;
    const cap = CAP_LINE.exec(text);
    if (cap) { capLine = cap[2]; text = text.slice(0, text.length - cap[2].length); }
    if (index > 0) { const end = text.indexOf("\r\n"); text = end < 0 ? "" : text.slice(end + 2); }
    if (text && !text.endsWith("\r\n")) text += "\r\n";
    parts.push(text);
  });
  const body = parts.join("");
  const capped = stripped.some(file => file.capped);
  return { ok: true, text: body + (capped ? capLine : ""), rows: Math.max(0, countCsvRecords(body) - 1), capped };
}
