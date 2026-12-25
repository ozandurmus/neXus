import { readPreference, writePreference } from "../../ui-kit/preference";

export const fields = ["source", "destination", "port", "protocol", "time", "action", "sourceZone", "destinationZone", "rule", "count"] as const;
export type CsvField = typeof fields[number];
export const required: CsvField[] = ["source", "destination", "port", "protocol"];
const aliases: Record<CsvField, string[]> = {
  source: ["src", "srcip", "sourceip", "sourceaddress", "source"],
  destination: ["dst", "dstip", "destip", "destinationip", "destinationaddress", "destination", "dest"],
  port: ["dstport", "destport", "destinationport", "dport"], protocol: ["proto", "protocol", "ipproto", "ipprotocol", "transport"],
  time: ["time", "timestamp", "starttime", "eventtime", "devicetime"], action: ["action", "act", "deviceaction"],
  sourceZone: ["srczone", "sourcezone", "srcintf", "sourceinterface"], destinationZone: ["dstzone", "destinationzone", "dstintf", "destinationinterface"],
  rule: ["rule", "ruleid", "rulename", "policyid", "policyname", "policy", "ruleuid"], count: ["count", "eventcount", "flowcount", "logcount", "repeatcount"],
};
/**
 * Columns that only the rule-identity binding reads (ROU ledger amendment D17): a Check Point layer uuid narrows a rule uuid, and a Palo Alto
 * firewall serial tells which device-group snapshot a shared rule belongs to. Never a hostname, an address or a name.
 */
export const bindingFields = ["layer", "device"] as const;
export type BindingField = typeof bindingFields[number];
export type OfflineField = CsvField | BindingField;
const bindingAliases: Record<BindingField, string[]> = {
  layer: ["layeruuid", "layeruid"],
  device: ["serialnumber", "serial", "serialno", "deviceserial", "firewallserial"],
};
/** A header as the aliases are written: lower case, letters and digits only. */
export const normalized = (header: string) => header.toLowerCase().replace(/[^a-z0-9]/g, "");
/** Layer and serial columns by exact header alias; a header that two columns share maps nothing. */
export function detectBindingMapping(headers: string[]): Partial<Record<BindingField, string>> {
  const mapping: Partial<Record<BindingField, string>> = {};
  for (const field of bindingFields) {
    const matches = headers.filter(h => bindingAliases[field].includes(normalized(h)));
    if (matches.length === 1) mapping[field] = matches[0];
  }
  return mapping;
}
/** The whole suggestion for a file: the header aliases and the binding columns. A suggestion only; the operator confirms it. */
export function suggestMapping(headers: string[]): Partial<Record<OfflineField, string>> {
  return { ...detectMapping(headers), ...detectBindingMapping(headers) };
}

/**
 * A mapping the operator confirmed is remembered in this browser for the next file with exactly the same header, so the
 * same export is not mapped again on every upload. What is kept is a digest of the header line and, per field, the
 * position of its column: no header text, no value and no file name of any upload is written anywhere. It knows no
 * vendor and no export format; it only repeats what the operator confirmed. A browser without a digest function, or
 * with a blocked store, remembers nothing and asks every time.
 */
const REMEMBERED_KEY = "nx.ruleUsage.mappings";
const REMEMBERED_MAX = 20;
type Remembered = Record<string, Partial<Record<OfflineField, number>>>;
const allFields: readonly OfflineField[] = [...fields, ...bindingFields];
function readRemembered(): Remembered {
  try {
    const parsed: unknown = JSON.parse(readPreference(REMEMBERED_KEY) ?? "{}");
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Remembered : {};
  } catch { return {}; }
}
/** SHA-256 of the header line, columns kept apart; null when this browser cannot compute one. */
export async function headerDigest(headers: readonly string[]): Promise<string | null> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || headers.length === 0) return null;
  try {
    const bytes = new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(headers.join("\u0000"))));
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  } catch { return null; }
}
/** The mapping confirmed earlier for a file with this header, in this file's own header names; null when none fits. */
export function rememberedMapping(digest: string | null, headers: readonly string[]): Partial<Record<OfflineField, string>> | null {
  if (!digest) return null;
  const positions = readRemembered()[digest];
  if (positions === null || typeof positions !== "object") return null;
  const mapping: Partial<Record<OfflineField, string>> = {};
  for (const field of allFields) {
    const at = positions[field];
    if (at === undefined) continue;
    if (!Number.isInteger(at) || at < 0 || at >= headers.length) return null;
    mapping[field] = headers[at];
  }
  return required.every(field => mapping[field]) ? mapping : null;
}
export function rememberMapping(digest: string | null, headers: readonly string[], mapping: Partial<Record<OfflineField, string>>): void {
  if (!digest) return;
  const positions: Partial<Record<OfflineField, number>> = {};
  for (const field of allFields) {
    const header = mapping[field];
    if (!header) continue;
    const at = headers.indexOf(header);
    if (at < 0) return;
    positions[field] = at;
  }
  const kept = Object.entries(readRemembered()).filter(([key]) => key !== digest).slice(-(REMEMBERED_MAX - 1));
  writePreference(REMEMBERED_KEY, JSON.stringify(Object.fromEntries([...kept, [digest, positions]])));
}
/** One quoted CSV cell; a value a spreadsheet would read as a formula is prefixed so it stays text. */
export const csvCell = (cell: unknown) => {
  const text = String(cell ?? "");
  return `"${(/^[\s]*[=+@-]/.test(text) ? "'" : "") + text.replace(/"/g, '""')}"`;
};
export const csvText = (rows: readonly (readonly string[])[]) => rows.map(row => row.map(csvCell).join(",")).join("\r\n");
/**
 * The Check Point export read through Splunk (`sourcetype=cp_log`): the columns the analyzer reads, by exact header. Measured in
 * docs/design/ROU_CHECK_POINT_SPLUNK_EXPORT_MEASUREMENT_2026_11_30.md (contract section 3, ROU-9). The preset applies only when ALL of
 * `presetKeys` are present; `action` stays on the header aliases and the application column is not mapped (contract step 4).
 */
export const CHECK_POINT_SPLUNK_PRESET: Readonly<Partial<Record<CsvField, string>>> = {
  source: "src_ip", destination: "dest_ip", port: "dest_port", protocol: "proto", time: "_time", rule: "rule_uid",
  sourceZone: "src_zone", destinationZone: "dest_zone",
};
const presetKeys = ["rule_uid", "layer_uuid", "src_ip", "dest_ip", "dest_port", "_time", "proto"] as const;
export const CHECK_POINT_SPLUNK_PRESET_NAME = "Check Point export (Splunk)";
/** The one header of this name; `normalized()` drops the underscore, so `_time` and `time` stay apart by the raw spelling. Two matches mean none. */
const presetHeader = (headers: readonly string[], key: string): string | undefined => {
  const matches = headers.filter(h => normalized(h) === normalized(key) && (!key.startsWith("_") || h.trim().toLowerCase() === key));
  return matches.length === 1 ? matches[0] : undefined;
};
/** The preset's name when the header carries every key of the Check Point (Splunk) export, otherwise null. */
export function presetName(headers: readonly string[]): string | null {
  return presetKeys.every(key => presetHeader(headers, key) !== undefined) ? CHECK_POINT_SPLUNK_PRESET_NAME : null;
}
export function detectMapping(headers: string[]): Partial<Record<CsvField, string>> {
  const mapping: Partial<Record<CsvField, string>> = {};
  for (const field of fields) {
    const matches = headers.filter(h => aliases[field].includes(normalized(h)));
    if (matches.length === 1) mapping[field] = matches[0];
  }
  // A rule uuid column (Check Point "rule_uid", Palo Alto "Rule UUID") is the identity the binding needs; it wins over a rule-name column next to it.
  const identity = headers.filter(h => ["ruleuuid", "ruleuid"].includes(normalized(h)));
  if (identity.length === 1) mapping.rule = identity[0];
  if (presetName(headers)) {
    for (const [field, key] of Object.entries(CHECK_POINT_SPLUNK_PRESET) as [CsvField, string][]) {
      const header = presetHeader(headers, key);
      if (header !== undefined) mapping[field] = header;
    }
  }
  return mapping;
}
/** Read a bounded prefix only; raw preview remains in this component's memory. */
export function parsePreview(text: string, complete: boolean): { headers: string[]; rows: string[][] } {
  const records: string[][] = []; let row: string[] = [], field = "", quoted = false, closed = false, size = 0;
  const finish = () => { row.push(field); records.push(row); row = []; field = ""; closed = false; size = 0; };
  for (let i = 0; i < text.length && records.length < 21; i++) {
    const c = text[i]; if (++size > 65536 || c === "\0") throw new Error("Invalid CSV or record exceeds 65536 characters.");
    if (quoted) { if (c === '"') { quoted = false; closed = true; } else field += c; continue; }
    if (closed && c === '"') { field += c; quoted = true; closed = false; continue; }
    if (c === ",") { row.push(field); field = ""; closed = false; if (row.length >= 256) throw new Error("Maximum 256 columns."); continue; }
    if (c === "\r" || c === "\n") { finish(); if (c === "\r" && text[i + 1] === "\n") i++; continue; }
    if (closed || c === '"' && field) throw new Error("Invalid CSV quoting.");
    if (c === '"') quoted = true; else field += c;
  }
  if (records.length < 21 && complete) {
    if (quoted) throw new Error("Unterminated quoted field.");
    if (row.length || field || closed) finish();
  }
  const headers = records.shift() ?? []; if (headers[0]) headers[0] = headers[0].replace(/^\uFEFF/, "");
  if (!headers.length || headers.some(h => !h.trim()) || new Set(headers).size !== headers.length) throw new Error("Unique, nonempty CSV headers are required.");
  return { headers, rows: records.slice(0, 20) };
}

/** The plain preview reads this many bytes, the gzip preview this many COMPRESSED bytes (about 1.3 MB); the server counts the real size. */
export const PLAIN_PREVIEW_BYTES = 21 * 65536;
export const GZIP_PREVIEW_BYTES = 1_300_000;
export const NO_PREVIEW_NOTE = "This browser cannot preview a compressed file; map the columns by name";
export const FILE_HINT = "Select a nonempty .csv or .csv.gz file, maximum 100 MB; the limit of 100 MB is counted after decompression";
const lower = (name: string) => name.toLowerCase();
export const isGzipName = (name: string) => lower(name).endsWith(".csv.gz");
export const isCsvName = (name: string) => lower(name).endsWith(".csv") || isGzipName(name);
/**
 * The first decompressed characters of a .csv.gz file, read from its first ~1.3 MB only. null when this browser has no
 * DecompressionStream or the stream is damaged or yields nothing: the caller then asks for the mapping by column name.
 * `complete` is true only when the whole file was read to its end without error.
 */
export async function gzipPreviewText(file: Blob): Promise<{ text: string; complete: boolean } | null> {
  const Decompression = (globalThis as { DecompressionStream?: new (format: string) => { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array> } }).DecompressionStream;
  if (typeof Decompression !== "function") return null;
  const prefix = file.slice(0, GZIP_PREVIEW_BYTES), whole = prefix.size >= file.size;
  let text = "", ended = false;
  try {
    const stream = new Decompression("gzip"), writer = stream.writable.getWriter(), reader = stream.readable.getReader(), decoder = new TextDecoder("utf-8", { fatal: false });
    const writing = prefix.arrayBuffer().then(bytes => writer.write(new Uint8Array(bytes))).then(() => writer.close()).catch(() => undefined);
    try {
      while (text.length < PLAIN_PREVIEW_BYTES) {
        const { value, done } = await reader.read();
        if (done) { ended = true; break; }
        text += decoder.decode(value, { stream: true });
      }
    } finally { void reader.cancel().catch(() => undefined); void writer.abort().catch(() => undefined); await writing; }
  } catch { if (whole || !text) return null; }
  if (!text) return null;
  return { text: text.slice(0, PLAIN_PREVIEW_BYTES), complete: whole && ended };
}
