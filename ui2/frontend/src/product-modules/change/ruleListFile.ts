/**
 * A rule list from a file: `.txt` (one rule per line), `.csv` or `.xlsx` (the column named like the present scripts'
 * "Rule UID" or "Rule Name", else the first column). Read in the browser; the file is not uploaded.
 */
/** Far above what a list of the most rules a job can hold needs as a sheet or a CSV with more columns. */
export const MAX_FILE_BYTES = 20 * 1024 * 1024;
const RULE_COLUMNS = ["ruleuid", "ruleuuid", "rulename"];
const normalized = (header: string) => header.toLowerCase().replace(/[^a-z0-9]/g, "");

function ruleColumn(header: readonly string[]): number {
  for (const wanted of RULE_COLUMNS) {
    const index = header.findIndex((h) => normalized(h) === wanted);
    if (index >= 0) return index;
  }
  return -1;
}

/** The rules of one table: the named column without its header row, else the whole first column. */
function fromRows(rows: readonly (readonly string[])[]): { readonly lines: string[]; readonly named: boolean } {
  const column = rows.length ? ruleColumn(rows[0]) : -1;
  const body = column >= 0 ? rows.slice(1) : rows;
  return { lines: body.map((row) => (row[Math.max(column, 0)] ?? "").trim()).filter(Boolean), named: column >= 0 };
}

export function csvRows(text: string): string[][] {
  const clean = text.replace(/^\uFEFF/, "");
  const first = clean.split(/\r?\n/, 1)[0];
  const delimiter = !first.includes(",") && first.includes(";") ? ";" : !first.includes(",") && first.includes("\t") ? "\t" : ",";
  const rows: string[][] = [];
  let row: string[] = [], field = "", quoted = false;
  for (let i = 0; i < clean.length; i++) {
    const c = clean[i];
    if (quoted) {
      if (c !== '"') field += c;
      else if (clean[i + 1] === '"') { field += '"'; i++; }
      else quoted = false;
    } else if (c === '"' && !field) quoted = true;
    else if (c === delimiter) { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && clean[i + 1] === "\n") i++;
      row.push(field); rows.push(row); row = []; field = "";
    } else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

/** The entries of a zip file (what an .xlsx is), stored or deflated, by their central directory. */
async function zipEntries(bytes: Uint8Array, wanted: (name: string) => boolean): Promise<Map<string, string>> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let end = bytes.length - 22;
  while (end >= 0 && view.getUint32(end, true) !== 0x06054b50) end--;
  if (end < 0) throw new Error("not a zip file");
  const count = view.getUint16(end + 10, true);
  let at = view.getUint32(end + 16, true);
  const out = new Map<string, string>();
  let unpacked = 0;
  for (let i = 0; i < count; i++) {
    const method = view.getUint16(at + 10, true), size = view.getUint32(at + 20, true);
    const nameLength = view.getUint16(at + 28, true), extra = view.getUint16(at + 30, true), comment = view.getUint16(at + 32, true);
    const local = view.getUint32(at + 42, true);
    const name = new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + nameLength));
    at += 46 + nameLength + extra + comment;
    if (!wanted(name)) continue;
    const start = local + 30 + view.getUint16(local + 26, true) + view.getUint16(local + 28, true);
    const data = bytes.slice(start, start + size);
    const plain = method === 0 ? data : method === 8 ? await inflate(data) : null;
    if (!plain) throw new Error("unknown compression");
    unpacked += plain.length;
    if (unpacked > 10 * MAX_FILE_BYTES) throw new Error("too large");
    out.set(name, new TextDecoder().decode(plain));
  }
  return out;
}

async function inflate(data: Uint8Array): Promise<Uint8Array> {
  const stream = new DecompressionStream("deflate-raw");
  const writer = stream.writable.getWriter(), reader = stream.readable.getReader();
  const writing = writer.write(data).then(() => writer.close()).catch(() => undefined);
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value as Uint8Array);
    length += value.length;
    if (length > 10 * MAX_FILE_BYTES) throw new Error("too large");
  }
  await writing;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.length; }
  return out;
}

const xml = (text: string) => new DOMParser().parseFromString(text, "application/xml");
const textOf = (node: Element) => Array.from(node.getElementsByTagName("t"), (t) => t.textContent ?? "").join("");

function sheetRows(sheet: string, shared: readonly string[]): string[][] {
  return Array.from(xml(sheet).getElementsByTagName("row"), (row) => {
    const cells: string[] = [];
    for (const cell of Array.from(row.getElementsByTagName("c"))) {
      const letters = /^[A-Z]+/.exec(cell.getAttribute("r") ?? "")?.[0];
      const column = letters ? [...letters].reduce((n, l) => n * 26 + l.charCodeAt(0) - 64, 0) - 1 : cells.length;
      if (column > 255) continue;
      const type = cell.getAttribute("t");
      const value = cell.getElementsByTagName("v")[0]?.textContent ?? "";
      while (cells.length < column) cells.push("");
      cells[column] = type === "s" ? shared[Number(value)] ?? "" : type === "inlineStr" ? textOf(cell) : value;
    }
    return cells;
  });
}

/** The first sheet, and every further sheet that names a rule column (the downloaded list has one per vendor). */
export async function xlsxLines(bytes: Uint8Array): Promise<string[]> {
  const entries = await zipEntries(bytes, (name) => name === "xl/sharedStrings.xml" || /^xl\/worksheets\/sheet\d+\.xml$/.test(name));
  const strings = entries.get("xl/sharedStrings.xml");
  const shared = strings ? Array.from(xml(strings).getElementsByTagName("si"), textOf) : [];
  const number = (name: string) => Number(/(\d+)\.xml$/.exec(name)?.[1] ?? 0);
  const sheets = [...entries.keys()].filter((name) => name.startsWith("xl/worksheets/")).sort((a, b) => number(a) - number(b));
  if (sheets.length === 0) throw new Error("no sheet");
  return sheets.flatMap((name, index) => {
    const found = fromRows(sheetRows(entries.get(name)!, shared));
    return index === 0 || found.named ? found.lines : [];
  });
}

function readBytes(file: Blob): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("read failed"));
    reader.onload = () => resolve(new Uint8Array(new Uint8Array(reader.result as ArrayBuffer)));
    reader.readAsArrayBuffer(file);
  });
}

export async function readRuleList(file: File): Promise<string[]> {
  const name = file.name.toLowerCase();
  if (!/\.(txt|csv|xlsx)$/.test(name)) throw new Error("Choose a .txt, .csv or .xlsx file.");
  if (file.size > MAX_FILE_BYTES) throw new Error("The file is larger than 20 MB.");
  let lines: string[];
  try {
    const bytes = await readBytes(file);
    if (name.endsWith(".xlsx")) lines = await xlsxLines(bytes);
    else {
      const text = new TextDecoder().decode(bytes).replace(/^\uFEFF/, "");
      // A text file is one rule per line: a rule name may hold a comma.
      lines = name.endsWith(".csv") ? fromRows(csvRows(text)).lines : text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    }
  } catch {
    throw new Error("The file could not be read.");
  }
  if (lines.length === 0) throw new Error("No rule was found in the file.");
  return lines;
}
