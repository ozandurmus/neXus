import { describe, expect, it } from "vitest";
import { csvRows, readRuleList, xlsxLines } from "../src/product-modules/change/ruleListFile";

/** A minimal zip: stored or deflated entries with their central directory, as an .xlsx file holds them. */
async function zip(files: Record<string, string>, deflate = false): Promise<Uint8Array> {
  const enc = new TextEncoder();
  const local: number[] = [], central: number[] = [];
  const u16 = (v: number) => [v & 255, (v >> 8) & 255];
  const u32 = (v: number) => [...u16(v & 65535), ...u16(v >>> 16)];
  for (const [name, text] of Object.entries(files)) {
    const raw = enc.encode(text);
    let data = raw;
    if (deflate) {
      const stream = new CompressionStream("deflate-raw");
      const writer = stream.writable.getWriter();
      void writer.write(raw).then(() => writer.close());
      data = new Uint8Array(await new Response(stream.readable).arrayBuffer());
    }
    const nameBytes = enc.encode(name), method = deflate ? 8 : 0, offset = local.length;
    local.push(...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(method), ...u32(0), ...u32(0), ...u32(data.length), ...u32(raw.length), ...u16(nameBytes.length), ...u16(0), ...nameBytes, ...data);
    central.push(...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(0), ...u16(method), ...u32(0), ...u32(0), ...u32(data.length), ...u32(raw.length), ...u16(nameBytes.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(offset), ...nameBytes);
  }
  const count = Object.keys(files).length;
  return new Uint8Array([...local, ...central, ...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(count), ...u16(count), ...u32(central.length), ...u32(local.length), ...u16(0)]);
}

const shared = (words: string[]) => `<sst>${words.map((w) => `<si><t>${w}</t></si>`).join("")}</sst>`;
const sheet = (rows: string[]) => `<worksheet><sheetData>${rows.join("")}</sheetData></worksheet>`;

describe("rule list files", () => {
  it.each([false, true])("reads the Rule UID column of a workbook (deflated: %s)", async (deflate) => {
    const bytes = await zip({
      "xl/sharedStrings.xml": shared(["Domain", "Policy Package", "Rule UID", "DOM-TANGO", "Standard", "uid-1"]),
      "xl/worksheets/sheet1.xml": sheet([
        '<row><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>',
        '<row><c r="A2" t="s"><v>3</v></c><c r="B2" t="s"><v>4</v></c><c r="C2" t="s"><v>5</v></c></row>',
        '<row><c r="C3" t="inlineStr"><is><t>uid-2</t></is></c></row>',
      ]),
    }, deflate);
    expect(await xlsxLines(bytes)).toEqual(["uid-1", "uid-2"]);
  });

  it("takes the first column when no column has a known name, and every further sheet that names one", async () => {
    const cell = (ref: string, text: string) => `<row><c r="${ref}" t="inlineStr"><is><t>${text}</t></is></c></row>`;
    const bytes = await zip({
      "xl/worksheets/sheet1.xml": sheet([cell("A1", "rule-one"), cell("A2", "12345")]),
      "xl/worksheets/sheet2.xml": sheet([cell("A1", "Rule Name"), cell("A2", "rule-two")]),
      "xl/worksheets/sheet3.xml": sheet([cell("A1", "notes")]),
    });
    expect(await xlsxLines(bytes)).toEqual(["rule-one", "12345", "rule-two"]);
  });

  it("reads quoted and semicolon separated values", () => {
    expect(csvRows('a;b\r\n"x;y";2\n')).toEqual([["a", "b"], ["x;y", "2"]]);
    expect(csvRows('"say ""hi""",2')).toEqual([['say "hi"', "2"]]);
  });

  it("keeps a comma inside a line of a text file, and refuses other files and empty ones", async () => {
    expect(await readRuleList(new File(["rule, one\n\n rule two \n"], "list.txt"))).toEqual(["rule, one", "rule two"]);
    await expect(readRuleList(new File(["x"], "list.pdf"))).rejects.toThrow("Choose a .txt, .csv or .xlsx file.");
    await expect(readRuleList(new File([""], "list.txt"))).rejects.toThrow("No rule was found in the file.");
    await expect(readRuleList(new File(["not a zip"], "list.xlsx"))).rejects.toThrow("The file could not be read.");
  });
});
