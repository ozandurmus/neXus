/**
 * Seeded oracle for the zone block range decomposition (ZONE_MATRIX_CONTRACT.md section 3.1).
 *
 * Property under test: the CIDR list the screen shows (and the operator saves as zone blocks) covers EXACTLY the typed
 * range, no address more and none less, in canonical text the server accepts. Everything the oracle uses is local to
 * this file and independent of the production helpers: a recursive aligned-block split (not the greedy loop of
 * `decomposeInterval`), a strict reference parser and an RFC 5952 reference formatter for both families, and a
 * mulberry32 generator with fixed seeds. Every failure message carries the input text and the seed.
 */
import { describe, expect, it } from "vitest";

import { decomposeIpRange } from "../src/product-modules/policy/zonematrix/cidrDecomposition";

type Family = "IPV4" | "IPV6";

interface Block {
  readonly base: bigint;
  readonly hostBits: number;
}

const FAMILY_BITS: Record<Family, number> = { IPV4: 32, IPV6: 128 };
const V4_MAX = (1n << 32n) - 1n;
const V6_MAX = (1n << 128n) - 1n;

/* ------------------------------------------------------------------------------------------------------------------ */
/* Seeded generator                                                                                                    */
/* ------------------------------------------------------------------------------------------------------------------ */

type Rng = () => number;

function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomInt(rng: Rng, below: number): number {
  return Math.floor(rng() * below);
}

/** Uniform random value of `bits` bits (a multiple of 32). */
function randomBits(rng: Rng, bits: number): bigint {
  let value = 0n;
  for (let got = 0; got < bits; got += 32) {
    value = (value << 32n) | BigInt(randomInt(rng, 4294967296));
  }
  return value;
}

/** A 128-bit value whose 16-bit groups are zero about half of the time, so `::` runs of every length occur. */
function randomSparse128(rng: Rng): bigint {
  let value = 0n;
  for (let i = 0; i < 8; i += 1) {
    value = (value << 16n) | (rng() < 0.5 ? 0n : BigInt(randomInt(rng, rng() < 0.5 ? 16 : 65536)));
  }
  return value;
}

function minBig(a: bigint, b: bigint): bigint {
  return a < b ? a : b;
}

function ordered(a: bigint, b: bigint): readonly [bigint, bigint] {
  return a <= b ? [a, b] : [b, a];
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent oracle: recursive aligned-block split                                                                   */
/* ------------------------------------------------------------------------------------------------------------------ */

function cover(lo: bigint, hi: bigint, base: bigint, hostBits: number, out: Block[]): void {
  const last = base + (1n << BigInt(hostBits)) - 1n;
  if (last < lo || base > hi) return;
  if (lo <= base && last <= hi) {
    out.push({ base, hostBits });
    return;
  }
  // A one-address block is always inside or outside, so hostBits >= 1 here.
  const half = hostBits - 1;
  cover(lo, hi, base, half, out);
  cover(lo, hi, base + (1n << BigInt(half)), half, out);
}

function oracleBlocks(lo: bigint, hi: bigint, family: Family): Block[] {
  const out: Block[] = [];
  cover(lo, hi, 0n, FAMILY_BITS[family], out);
  return out;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Independent reference parser / formatter                                                                            */
/* ------------------------------------------------------------------------------------------------------------------ */

function refFormatIpv4(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => ((value >> shift) & 0xffn).toString()).join(".");
}

function refFormatIpv6(value: bigint): string {
  const groups: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    groups.push(((value >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
  }
  // Try every run [i, j] of zero groups; the longest wins, the leftmost wins a tie (strict `>`, ascending i).
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; i += 1) {
    for (let j = i; j < 8 && groups[j] === "0"; j += 1) {
      if (j - i + 1 > bestLen) {
        bestStart = i;
        bestLen = j - i + 1;
      }
    }
  }
  if (bestLen < 2) return groups.join(":"); // RFC 5952 4.2.2: never compress one group.
  return `${groups.slice(0, bestStart).join(":")}::${groups.slice(bestStart + bestLen).join(":")}`;
}

function refParseIpv4(text: string): bigint | null {
  if (!/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(text)) return null;
  let value = 0n;
  for (const octet of text.split(".")) {
    if (Number(octet) > 255) return null;
    value = value * 256n + BigInt(octet);
  }
  return value;
}

function refGroups(text: string): number[] | null {
  if (text === "") return [];
  const out: number[] = [];
  for (const group of text.split(":")) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    out.push(parseInt(group, 16));
  }
  return out;
}

/** Strict IPv6 text (hex and colons only; no zone id, no embedded IPv4): a single `::` stands for one or more groups. */
function refParseIpv6(text: string): bigint | null {
  if (!/^[0-9a-fA-F:]+$/.test(text) || text.includes(":::")) return null;
  const at = text.indexOf("::");
  let groups: number[];
  if (at >= 0) {
    if (text.indexOf("::", at + 1) >= 0) return null;
    const head = refGroups(text.slice(0, at));
    const tail = refGroups(text.slice(at + 2));
    if (head === null || tail === null) return null;
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    groups = [...head, ...new Array<number>(fill).fill(0), ...tail];
  } else {
    const all = refGroups(text);
    if (all === null || all.length !== 8) return null;
    groups = all;
  }
  return groups.reduce((acc, g) => acc * 65536n + BigInt(g), 0n);
}

function refParseAddress(text: string, family: Family): bigint | null {
  return family === "IPV4" ? refParseIpv4(text) : refParseIpv6(text);
}

function refFormatAddress(value: bigint, family: Family): string {
  return family === "IPV4" ? refFormatIpv4(value) : refFormatIpv6(value);
}

/** Parse canonical block text; null when the text is not canonical (case, padding, compression, host bits, prefix). */
function refParseBlock(text: string, family: Family): { readonly start: bigint; readonly end: bigint } | null {
  const bits = FAMILY_BITS[family];
  const slash = text.split("/");
  if (slash.length !== 2 || !/^(0|[1-9][0-9]{0,2})$/.test(slash[1])) return null;
  const prefix = Number(slash[1]);
  if (prefix > bits) return null;
  const start = refParseAddress(slash[0], family);
  if (start === null || refFormatAddress(start, family) !== slash[0]) return null;
  const size = 1n << BigInt(bits - prefix);
  if (start % size !== 0n) return null; // host bits must be zero
  return { start, end: start + size - 1n };
}

function formatBlock(block: Block, family: Family): string {
  return `${refFormatAddress(block.base, family)}/${FAMILY_BITS[family] - block.hostBits}`;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Shared checks                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------------ */

/** The discriminated-union shape the screen relies on (contract 3.1 section: the decomposition is shown before saving). */
function assertResultShape(result: ReturnType<typeof decomposeIpRange>, ctx: string): void {
  if (result.ok) {
    expect(Object.keys(result).sort(), ctx).toEqual(["addressCount", "cidrs", "family", "ok"]);
    expect(typeof result.addressCount, ctx).toBe("bigint");
    expect(Array.isArray(result.cidrs), ctx).toBe(true);
    expect(result.cidrs.length, ctx).toBeGreaterThan(0);
  } else {
    expect(Object.keys(result).sort(), `${ctx} (refused results carry exactly ok and error)`).toEqual(["error", "ok"]);
    expect("cidrs" in result, ctx).toBe(false);
    expect(typeof result.error, ctx).toBe("string");
    expect(result.error.length, ctx).toBeGreaterThan(0);
    expect(result.error.length, ctx).toBeLessThan(300);
    expect(result.error, ctx).not.toMatch(/[\r\n]/);
    expect(result.error, ctx).not.toMatch(/\bat\s+\S+\s*\(|\.tsx?:\d+|node_modules|\bError:|TypeError|RangeError|SyntaxError/);
  }
}

/** Decompose `input` and prove the shown blocks are the exact canonical cover of [start, end]. */
function verifyDecomposition(input: string, start: bigint, end: bigint, family: Family, ctx: string): number {
  const result = decomposeIpRange(input);
  assertResultShape(result, ctx);
  expect(result.ok, `${ctx}: range was refused`).toBe(true);
  if (!result.ok) return 0;
  expect(result.family, ctx).toBe(family);

  // Same blocks, same order, as the oracle.
  const expected = oracleBlocks(start, end, family).map((b) => formatBlock(b, family));
  expect(result.cidrs, ctx).toEqual(expected);

  // Independent exact-cover proof from the text the screen shows: canonical, contiguous, ascending, exact count.
  let cursor = start;
  let total = 0n;
  for (const text of result.cidrs) {
    const block = refParseBlock(text, family);
    expect(block, `${ctx}: block ${text} is not canonical`).not.toBeNull();
    if (block === null) return 0;
    expect(block.start, `${ctx}: block ${text} breaks contiguity`).toBe(cursor);
    cursor = block.end + 1n;
    total += block.end - block.start + 1n;
  }
  expect(cursor - 1n, `${ctx}: last block does not end at the range end`).toBe(end);
  expect(total, ctx).toBe(end - start + 1n);
  expect(result.addressCount, ctx).toBe(end - start + 1n);
  return result.cidrs.length;
}

function ip4(a: number, b: number, c: number, d: number): string {
  return [a, b, c, d].join(".");
}

/* Loose IPv6 rendering: random case, leading zeros, and a random `::` over a run of zero groups. */
function renderIpv6Loose(rng: Rng, value: bigint): string {
  const upper = rng() < 0.3;
  const groups: string[] = [];
  const zero: boolean[] = [];
  for (let i = 0; i < 8; i += 1) {
    const g = Number((value >> BigInt(112 - 16 * i)) & 0xffffn);
    zero.push(g === 0);
    let text = g.toString(16);
    if (upper) text = text.toUpperCase();
    const pad = text.length + randomInt(rng, 5 - text.length);
    groups.push(text.padStart(pad, "0"));
  }
  const starts = zero.map((z, i) => (z ? i : -1)).filter((i) => i >= 0);
  if (starts.length === 0 || rng() >= 0.7) return groups.join(":");
  const from = starts[randomInt(rng, starts.length)];
  let max = 0;
  while (from + max < 8 && zero[from + max]) max += 1;
  const len = 1 + randomInt(rng, max);
  return `${groups.slice(0, from).join(":")}::${groups.slice(from + len).join(":")}`;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Reference helper self-checks (an oracle is only worth something when the oracle is right)                           */
/* ------------------------------------------------------------------------------------------------------------------ */

describe("zone matrix CIDR oracle: reference helpers", () => {
  it("formats RFC 5952 vectors", () => {
    const vectors: ReadonlyArray<readonly [string, string]> = [
      ["2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"],
      ["1:0:2:0:3:0:4:0", "1:0:2:0:3:0:4:0"],
      ["0:0:0:0:0:0:0:0", "::"],
      ["0:0:0:0:0:0:0:1", "::1"],
      ["1:0:0:0:0:0:0:0", "1::"],
      ["0:1:0:0:0:2:0:0", "0:1::2:0:0"],
      ["1:2:3:4:5:6:7:0", "1:2:3:4:5:6:7:0"],
      ["0:2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"],
      ["ABCD:0:0:EF:0:0:0:1", "abcd:0:0:ef::1"],
    ];
    for (const [full, compact] of vectors) {
      const value = refParseIpv6(full) as bigint;
      expect(refFormatIpv6(value), full).toBe(compact);
      expect(refParseIpv6(compact), compact).toBe(value);
    }
  });

  it("parses and formats IPv4 vectors and refuses non-canonical text", () => {
    expect(refParseIpv4("198.51.100.7")).toBe(0xc6336407n);
    expect(refFormatIpv4(0xc6336407n)).toBe("198.51.100.7");
    for (const bad of ["198.51.100.07", "198.51.100.256", "198.51.100", "198.51.100.1.1", "", "1.2.3.-4"]) {
      expect(refParseIpv4(bad), bad).toBeNull();
    }
  });

  it("the recursive split gives the known minimal covers", () => {
    expect(oracleBlocks(0xc000020an, 0xc0000219n, "IPV4").map((b) => formatBlock(b, "IPV4"))).toEqual([
      "192.0.2.10/31",
      "192.0.2.12/30",
      "192.0.2.16/29",
      "192.0.2.24/31",
    ]);
    expect(oracleBlocks(0n, V4_MAX, "IPV4")).toHaveLength(1);
    expect(oracleBlocks(1n, V4_MAX - 1n, "IPV4")).toHaveLength(62);
    expect(oracleBlocks(1n, V6_MAX - 1n, "IPV6")).toHaveLength(254);
  });
});

/* ------------------------------------------------------------------------------------------------------------------ */
/* IPv4                                                                                                                */
/* ------------------------------------------------------------------------------------------------------------------ */

describe("zone matrix CIDR oracle: IPv4", () => {
  it("covers every (start, end) pair of a 64-address window exactly (2080 ranges)", () => {
    const base = 0xc6336400n; // 198.51.100.0
    let count = 0;
    for (let s = 0n; s < 64n; s += 1n) {
      for (let e = s; e < 64n; e += 1n) {
        const input = `${refFormatIpv4(base + s)}-${refFormatIpv4(base + e)}`;
        verifyDecomposition(input, base + s, base + e, "IPV4", `window range ${input}`);
        count += 1;
      }
    }
    expect(count).toBe(2080);
  });

  // Addresses outside the documentation ranges are built from numbers, never typed as text (previewMasking guard).
  type Quad = readonly [number, number, number, number];
  const edges: ReadonlyArray<readonly [Quad, Quad]> = [
    [[0, 0, 0, 0], [0, 0, 0, 0]],
    [[0, 0, 0, 0], [0, 0, 0, 255]],
    [[0, 0, 0, 0], [0, 0, 1, 0]],
    [[255, 255, 255, 255], [255, 255, 255, 255]],
    [[255, 255, 255, 0], [255, 255, 255, 255]],
    [[255, 255, 254, 255], [255, 255, 255, 255]],
    [[0, 0, 0, 0], [255, 255, 255, 255]],
    [[0, 0, 0, 1], [255, 255, 255, 255]],
    [[0, 0, 0, 0], [255, 255, 255, 254]],
    [[198, 51, 100, 255], [198, 51, 101, 0]],
    [[198, 51, 100, 255], [198, 51, 101, 255]],
    [[198, 51, 99, 255], [198, 51, 100, 0]],
    [[198, 255, 255, 255], [199, 0, 0, 0]],
    [[127, 255, 255, 255], [128, 0, 0, 0]],
  ];
  it.each(edges.map(([a, b]) => [ip4(...a), ip4(...b)] as const))("edge range %s-%s is the exact canonical cover", (a, b) => {
    const start = refParseIpv4(a) as bigint;
    const end = refParseIpv4(b) as bigint;
    verifyDecomposition(`${a}-${b}`, start, end, "IPV4", `edge range ${a}-${b}`);
  });

  it("full address space is exactly one 0.0.0.0/0", () => {
    const result = decomposeIpRange("0.0.0.0-255.255.255.255");
    expect(result).toEqual({ ok: true, family: "IPV4", cidrs: ["0.0.0.0/0"], addressCount: 1n << 32n });
  });

  it("worst case (second address to second-to-last address of the space) is accepted with exactly 62 blocks", () => {
    const blocks = verifyDecomposition(`${ip4(0, 0, 0, 1)}-${ip4(255, 255, 255, 254)}`, 1n, V4_MAX - 1n, "IPV4", "worst case IPv4");
    expect(blocks).toBe(62);
  });

  it("500 seeded random ranges are exact covers and never need more than 62 blocks", () => {
    // The decomposition of any IPv4 range needs at most 2 * 32 - 2 = 62 blocks, so the 62-block limit in
    // `decomposeInterval` is unreachable by valid input. The limit stays as a defensive bound; this test only proves
    // that no seeded range gets near a refusal that valid input could not deserve.
    const seed = 20261129;
    const rng = mulberry32(seed);
    let max = 0;
    for (let i = 0; i < 500; i += 1) {
      let a: bigint;
      let b: bigint;
      switch (i % 5) {
        case 0:
          a = randomBits(rng, 32);
          b = randomBits(rng, 32);
          break;
        case 1: {
          const p = 1n << BigInt(1 + randomInt(rng, 31));
          a = p - minBig(p, BigInt(randomInt(rng, 600)));
          b = minBig(V4_MAX, p + BigInt(randomInt(rng, 600)));
          break;
        }
        case 2: {
          const net = randomBits(rng, 32) & ~0xffffn;
          a = net + BigInt(randomInt(rng, 65536));
          b = net + BigInt(randomInt(rng, 65536));
          break;
        }
        case 3:
          a = BigInt(randomInt(rng, 700));
          b = randomBits(rng, 32);
          break;
        default:
          a = randomBits(rng, 32);
          b = V4_MAX - BigInt(randomInt(rng, 700));
      }
      const [start, end] = ordered(a, b);
      const input = ` ${refFormatIpv4(start)}${i % 2 === 0 ? "-" : " - "}${refFormatIpv4(end)} `;
      max = Math.max(max, verifyDecomposition(input, start, end, "IPV4", `seed ${seed} #${i} input "${input}"`));
    }
    expect(max).toBeLessThanOrEqual(62);
  });
});

/* ------------------------------------------------------------------------------------------------------------------ */
/* IPv6                                                                                                                */
/* ------------------------------------------------------------------------------------------------------------------ */

function ipv6RangeValues(rng: Rng, i: number): readonly [bigint, bigint] {
  let a: bigint;
  let b: bigint;
  switch (i % 4) {
    case 0:
      a = randomBits(rng, 128);
      b = randomBits(rng, 128);
      break;
    case 1: {
      // near a power-of-two boundary
      const p = 1n << BigInt(1 + randomInt(rng, 127));
      a = p - minBig(p, BigInt(randomInt(rng, 400)));
      b = minBig(V6_MAX, p + (randomBits(rng, 128) >> BigInt(randomInt(rng, 128))));
      break;
    }
    case 2: {
      // inside one /64 window, sometimes tiny
      const net = randomBits(rng, 64) << 64n;
      const span = rng() < 0.5 ? 16 : 64;
      a = net | (randomBits(rng, 64) & ((1n << BigInt(span)) - 1n));
      b = net | (randomBits(rng, 64) & ((1n << BigInt(span)) - 1n));
      break;
    }
    default:
      switch (randomInt(rng, 4)) {
        case 0:
          a = BigInt(randomInt(rng, 400));
          b = V6_MAX - BigInt(randomInt(rng, 400));
          break;
        case 1:
          a = 0n;
          b = randomBits(rng, 128);
          break;
        case 2:
          a = randomBits(rng, 128);
          b = V6_MAX;
          break;
        default:
          a = 0n;
          b = V6_MAX - BigInt(randomInt(rng, 3));
      }
  }
  return ordered(a, b);
}

describe("zone matrix CIDR oracle: IPv6", () => {
  it("400 seeded ranges are exact canonical RFC 5952 covers with at most 254 blocks", () => {
    // The decomposition of any IPv6 range needs at most 2 * 128 - 2 = 254 blocks, so the 254-block limit is
    // unreachable by valid input; it stays as a defensive bound.
    const seed = 0x20261129;
    const rng = mulberry32(seed);
    let max = 0;
    for (let i = 0; i < 400; i += 1) {
      const [start, end] = ipv6RangeValues(rng, i);
      const input = `${renderIpv6Loose(rng, start)} - ${renderIpv6Loose(rng, end)}`;
      max = Math.max(max, verifyDecomposition(input, start, end, "IPV6", `seed ${seed} #${i} input "${input}"`));
    }
    expect(max).toBeLessThanOrEqual(254);
  });

  it("the edges :: and ffff:...:ffff", () => {
    const top = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    expect(decomposeIpRange(`::-${top}`)).toEqual({ ok: true, family: "IPV6", cidrs: ["::/0"], addressCount: 1n << 128n });
    verifyDecomposition("::-::", 0n, 0n, "IPV6", "edge ::-::");
    verifyDecomposition(`${top}-${top}`, V6_MAX, V6_MAX, "IPV6", "edge top address");
    verifyDecomposition(`::-::ffff`, 0n, 0xffffn, "IPV6", "edge bottom /112");
    verifyDecomposition(`ffff:ffff:ffff:ffff:ffff:ffff:ffff:0-${top}`, V6_MAX - 0xffffn, V6_MAX, "IPV6", "edge top /112");
    verifyDecomposition("::ffff:ffff:ffff:ffff-0:0:0:1::", 0xffffffffffffffffn, 1n << 64n, "IPV6", "edge across /64");
  });

  it("worst case ::1 to ffff:...:fffe is accepted with exactly 254 blocks", () => {
    const blocks = verifyDecomposition(
      "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
      1n,
      V6_MAX - 1n,
      "IPV6",
      "worst case IPv6",
    );
    expect(blocks).toBe(254);
  });

  it("block text never compresses a single zero group and prefers the leftmost longest run", () => {
    const r = decomposeIpRange("2001:db8:0:1:0:1:0:1-2001:db8:0:1:0:1:0:1");
    expect(r.ok && r.cidrs).toEqual(["2001:db8:0:1:0:1:0:1/128"]);
    const tie = decomposeIpRange("1:0:0:2:0:0:3:4-1:0:0:2:0:0:3:4");
    expect(tie.ok && tie.cidrs).toEqual(["1::2:0:0:3:4/128"]);
  });
});

/* ------------------------------------------------------------------------------------------------------------------ */
/* Input grammar                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------------ */

describe("zone matrix CIDR oracle: input grammar", () => {
  const nine = "198.51.100.1-198.51.100.9";
  const nineBlocks = oracleBlocks(0xc6336401n, 0xc6336409n, "IPV4").map((b) => formatBlock(b, "IPV4"));

  it.each([
    ["spaces around the hyphen", "198.51.100.1 - 198.51.100.9"],
    ["space before the hyphen only", "198.51.100.1 -198.51.100.9"],
    ["space after the hyphen only", "198.51.100.1- 198.51.100.9"],
    ["spaces around the whole string", "   198.51.100.1-198.51.100.9   "],
    ["tabs around the whole string and the hyphen", "\t198.51.100.1\t-\t198.51.100.9\t"],
  ])("accepts %s", (_reason, input) => {
    const result = decomposeIpRange(input);
    assertResultShape(result, input);
    expect(result.ok && result.cidrs, input).toEqual(nineBlocks);
    expect(decomposeIpRange(nine)).toEqual(result);
  });

  it("accepts a one-address range written with spaces", () => {
    expect(decomposeIpRange(" 198.51.100.1 - 198.51.100.1 ")).toEqual({
      ok: true,
      family: "IPV4",
      cidrs: ["198.51.100.1/32"],
      addressCount: 1n,
    });
  });

  it.each([
    ["IPv4 octet with a leading zero is refused, no digit normalisation (identity law)", "198.51.100.010-198.51.100.020"],
    ["IPv4 end octet with a leading zero", "198.51.100.1-198.51.100.020"],
    ["IPv4 octet 00", "198.51.100.00-198.51.100.5"],
    ["IPv4 octet 000", "198.51.100.000-198.51.100.5"],
    ["IPv4 octet above 255 (256)", "198.51.100.256-198.51.100.257"],
    ["IPv4 octet above 255 (999)", "198.51.100.1-198.51.100.999"],
    ["IPv4 with three octets", "198.51.100-198.51.101"],
    ["IPv4 with five octets", "198.51.100.1.1-198.51.100.9"],
    ["IPv4 with an empty octet", "198.51..1-198.51.100.9"],
    ["IPv4 with a negative-looking octet", "198.51.100.+1-198.51.100.9"],
    ["IPv4 with a hex octet", "198.51.100.0x1-198.51.100.9"],
    ["empty start side", "-198.51.100.9"],
    ["empty end side", "198.51.100.1-"],
    ["both sides empty", "-"],
    ["a space-only side", "198.51.100.1-   "],
    ["a second hyphen", "198.51.100.1-198.51.100.5-198.51.100.9"],
    ["a reversed IPv4 range", "198.51.100.9-198.51.100.1"],
    ["a reversed IPv6 range", "2001:db8::9-2001:db8::1"],
    ["a /prefix string", "198.51.100.0/24"],
    ["a non-canonical /prefix string", "198.51.100.7/24"],
    ["an IPv6 /prefix string", "2001:db8::/32"],
    ["a /prefix inside a range", "198.51.100.0/25-198.51.100.200"],
    ["a single address without a hyphen", "198.51.100.1"],
    ["mixed families, IPv4 first", "198.51.100.1-2001:db8::1"],
    ["mixed families, IPv6 first", "2001:db8::1-198.51.100.1"],
    ["IPv6 zone id on the start", "fe80::1%eth0-fe80::2"],
    ["IPv6 zone id on the end", "fe80::1-fe80::2%eth0"],
    ["IPv6 with three colons", "2001:db8:::1-2001:db8:::2"],
    ["IPv6 that is only three colons", ":::-:::"],
    ["IPv6 with two compressions", "1::2::3-1::2::4"],
    ["IPv6 with eight groups plus ::", "1:2:3:4:5:6:7:8::-1:2:3:4:5:6:7:8::"],
    ["IPv6 with eight groups and :: in the middle", "1:2:3:4::5:6:7:8-1:2:3:4::5:6:7:9"],
    ["IPv6 with nine groups", "1:2:3:4:5:6:7:8:9-1:2:3:4:5:6:7:8:9"],
    ["IPv6 with seven groups and no compression", "1:2:3:4:5:6:7-1:2:3:4:5:6:8"],
    ["IPv6 with a five-digit group", "12345::1-12345::2"],
    ["IPv6 with a non-hex digit", "2001:db8::g-2001:db8::h"],
    ["IPv6 with a leading single colon", ":1:2:3:4:5:6:7-:1:2:3:4:5:6:8"],
    ["IPv6 with a trailing single colon", "1:2:3:4:5:6:7:-1:2:3:4:5:6:8:"],
    ["IPv6 with an empty middle group", "1:2::3:-1:2::3:"],
    ["fullwidth digits in IPv4", "１９８.51.100.1-198.51.100.9"],
    ["Arabic-Indic digits in IPv4", "198.51.100.١-198.51.100.9"],
    ["fullwidth digits in IPv6", "2001:db8::１-2001:db8::2"],
    ["Arabic-Indic digits in IPv6", "2001:db8::١-2001:db8::2"],
    ["empty input", ""],
    ["whitespace-only input", "  \t "],
  ])("refuses %s", (_reason, input) => {
    const result = decomposeIpRange(input);
    assertResultShape(result, `input ${JSON.stringify(input)}`);
    expect(result.ok, `input ${JSON.stringify(input)}`).toBe(false);
  });

  // Today's code refuses the IPv4-embedded IPv6 form (`::ffff:198.51.100.1`): the IPv6 parser rejects any "." and the
  // IPv4 parser needs exactly four dotted octets. Pinned, not changed; accepting it later is a deliberate decision.
  it("refuses the IPv4-embedded IPv6 form (pinned current behaviour)", () => {
    const result = decomposeIpRange("::ffff:198.51.100.1-::ffff:198.51.100.9");
    assertResultShape(result, "ipv4-embedded");
    expect(result.ok).toBe(false);
  });

  it("accepts `::` standing for exactly one group", () => {
    expect(decomposeIpRange("1:2:3:4:5:6:7::-1:2:3:4:5:6:7::")).toEqual({
      ok: true,
      family: "IPV6",
      cidrs: ["1:2:3:4:5:6:7:0/128"], // the single zero group is written out, never compressed
      addressCount: 1n,
    });
    expect(decomposeIpRange("::2:3:4:5:6:7:8-::2:3:4:5:6:7:8")).toEqual({
      ok: true,
      family: "IPV6",
      cidrs: ["0:2:3:4:5:6:7:8/128"],
      addressCount: 1n,
    });
  });

  it("accepts uppercase hex and writes lowercase", () => {
    expect(decomposeIpRange("2001:DB8::ABCD-2001:DB8::ABCD")).toEqual({
      ok: true,
      family: "IPV6",
      cidrs: ["2001:db8::abcd/128"],
      addressCount: 1n,
    });
  });

  it("accepts leading zeros inside IPv6 groups (up to four digits) and writes none", () => {
    expect(decomposeIpRange("2001:0db8:0000:0000:0000:0000:0000:0001-2001:0db8::0001")).toEqual({
      ok: true,
      family: "IPV6",
      cidrs: ["2001:db8::1/128"],
      addressCount: 1n,
    });
  });

  it("one-character mutations and generated forms: the parser accepts iff the independent reference accepts, same value", () => {
    const seed = 0x5eed1234;
    const rng = mulberry32(seed);
    const alphabet = "0123456789abcdefABCDEFgGxX:::.%/_+";
    let accepted = 0;
    let refused = 0;
    for (let i = 0; i < 3000; i += 1) {
      let text = renderIpv6Loose(rng, randomSparse128(rng));
      let kind = "valid form";
      if (i % 2 === 1) {
        const at = randomInt(rng, text.length);
        const mutation = randomInt(rng, 3);
        const ch = alphabet[randomInt(rng, alphabet.length)];
        if (mutation === 0) {
          text = text.slice(0, at) + ch + text.slice(at + 1);
          kind = "substitution";
        } else if (mutation === 1) {
          text = text.slice(0, at) + ch + text.slice(at);
          kind = "insertion";
        } else {
          text = text.slice(0, at) + text.slice(at + 1);
          kind = "deletion";
        }
      }
      const ctx = `seed ${seed} #${i} (${kind}) address "${text}"`;
      const input = `${text}-${text}`;
      const result = decomposeIpRange(input);
      assertResultShape(result, ctx);
      const reference = refParseIpv6(text);
      expect(result.ok, `${ctx}: production and reference disagree on acceptance`).toBe(reference !== null);
      if (reference === null) {
        refused += 1;
        continue;
      }
      accepted += 1;
      if (!result.ok) continue;
      expect(result.family, ctx).toBe("IPV6");
      expect(result.cidrs, ctx).toEqual([`${refFormatIpv6(reference)}/128`]);
      const shown = refParseBlock(result.cidrs[0], "IPV6");
      expect(shown?.start, `${ctx}: shown block is not the reference value`).toBe(reference);
      expect(result.addressCount, ctx).toBe(1n);
    }
    // Both branches must really be exercised, or the equivalence above proves nothing.
    expect(accepted).toBeGreaterThan(1200);
    expect(refused).toBeGreaterThan(300);
  });
});

/* ------------------------------------------------------------------------------------------------------------------ */
/* Result shape                                                                                                        */
/* ------------------------------------------------------------------------------------------------------------------ */

describe("zone matrix CIDR oracle: result shape", () => {
  it("refused results carry only ok:false and a short plain error, accepted results carry the full shape", () => {
    const accepted = decomposeIpRange("198.51.100.1-198.51.100.9");
    assertResultShape(accepted, "accepted");
    expect(accepted.ok).toBe(true);
    for (const bad of ["", "x", "198.51.100.1", "198.51.100.0/24", "198.51.100.1-2001:db8::1", "198.51.100.9-198.51.100.1", "a-b-c", "%-%"]) {
      const refused = decomposeIpRange(bad);
      assertResultShape(refused, `input ${JSON.stringify(bad)}`);
      expect(refused.ok).toBe(false);
    }
  });
});
