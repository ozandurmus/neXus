import { describe, expect, it } from "vitest";

import {
  ALL_ZONES_FILTER, NO_REASON_VALUE, UNKNOWN_VENDOR_VALUE,
  buildDeviceOptions, buildPolicySourceOptions, buildPolicyVendorByPolicyId, buildPolicyVendorByRunId, buildReasonOptions, buildVendorOptions,
  matchesFirstObserved, matchesViolationFilters, normalizePolicyStaleness, parseObservedInstantMs, reasonLabel, vendorKeyByPolicyId,
} from "../src/product-modules/policy/zonematrix/violationFilters";
import type { FirstObservedRange, ViolationFilters } from "../src/product-modules/policy/zonematrix/violationFilters";
import type { SummaryFinding, SummaryPolicy } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Seeded oracle for the Violations tab filter predicate and the first-observed date logic (contract 7.1; ZM-34, ZM-35).
 * The reference below is written again from the contract wording and the JSDoc of each production function; it shares no
 * code with `violationFilters.ts` and parses dates with integer arithmetic (days from civil), never `Date.parse`.
 * Every failure message prints the seed and the input. Synthetic values only.
 */

// ---------------------------------------------------------------------------------------------------------------------
// Seeded generator (mulberry32)
// ---------------------------------------------------------------------------------------------------------------------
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

const int = (rng: Rng, lo: number, hi: number): number => lo + Math.floor(rng() * (hi - lo + 1));
const pick = <T,>(rng: Rng, items: readonly T[]): T => items[Math.floor(rng() * items.length)];
const chance = (rng: Rng, p: number): boolean => rng() < p;

function shuffled<T>(rng: Rng, items: readonly T[]): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

/** Throws with the seed and the input when `ok` is false; the message is built lazily (hot loops). */
function check(ok: boolean, seed: number, message: () => string): void {
  if (!ok) throw new Error(`seed=${seed}: ${message()}`);
}

// ---------------------------------------------------------------------------------------------------------------------
// Reference date arithmetic (Hinnant days-from-civil); no Date, no Date.parse
// ---------------------------------------------------------------------------------------------------------------------
const MS_DAY = 86_400_000;
const MS_HOUR = 3_600_000;
const MS_MINUTE = 60_000;

function isLeapYear(y: number): boolean {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

function daysInMonth(y: number, m: number): number {
  if (m === 2) return isLeapYear(y) ? 29 : 28;
  return [4, 6, 9, 11].includes(m) ? 30 : 31;
}

function daysFromCivil(yearIn: number, m: number, d: number): number {
  const y = m <= 2 ? yearIn - 1 : yearIn;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const mp = m > 2 ? m - 3 : m + 9;
  const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function civilFromDays(zIn: number): { y: number; m: number; d: number } {
  const z = zIn + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return { y: yoe + era * 400 + (m <= 2 ? 1 : 0), m, d };
}

const pad = (n: number, width: number): string => String(n).padStart(width, "0");

type ZoneStyle = "Z" | "colon" | "compact";

/** Formats `utcMs` as local time in the zone `offsetMin` east of UTC (sign included) by integer arithmetic only. */
function formatInstant(utcMs: number, offsetMin: number, style: ZoneStyle, withSeconds: boolean, fractionDigits: number, extraFraction: string): string {
  const local = utcMs + offsetMin * MS_MINUTE;
  const days = Math.floor(local / MS_DAY);
  const inDay = local - days * MS_DAY;
  const { y, m, d } = civilFromDays(days);
  const hh = Math.floor(inDay / MS_HOUR);
  const mm = Math.floor((inDay % MS_HOUR) / MS_MINUTE);
  const ss = Math.floor((inDay % MS_MINUTE) / 1000);
  const ms = inDay % 1000;
  let text = `${pad(y, 4)}-${pad(m, 2)}-${pad(d, 2)}T${pad(hh, 2)}:${pad(mm, 2)}`;
  if (withSeconds) {
    text += `:${pad(ss, 2)}`;
    if (fractionDigits > 0) {
      text += `.${(pad(ms, 3) + extraFraction).slice(0, fractionDigits)}`;
    }
  }
  if (style === "Z") return `${text}Z`;
  const sign = offsetMin < 0 ? "-" : "+";
  const abs = Math.abs(offsetMin);
  const oh = pad(Math.floor(abs / 60), 2);
  const om = pad(abs % 60, 2);
  return style === "colon" ? `${text}${sign}${oh}:${om}` : `${text}${sign}${oh}${om}`;
}

/**
 * Reference parser: a hand-written scanner for `YYYY-MM-DDThh:mm[:ss[.f+]](Z|+hh:mm|+hhmm)` with surrounding whitespace
 * trimmed, strict calendar checks (no leap seconds, hour 0..23), offset hours 0..23 and minutes 0..59, fraction truncated
 * (never rounded) to milliseconds. Returns epoch milliseconds or null.
 */
function referenceParse(input: string | null | undefined): number | null {
  if (input === null || input === undefined) return null;
  const t = input.trim();
  let i = 0;
  const digits = (n: number): number | null => {
    if (i + n > t.length) return null;
    let v = 0;
    for (let k = 0; k < n; k += 1) {
      const c = t.charCodeAt(i + k);
      if (c < 48 || c > 57) return null;
      v = v * 10 + (c - 48);
    }
    i += n;
    return v;
  };
  const lit = (ch: string): boolean => {
    if (t.charAt(i) === ch) { i += 1; return true; }
    return false;
  };
  const year = digits(4);
  if (year === null || !lit("-")) return null;
  const month = digits(2);
  if (month === null || !lit("-")) return null;
  const day = digits(2);
  if (day === null || !lit("T")) return null;
  const hour = digits(2);
  if (hour === null || !lit(":")) return null;
  const minute = digits(2);
  if (minute === null) return null;
  let second = 0;
  let fractionMs = 0;
  if (lit(":")) {
    const s = digits(2);
    if (s === null) return null;
    second = s;
    if (lit(".")) {
      const start = i;
      while (i < t.length && t.charCodeAt(i) >= 48 && t.charCodeAt(i) <= 57) i += 1;
      if (i === start) return null;
      fractionMs = Number((t.slice(start, i) + "000").slice(0, 3));
    }
  }
  let offsetMinutes = 0;
  if (!lit("Z")) {
    const sign = t.charAt(i);
    if (sign !== "+" && sign !== "-") return null;
    i += 1;
    const oh = digits(2);
    if (oh === null) return null;
    lit(":");
    const om = digits(2);
    if (om === null) return null;
    if (oh > 23 || om > 59) return null;
    offsetMinutes = (sign === "-" ? -1 : 1) * (oh * 60 + om);
  }
  if (i !== t.length) return null;
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  const local = daysFromCivil(year, month, day) * MS_DAY + hour * MS_HOUR + minute * MS_MINUTE + second * 1000 + fractionMs;
  return local - offsetMinutes * MS_MINUTE;
}

interface GeneratedInstant {
  readonly text: string;
  readonly expectedMs: number;
  readonly shape: string;
}

/** A valid instant in one of the accepted shapes with its exact expected epoch milliseconds. */
function generateValidInstant(rng: Rng): GeneratedInstant {
  const year = chance(rng, 0.8) ? int(rng, 1900, 2100) : int(rng, 101, 9998);
  const month = int(rng, 1, 12);
  const day = chance(rng, 0.15) ? daysInMonth(year, month) : int(rng, 1, daysInMonth(year, month));
  const withSeconds = chance(rng, 0.75);
  const fractionDigits = withSeconds && chance(rng, 0.5) ? int(rng, 1, 9) : 0;
  const style: ZoneStyle = pick(rng, ["Z", "colon", "compact"] as const);
  const offsetMin = style === "Z" ? 0 : (chance(rng, 0.5) ? 1 : -1) * (chance(rng, 0.1) ? 23 * 60 + 59 : int(rng, 0, 23) * 60 + int(rng, 0, 59));
  const grid = !withSeconds ? MS_MINUTE : fractionDigits === 0 ? 1000 : fractionDigits >= 3 ? 1 : 10 ** (3 - fractionDigits);
  let ms = daysFromCivil(year, month, day) * MS_DAY + int(rng, 0, 23) * MS_HOUR + int(rng, 0, 59) * MS_MINUTE + int(rng, 0, 59) * 1000 + int(rng, 0, 999);
  ms = Math.floor(ms / grid) * grid;
  const extra = Array.from({ length: 9 }, () => int(rng, 0, 9)).join("");
  let text = formatInstant(ms, offsetMin, style, withSeconds, fractionDigits, extra);
  if (chance(rng, 0.1)) text = `${pick(rng, [" ", "  ", "\t", "\n"])}${text}${pick(rng, [" ", "\t", ""])}`;
  return { text, expectedMs: ms, shape: `${withSeconds ? "sec" : "nosec"}-f${fractionDigits}-${style}` };
}

// ---------------------------------------------------------------------------------------------------------------------
// 1. parseObservedInstantMs
// ---------------------------------------------------------------------------------------------------------------------
describe("parseObservedInstantMs against an integer-arithmetic reference", () => {
  it("reference self-check: known epochs", () => {
    expect(referenceParse("1970-01-01T00:00:00Z")).toBe(0);
    expect(referenceParse("1969-12-31T23:59:59.999Z")).toBe(-1);
    expect(referenceParse("2000-03-01T00:00:00Z")).toBe(951_868_800_000);
    expect(referenceParse("2026-11-29T12:00:00Z")).toBe(1_795_953_600_000);
    expect(referenceParse("2026-03-04T05:06:07+01:30")).toBe(referenceParse("2026-03-04T03:36:07Z"));
  });

  it("2000 seeded valid strings in every accepted shape equal the reference epoch milliseconds exactly", () => {
    const seed = 20261129;
    const rng = mulberry32(seed);
    const shapes = new Map<string, number>();
    for (let n = 0; n < 2000; n += 1) {
      const g = generateValidInstant(rng);
      shapes.set(g.shape, (shapes.get(g.shape) ?? 0) + 1);
      const got = parseObservedInstantMs(g.text);
      check(got === g.expectedMs, seed, () => `input=${JSON.stringify(g.text)} production=${got} expected=${g.expectedMs}`);
      const ref = referenceParse(g.text);
      check(ref === g.expectedMs, seed, () => `reference disagrees with the generator: input=${JSON.stringify(g.text)} reference=${ref} expected=${g.expectedMs}`);
    }
    // Non-vacuity: every zone style, with and without seconds, with and without a fraction.
    for (const style of ["Z", "colon", "compact"]) {
      expect(shapes.get(`nosec-f0-${style}`) ?? 0, `nosec ${style}`).toBeGreaterThan(20);
      expect(shapes.get(`sec-f0-${style}`) ?? 0, `sec ${style}`).toBeGreaterThan(20);
      const withFraction = [...shapes.entries()].filter(([k]) => k.startsWith("sec-f") && !k.startsWith("sec-f0") && k.endsWith(`-${style}`));
      expect(withFraction.reduce((acc, [, c]) => acc + c, 0), `fraction ${style}`).toBeGreaterThan(50);
    }
    for (let digits = 1; digits <= 9; digits += 1) {
      const total = [...shapes.entries()].filter(([k]) => k.startsWith(`sec-f${digits}-`)).reduce((acc, [, c]) => acc + c, 0);
      expect(total, `fraction digits ${digits}`).toBeGreaterThan(10);
    }
  });

  it("seeded valid-shape strings with random garbage mutations never parse to a number the reference refuses", () => {
    const seed = 424242;
    const rng = mulberry32(seed);
    let refused = 0;
    let accepted = 0;
    for (let n = 0; n < 3000; n += 1) {
      const base = generateValidInstant(rng).text;
      const chars = [...base];
      const at = int(rng, 0, chars.length - 1);
      chars[at] = pick(rng, ["0", "9", "x", " ", ":", "-", "T", "Z", "+", ".", ""]);
      const text = chars.join("");
      const got = parseObservedInstantMs(text);
      const ref = referenceParse(text);
      // Years 0000..0099 are the one known difference (see the OBSERVED test below): production refuses them.
      const yearBelow100 = /^\s*\d{4}-/.test(text) && Number(text.trim().slice(0, 4)) < 100;
      check(got === (yearBelow100 ? null : ref), seed, () => `input=${JSON.stringify(text)} production=${got} reference=${ref}`);
      if (ref === null) refused += 1; else accepted += 1;
    }
    expect(refused).toBeGreaterThan(500);
    expect(accepted).toBeGreaterThan(300);
  });

  it("no shape the regular expression accepts is unreadable to the engine (years 100..9999): gap list is empty", () => {
    const gaps: string[] = [];
    const zones = ["Z", "+00:00", "-00:00", "+23:59", "-23:59", "+0130", "-0130", "+14:00", "-12:00"];
    const fractions = ["", ".0", ".1", ".12", ".123", ".1234", ".123456", ".123456789", ".123456789012"];
    const clocks = ["00:00", "23:59", "12:30:00", "00:00:00", "23:59:59", "12:30:45"];
    const dates = ["0100-01-01", "1900-01-01", "1969-12-31", "1970-01-01", "2000-02-29", "2024-02-29", "2026-11-29", "2100-12-31", "9999-12-31"];
    let cases = 0;
    for (const date of dates) {
      for (const clock of clocks) {
        for (const fraction of fractions) {
          if (fraction !== "" && clock.length === 5) continue; // a fraction needs seconds
          for (const zone of zones) {
            const text = `${date}T${clock}${fraction}${zone}`;
            cases += 1;
            const ref = referenceParse(text);
            const got = parseObservedInstantMs(text);
            if (ref !== null && got !== ref) gaps.push(`${text} -> ${got} (expected ${ref})`);
            if (ref === null && got !== null) gaps.push(`${text} accepted but the reference refuses`);
          }
        }
      }
    }
    expect(cases).toBeGreaterThan(2500);
    expect(gaps).toEqual([]);
  });

  const BOUNDARY: readonly (readonly [string, string | null | undefined, number | null])[] = [
    ["leap day 2024 (divisible by 4) is accepted", "2024-02-29T00:00:00Z", Date.UTC(2024, 1, 29)],
    ["leap day 2000 (divisible by 400) is accepted", "2000-02-29T00:00:00Z", Date.UTC(2000, 1, 29)],
    ["2025-02-29 is refused (not a leap year)", "2025-02-29T00:00:00Z", null],
    ["1900-02-29 is refused (divisible by 100, not by 400)", "1900-02-29T00:00:00Z", null],
    ["April 31 is refused (30-day month)", "2026-04-31T00:00:00Z", null],
    ["month 00 is refused", "2026-00-10T00:00:00Z", null],
    ["month 13 is refused", "2026-13-10T00:00:00Z", null],
    ["day 00 is refused", "2026-05-00T00:00:00Z", null],
    ["day 32 is refused", "2026-05-32T00:00:00Z", null],
    ["hour 24 is refused (no 24:00 end-of-day form)", "2026-05-10T24:00:00Z", null],
    ["hour 23 is accepted", "2026-05-10T23:00:00Z", Date.UTC(2026, 4, 10, 23)],
    ["minute 60 is refused", "2026-05-10T10:60:00Z", null],
    ["second 60 is refused (no leap seconds)", "2026-05-10T10:59:60Z", null],
    ["second 59 is accepted", "2026-05-10T10:59:59Z", Date.UTC(2026, 4, 10, 10, 59, 59)],
    ["offset +23:59 is accepted", "2026-05-10T10:00:00+23:59", Date.UTC(2026, 4, 10, 10) - (23 * 60 + 59) * MS_MINUTE],
    ["offset -23:59 is accepted", "2026-05-10T10:00:00-23:59", Date.UTC(2026, 4, 10, 10) + (23 * 60 + 59) * MS_MINUTE],
    ["offset +24:00 is refused (hour above 23)", "2026-05-10T10:00:00+24:00", null],
    ["offset +00:60 is refused (minute above 59)", "2026-05-10T10:00:00+00:60", null],
    ["offset +hhmm without a colon is accepted", "2026-05-10T10:00:00+0130", Date.UTC(2026, 4, 10, 8, 30)],
    ["offset -hh:mm is accepted", "2026-05-10T10:00:00-01:30", Date.UTC(2026, 4, 10, 11, 30)],
    ["offset -00:00 is read as UTC", "2026-05-10T10:00:00-00:00", Date.UTC(2026, 4, 10, 10)],
    ["offset hours only (+01) is refused", "2026-05-10T10:00:00+01", null],
    ["no zone designator is refused (never assumed UTC)", "2026-05-10T10:00:00", null],
    ["no zone designator without seconds is refused", "2026-05-10T10:00", null],
    ["date only is refused", "2026-05-10", null],
    ["space instead of T is refused", "2026-05-10 10:00:00Z", null],
    ["OBSERVED: lowercase t is refused (the pattern is case-sensitive; the engine alone would accept it)", "2026-05-10t10:00:00Z", null],
    ["OBSERVED: lowercase z is refused (the pattern is case-sensitive; the engine alone would accept it)", "2026-05-10T10:00:00z", null],
    ["leading and trailing whitespace is trimmed", "  \t2026-05-10T10:00:00Z \n", Date.UTC(2026, 4, 10, 10)],
    ["a no-break space around the value is trimmed (String.trim)", " 2026-05-10T10:00:00Z ", Date.UTC(2026, 4, 10, 10)],
    ["whitespace inside the value is refused", "2026-05-10T10:00: 00Z", null],
    ["empty string is refused", "", null],
    ["whitespace only is refused", "   ", null],
    ["null is refused", null, null],
    ["undefined is refused", undefined, null],
    ["a 5-digit year is refused", "12026-05-10T10:00:00Z", null],
    ["a signed year is refused", "+2026-05-10T10:00:00Z", null],
    ["a 2-digit year is refused", "26-05-10T10:00:00Z", null],
    ["a fraction without seconds is refused", "2026-05-10T10:00.5Z", null],
    ["a comma fraction separator is refused", "2026-05-10T10:00:00,5Z", null],
    ["a dot with no digits is refused", "2026-05-10T10:00:00.Z", null],
    ["OBSERVED: a 1-digit fraction is accepted as tenths", "2026-05-10T10:00:00.5Z", Date.UTC(2026, 4, 10, 10, 0, 0, 500)],
    ["OBSERVED: a 9-digit fraction is accepted and truncated (not rounded) to milliseconds", "2026-05-10T10:00:00.123999999Z", Date.UTC(2026, 4, 10, 10, 0, 0, 123)],
    ["a 3-digit fraction is exact", "2026-05-10T10:00:00.999Z", Date.UTC(2026, 4, 10, 10, 0, 0, 999)],
    ["seconds may be omitted", "2026-05-10T10:00Z", Date.UTC(2026, 4, 10, 10)],
    ["instant before the epoch", "1969-12-31T23:59:59.999Z", -1],
    ["an offset that crosses midnight backwards", "2026-01-01T00:30:00+01:00", Date.UTC(2025, 11, 31, 23, 30)],
    ["an offset that crosses the year forwards", "2025-12-31T23:30:00-01:00", Date.UTC(2026, 0, 1, 0, 30)],
    ["a trailing garbage suffix is refused", "2026-05-10T10:00:00Zjunk", null],
    ["an ISO week date is refused", "2026-W19-1T10:00:00Z", null],
    ["a bare number is refused", "1796126400000", null],
  ];

  it.each(BOUNDARY)("%s", (_name, input, expected) => {
    expect(parseObservedInstantMs(input), JSON.stringify(input)).toBe(expected);
    if (typeof input === "string" && !_name.startsWith("OBSERVED")) {
      expect(referenceParse(input), `reference ${JSON.stringify(input)}`).toBe(expected);
    }
  });

  // OBSERVED, reported as a question for the Product Owner: the calendar check builds a Date with Date.UTC, which maps years
  // 0..99 to 1900..1999, so the check refuses every year 0000..0099 although the pattern accepts it and the engine reads it.
  // A default-date placeholder such as 0001-01-01 therefore shows as "Not recorded" (fail closed). Pinned as is.
  it("OBSERVED_year_0000_to_0099_is_refused_by_the_calendar_check_and_shows_as_not_recorded", () => {
    for (const year of ["0000", "0001", "0050", "0099"]) {
      const text = `${year}-06-15T00:00:00Z`;
      expect(parseObservedInstantMs(text), text).toBeNull();
      expect(referenceParse(text), `reference accepts ${text}`).not.toBeNull();
      expect(matchesFirstObserved(text, "NOT_RECORDED", 1_795_953_600_000), text).toBe(true);
      expect(matchesFirstObserved(text, "OLDER_THAN_7_DAYS", 1_795_953_600_000), text).toBe(false);
    }
    expect(parseObservedInstantMs("0100-06-15T00:00:00Z")).toBe(referenceParse("0100-06-15T00:00:00Z"));
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 2. matchesFirstObserved
// ---------------------------------------------------------------------------------------------------------------------
const NOW = 1_795_953_600_000; // 2026-11-29T12:00:00Z
const DAY = MS_DAY;
const WEEK = 7 * MS_DAY;
const RANGES: readonly FirstObservedRange[] = ["LAST_24_HOURS", "LAST_7_DAYS", "OLDER_THAN_7_DAYS", "NOT_RECORDED"];

function isoAtAge(ageMs: number): string {
  return formatInstant(NOW - ageMs, 0, "Z", true, 3, "");
}

function matchedRanges(text: string | null | undefined, nowMs: number): FirstObservedRange[] {
  return RANGES.filter((r) => matchesFirstObserved(text, r, nowMs));
}

describe("matchesFirstObserved boundaries", () => {
  it("NOW constant is the reference epoch of its own label", () => {
    expect(referenceParse("2026-11-29T12:00:00Z")).toBe(NOW);
  });

  it.each([
    ["age exactly 24 hours matches LAST_24_HOURS (inclusive) and LAST_7_DAYS", DAY, ["LAST_24_HOURS", "LAST_7_DAYS"]],
    ["age 24 hours plus 1 ms leaves LAST_24_HOURS and stays in LAST_7_DAYS", DAY + 1, ["LAST_7_DAYS"]],
    ["age 24 hours minus 1 ms matches LAST_24_HOURS", DAY - 1, ["LAST_24_HOURS", "LAST_7_DAYS"]],
    ["age exactly 7 days matches LAST_7_DAYS (inclusive) and not OLDER_THAN_7_DAYS", WEEK, ["LAST_7_DAYS"]],
    ["age 7 days plus 1 ms matches OLDER_THAN_7_DAYS only", WEEK + 1, ["OLDER_THAN_7_DAYS"]],
    ["age 7 days minus 1 ms matches LAST_7_DAYS only", WEEK - 1, ["LAST_7_DAYS"]],
    ["age 0 matches LAST_24_HOURS and LAST_7_DAYS", 0, ["LAST_24_HOURS", "LAST_7_DAYS"]],
    ["age 1 ms matches LAST_24_HOURS", 1, ["LAST_24_HOURS", "LAST_7_DAYS"]],
    ["a 400-day-old instant matches OLDER_THAN_7_DAYS only", 400 * DAY, ["OLDER_THAN_7_DAYS"]],
  ] as const)("%s", (_name, age, expected) => {
    expect(matchedRanges(isoAtAge(age), NOW), isoAtAge(age)).toEqual(expected);
  });

  it("the boundaries hold through an offset spelling of the same instant", () => {
    const text = formatInstant(NOW - DAY, 330, "colon", true, 3, "");
    expect(text.endsWith("+05:30")).toBe(true);
    expect(matchedRanges(text, NOW)).toEqual(["LAST_24_HOURS", "LAST_7_DAYS"]);
    expect(matchedRanges(formatInstant(NOW - DAY - 1, -330, "compact", true, 3, ""), NOW)).toEqual(["LAST_7_DAYS"]);
  });

  it.each([
    ["null", null],
    ["undefined", undefined],
    ["empty", ""],
    ["whitespace only", "  "],
    ["no zone designator", "2026-11-29T11:00:00"],
    ["garbage", "yesterday"],
    ["calendar-invalid", "2026-02-30T11:00:00Z"],
  ] as const)("a %s first-observed value matches NOT_RECORDED only", (_name, value) => {
    expect(matchedRanges(value, NOW), String(value)).toEqual(["NOT_RECORDED"]);
  });

  it("a non-finite now matches no dated range for a parsable instant, and no range at all (NOT_RECORDED needs null)", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(matchedRanges(isoAtAge(1000), bad), `now=${bad}`).toEqual([]);
      expect(matchedRanges(isoAtAge(10 * DAY), bad), `now=${bad}`).toEqual([]);
      expect(matchedRanges(null, bad), `now=${bad} null`).toEqual(["NOT_RECORDED"]);
    }
  });

  // Z-30 (defect, fixed): a first_observed_at ahead of the clock (skew; age below zero) is read as age zero for the
  // choice only, so it stays filterable under the two recent ranges and never lands in "Older" or "Not recorded".
  it("future_first_observed_is_read_as_age_zero", () => {
    for (const ahead of [1, 1000, MS_HOUR, DAY, 30 * DAY]) {
      expect(matchedRanges(isoAtAge(-ahead), NOW), `ahead ${ahead} ms`).toEqual(["LAST_24_HOURS", "LAST_7_DAYS"]);
    }
    const future = { first_observed_at: isoAtAge(-MS_HOUR) };
    for (const range of RANGES) {
      const expected = range === "LAST_24_HOURS" || range === "LAST_7_DAYS";
      expect(matchesViolationFilters(makeFinding(future), new Map(), { firstObserved: range }, NOW), range).toBe(expected);
    }
    expect(matchesViolationFilters(makeFinding(future), new Map(), {}, NOW)).toBe(true);
  });

  it("partition property over 3000 seeded instants and nows: exactly one dated bucket, containment, NOT_RECORDED disjoint", () => {
    const seed = 777001;
    const rng = mulberry32(seed);
    const buckets = { recent: 0, week: 0, older: 0, future: 0, unparsable: 0 };
    for (let n = 0; n < 3000; n += 1) {
      const now = NOW + int(rng, -400, 400) * DAY + int(rng, 0, DAY - 1);
      const kind = rng();
      let text: string | null;
      let age: number | null;
      if (kind < 0.1) {
        text = pick(rng, [null, "", "garbage", "2026-13-01T00:00:00Z", "2026-11-28T00:00:00"]);
        age = null;
      } else {
        const anchor = pick(rng, [0, DAY, WEEK]);
        const delta = chance(rng, 0.5) ? int(rng, -3, 3) : chance(rng, 0.5) ? int(rng, -2 * DAY, 2 * DAY) : int(rng, -3 * WEEK, 6 * WEEK);
        age = anchor + delta;
        text = formatInstant(now - age, pick(rng, [0, 60, -330, 1439]), pick(rng, ["Z", "colon", "compact"] as const), true, pick(rng, [0, 1, 3, 6]), "7654321");
        // fraction digits below 3 would change the instant; recompute the age from the string through the reference.
        age = now - (referenceParse(text) as number);
      }
      const r24 = matchesFirstObserved(text, "LAST_24_HOURS", now);
      const r7 = matchesFirstObserved(text, "LAST_7_DAYS", now);
      const rOld = matchesFirstObserved(text, "OLDER_THAN_7_DAYS", now);
      const rNone = matchesFirstObserved(text, "NOT_RECORDED", now);
      const detail = () => `text=${JSON.stringify(text)} now=${now} age=${age} -> 24h=${r24} 7d=${r7} older=${rOld} none=${rNone}`;
      if (age === null) {
        check(!r24 && !r7 && !rOld && rNone, seed, detail);
        buckets.unparsable += 1;
        continue;
      }
      check(!rNone, seed, detail);
      if (age < 0) buckets.future += 1; // read as age zero: it lands in the recent bucket below
      if (r24) check(r7, seed, detail);
      const exactlyOne = [r24, r7 && !r24, rOld].filter(Boolean).length === 1;
      check(exactlyOne, seed, detail);
      const readAge = Math.max(0, age);
      check(r24 === (readAge <= DAY) && r7 === (readAge <= WEEK) && rOld === (readAge > WEEK), seed, detail);
      if (r24) buckets.recent += 1; else if (r7) buckets.week += 1; else buckets.older += 1;
    }
    expect(buckets.recent).toBeGreaterThan(300);
    expect(buckets.week).toBeGreaterThan(300);
    expect(buckets.older).toBeGreaterThan(300);
    expect(buckets.future).toBeGreaterThan(100);
    expect(buckets.unparsable).toBeGreaterThan(200);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 3. matchesViolationFilters against a per-filter reference
// ---------------------------------------------------------------------------------------------------------------------
function makeFinding(over: Record<string, unknown> = {}): SummaryFinding {
  return {
    policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: "uid-1", inline_parent_path: [], rule_id: "rule-1", rule_number: 1,
    rule_name: "RULE-ALFA", target_device_ids: ["FW-TANGO-04"], outcome: "VIOLATION", reason: null, highest_severity: "HIGH", flags: [],
    covering_rule_id: null, undecided_parts: [], violated_pairs: [],
    first_observed_at: "2026-11-28T12:00:00Z", first_observed_any_version: null, last_observed_at: null,
    run_id: "run-1", version_id: "v-active", version_number: 4, content_sha256: "d".repeat(64), on_active_version: true,
    policy_staleness: "CURRENT", snapshot_age_seconds: 3600, ...over,
  } as unknown as SummaryFinding;
}

const ZONES = ["z1", "z2", "z3", "z4"] as const;
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
const DEVICES = ["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02", "CLS-ROMEO-01", "FW-ECHO-09"] as const;
const FLAGS = ["BECAME_UNDECIDED", "COVERED_BY_EARLIER_RULE", "CONDITIONAL_RULE", "OUTSIDE_HEADLINE"] as const;
const REASONS = [null, "", "UNKNOWN", "NAT_UNRESOLVED", "SERVICE_GROUP_BROKEN", "IPv6 not evaluated", "unresolved object"] as const;
const SOURCES = ["pol-1", "pol-2", "pol-3", "src-9", ""] as const;
const RUN_IDS = ["run-1", "run-2", "run-3", "run-4", "run-missing", ""] as const;
const STALENESS = ["CURRENT", "STALE", "CURRENT", "STALE", "PARTIAL", "current", " CURRENT", "", null, undefined] as const;
const INSTANT_SHAPES = ["recent", "day", "dayPlus", "week", "weekPlus", "old", "future", "null", "empty", "garbage", "noZone", "invalidDate", "undefined"] as const;

function firstObservedFor(shape: (typeof INSTANT_SHAPES)[number], rng: Rng): string | null | undefined {
  switch (shape) {
    case "recent": return isoAtAge(int(rng, 0, DAY - 1));
    case "day": return isoAtAge(DAY);
    case "dayPlus": return isoAtAge(DAY + int(rng, 1, DAY));
    case "week": return isoAtAge(WEEK);
    case "weekPlus": return isoAtAge(WEEK + int(rng, 1, 60 * DAY));
    case "old": return isoAtAge(int(rng, 8 * DAY, 900 * DAY));
    case "future": return isoAtAge(-int(rng, 1, 10 * DAY));
    case "null": return null;
    case "empty": return "";
    case "garbage": return pick(rng, ["yesterday", "1796126400", "2026-11-29"]);
    case "noZone": return "2026-11-28T12:00:00";
    case "invalidDate": return pick(rng, ["2026-02-30T00:00:00Z", "2026-11-28T24:00:00Z", "2026-11-28T12:00:60Z"]);
    case "undefined": return undefined;
  }
}

interface GeneratedFinding {
  readonly finding: SummaryFinding;
  readonly shape: (typeof INSTANT_SHAPES)[number];
}

function generateFinding(rng: Rng): GeneratedFinding {
  const pairs = Array.from({ length: int(rng, 0, 3) }, () => ({
    source_zone_id: chance(rng, 0.08) ? null : pick(rng, ZONES),
    destination_zone_id: chance(rng, 0.08) ? null : pick(rng, ZONES),
    source_name: "ZONE-ALFA", destination_name: "ZONE-BRAVO", statement: "DENY_ALL",
    severity: chance(rng, 0.1) ? null : pick(rng, SEVERITIES), not_allowed_services: [],
  }));
  const devices = Array.from({ length: int(rng, 0, 3) }, () => (chance(rng, 0.05) ? "" : pick(rng, DEVICES)));
  const flags = Array.from({ length: int(rng, 0, 3) }, () => pick(rng, FLAGS));
  const shape = pick(rng, INSTANT_SHAPES);
  const staleness = pick(rng, STALENESS);
  const over: Record<string, unknown> = {
    policy_source_id: pick(rng, SOURCES),
    target_device_ids: devices,
    flags,
    reason: pick(rng, REASONS),
    highest_severity: chance(rng, 0.15) ? null : pick(rng, SEVERITIES),
    violated_pairs: pairs,
    first_observed_at: firstObservedFor(shape, rng),
    run_id: pick(rng, RUN_IDS),
  };
  if (staleness === undefined) {
    over.policy_staleness = undefined;
  } else {
    over.policy_staleness = staleness;
  }
  return { finding: makeFinding(over), shape };
}

const VENDOR_BY_RUN: ReadonlyMap<string, string> = new Map([["run-1", "CP"], ["run-2", "PAN"], ["run-3", "CP"]]);

function randomFilters(rng: Rng): ViolationFilters {
  const f: Record<string, unknown> = {};
  const on = () => chance(rng, 0.35);
  if (on()) f.sourceZoneId = pick(rng, [...ZONES, "z9", ALL_ZONES_FILTER, ""]);
  if (on()) f.destinationZoneId = pick(rng, [...ZONES, "z9", ALL_ZONES_FILTER, ""]);
  if (on()) f.severity = pick(rng, [...SEVERITIES, "NONE", ""]);
  if (on()) f.vendor = pick(rng, ["CP", "PAN", "FORTI", UNKNOWN_VENDOR_VALUE, ""]);
  if (on()) f.policySourceId = pick(rng, [...SOURCES, "pol-7"]);
  if (on()) f.deviceId = pick(rng, [...DEVICES, "FW-NONE-00", ""]);
  if (on()) f.flag = pick(rng, [...FLAGS, "NO_SUCH_FLAG", ""]);
  if (on()) f.reason = pick(rng, [...(REASONS.filter((r) => r !== null) as string[]), NO_REASON_VALUE, "ABSENT_REASON", ""]);
  if (on()) f.firstObserved = pick(rng, [...RANGES, ""]);
  if (on()) f.lifecycle = pick(rng, ["open", "undecided", ""]);
  if (on()) f.staleness = pick(rng, ["CURRENT", "STALE", "UNKNOWN", ""]);
  return f as ViolationFilters;
}

/** One reference function per filter, written from the contract 7.1 wording and the JSDoc of `matchesViolationFilters`. */
const REFERENCE = {
  zones(f: SummaryFinding, flt: ViolationFilters): boolean {
    const src = flt.sourceZoneId && flt.sourceZoneId !== "ALL" ? flt.sourceZoneId : null;
    const dst = flt.destinationZoneId && flt.destinationZoneId !== "ALL" ? flt.destinationZoneId : null;
    if (src === null && dst === null) return true;
    for (const p of f.violated_pairs) {
      if ((src === null || p.source_zone_id === src) && (dst === null || p.destination_zone_id === dst)) return true;
    }
    return false;
  },
  severity(f: SummaryFinding, flt: ViolationFilters): boolean {
    if (!flt.severity) return true;
    if (f.highest_severity === flt.severity) return true;
    return f.violated_pairs.some((p) => p.severity === flt.severity);
  },
  vendor(f: SummaryFinding, flt: ViolationFilters, vendors: ReadonlyMap<string, string>): boolean {
    if (!flt.vendor) return true;
    const joined = f.run_id === "" ? undefined : vendors.get(f.run_id);
    if (flt.vendor === UNKNOWN_VENDOR_VALUE) return joined === undefined;
    return joined === flt.vendor;
  },
  policySource(f: SummaryFinding, flt: ViolationFilters): boolean {
    return !flt.policySourceId || f.policy_source_id === flt.policySourceId;
  },
  device(f: SummaryFinding, flt: ViolationFilters): boolean {
    return !flt.deviceId || f.target_device_ids.some((d) => d === flt.deviceId);
  },
  flag(f: SummaryFinding, flt: ViolationFilters): boolean {
    return !flt.flag || f.flags.some((x) => x === flt.flag);
  },
  reason(f: SummaryFinding, flt: ViolationFilters): boolean {
    if (!flt.reason) return true;
    const hasReason = f.reason !== null && f.reason !== "";
    if (flt.reason === "__NO_REASON__") return !hasReason;
    return f.reason === flt.reason;
  },
  firstObserved(f: SummaryFinding, flt: ViolationFilters, now: number): boolean {
    if (!flt.firstObserved) return true;
    const ms = referenceParse(f.first_observed_at);
    // referenceParse accepts years 0..99 that production refuses; the generator never emits them.
    if (flt.firstObserved === "NOT_RECORDED") return ms === null;
    if (ms === null || Number.isNaN(now) || !Number.isFinite(now)) return false;
    const age = now - ms;
    const readAge = Math.max(0, age);
    if (flt.firstObserved === "LAST_24_HOURS") return readAge <= 24 * MS_HOUR;
    if (flt.firstObserved === "LAST_7_DAYS") return readAge <= 7 * 24 * MS_HOUR;
    return readAge > 7 * 24 * MS_HOUR;
  },
  state(f: SummaryFinding, flt: ViolationFilters): boolean {
    if (!flt.lifecycle) return true;
    const undecided = f.flags.some((x) => x === "BECAME_UNDECIDED");
    return flt.lifecycle === "undecided" ? undecided : !undecided;
  },
  staleness(f: SummaryFinding, flt: ViolationFilters): boolean {
    if (!flt.staleness) return true;
    const raw = f.policy_staleness as string | null | undefined;
    const normalised = raw === "CURRENT" || raw === "STALE" ? raw : "UNKNOWN";
    return normalised === flt.staleness;
  },
};

function referenceMatches(f: SummaryFinding, flt: ViolationFilters, vendors: ReadonlyMap<string, string>, now: number): boolean {
  return REFERENCE.zones(f, flt) && REFERENCE.severity(f, flt) && REFERENCE.vendor(f, flt, vendors) && REFERENCE.policySource(f, flt)
    && REFERENCE.device(f, flt) && REFERENCE.flag(f, flt) && REFERENCE.reason(f, flt) && REFERENCE.firstObserved(f, flt, now)
    && REFERENCE.state(f, flt) && REFERENCE.staleness(f, flt);
}

const FILTER_KEYS = ["sourceZoneId", "destinationZoneId", "severity", "vendor", "policySourceId", "deviceId", "flag", "reason", "firstObserved", "lifecycle", "staleness"] as const;

describe("matchesViolationFilters against the per-filter reference", () => {
  const seed = 31415926;
  const rng = mulberry32(seed);
  const generated = Array.from({ length: 300 }, () => generateFinding(rng));
  const findings = generated.map((g) => g.finding);
  const combos = Array.from({ length: 1500 }, () => randomFilters(rng));

  it("1500 seeded filter combinations over 300 seeded findings equal the reference, with non-vacuity floors", () => {
    let kept = 0;
    let dropped = 0;
    const perFilter = new Map<string, { kept: number; dropped: number }>();
    for (const key of FILTER_KEYS) perFilter.set(key, { kept: 0, dropped: 0 });
    for (const flt of combos) {
      for (const f of findings) {
        const got = matchesViolationFilters(f, VENDOR_BY_RUN, flt, NOW);
        const want = referenceMatches(f, flt, VENDOR_BY_RUN, NOW);
        check(got === want, seed, () => `production=${got} reference=${want} filters=${JSON.stringify(flt)} finding=${JSON.stringify(f)}`);
        if (got) kept += 1; else dropped += 1;
        for (const key of FILTER_KEYS) {
          if (flt[key]) {
            const bucket = perFilter.get(key)!;
            if (got) bucket.kept += 1; else bucket.dropped += 1;
          }
        }
      }
    }
    expect(kept).toBeGreaterThan(20_000);
    expect(dropped).toBeGreaterThan(50_000);
    for (const key of FILTER_KEYS) {
      const bucket = perFilter.get(key)!;
      expect(bucket.kept, `${key} kept`).toBeGreaterThan(300);
      expect(bucket.dropped, `${key} dropped`).toBeGreaterThan(300);
    }
  });

  it("each filter alone equals its own reference function (isolates which filter is wrong)", () => {
    const rng2 = mulberry32(99);
    for (let n = 0; n < 600; n += 1) {
      const full = randomFilters(rng2);
      for (const key of FILTER_KEYS) {
        if (!full[key]) continue;
        const flt = { [key]: full[key] } as ViolationFilters;
        for (const f of findings) {
          const got = matchesViolationFilters(f, VENDOR_BY_RUN, flt, NOW);
          const want = referenceMatches(f, flt, VENDOR_BY_RUN, NOW);
          check(got === want, 99, () => `production=${got} reference=${want} filter=${JSON.stringify(flt)} finding=${JSON.stringify(f)}`);
        }
      }
    }
  });

  it("the generator covers every field shape (non-vacuity)", () => {
    const count = (pred: (f: SummaryFinding) => boolean) => findings.filter(pred).length;
    for (const shape of INSTANT_SHAPES) {
      expect(generated.filter((g) => g.shape === shape).length, `first observed ${shape}`).toBeGreaterThan(8);
    }
    expect(count((f) => f.violated_pairs.length === 0)).toBeGreaterThan(30);
    expect(count((f) => f.violated_pairs.length === 3)).toBeGreaterThan(30);
    expect(count((f) => f.violated_pairs.some((p) => p.source_zone_id === null))).toBeGreaterThan(5);
    expect(count((f) => f.target_device_ids.length === 0)).toBeGreaterThan(30);
    expect(count((f) => f.target_device_ids.length === 3)).toBeGreaterThan(30);
    expect(count((f) => f.flags.includes("BECAME_UNDECIDED"))).toBeGreaterThan(40);
    expect(count((f) => !f.flags.includes("BECAME_UNDECIDED"))).toBeGreaterThan(40);
    expect(count((f) => f.reason === null)).toBeGreaterThan(20);
    expect(count((f) => f.reason === "")).toBeGreaterThan(20);
    expect(count((f) => f.reason === "NAT_UNRESOLVED")).toBeGreaterThan(20);
    expect(count((f) => f.reason === "IPv6 not evaluated")).toBeGreaterThan(20);
    expect(count((f) => f.policy_staleness === "CURRENT")).toBeGreaterThan(30);
    expect(count((f) => f.policy_staleness === "STALE")).toBeGreaterThan(30);
    expect(count((f) => f.policy_staleness === "PARTIAL")).toBeGreaterThan(5);
    expect(count((f) => f.policy_staleness === null)).toBeGreaterThan(5);
    expect(count((f) => f.policy_staleness === undefined)).toBeGreaterThan(5);
    expect(count((f) => f.run_id === "")).toBeGreaterThan(20);
    expect(count((f) => f.run_id !== "" && VENDOR_BY_RUN.has(f.run_id))).toBeGreaterThan(80);
    expect(count((f) => f.run_id !== "" && !VENDOR_BY_RUN.has(f.run_id))).toBeGreaterThan(40);
    expect(count((f) => f.highest_severity === null)).toBeGreaterThan(20);
  });

  it("no filters returns every finding, however the empty state is spelled", () => {
    const empties: ViolationFilters[] = [
      {},
      { sourceZoneId: "", destinationZoneId: "", severity: "", vendor: "", policySourceId: "", deviceId: "", flag: "", reason: "", firstObserved: "", lifecycle: "", staleness: "" },
      { sourceZoneId: ALL_ZONES_FILTER, destinationZoneId: ALL_ZONES_FILTER },
    ];
    for (const flt of empties) {
      for (const f of findings) {
        check(matchesViolationFilters(f, VENDOR_BY_RUN, flt, NOW), seed, () => `dropped by empty filters ${JSON.stringify(flt)}: ${JSON.stringify(f)}`);
      }
    }
    // Including a finding that carries nothing at all, and one that is UNKNOWN in every respect.
    const bare = makeFinding({ violated_pairs: [], target_device_ids: [], flags: [], reason: null, highest_severity: null, first_observed_at: null, run_id: "", policy_staleness: null, policy_source_id: "" });
    expect(matchesViolationFilters(bare, VENDOR_BY_RUN, {}, NOW)).toBe(true);
    expect(matchesViolationFilters(bare, VENDOR_BY_RUN, {}, Number.NaN)).toBe(true);
  });

  it("adding one more filter never adds a finding (subset property)", () => {
    const subsetRng = mulberry32(2718);
    for (const flt of combos.slice(0, 600)) {
      const active = FILTER_KEYS.filter((k) => flt[k]);
      if (active.length === 0) continue;
      const dropKey = active[Math.floor(subsetRng() * active.length)];
      const reduced = { ...flt, [dropKey]: "" } as ViolationFilters;
      for (const f of findings) {
        const full = matchesViolationFilters(f, VENDOR_BY_RUN, flt, NOW);
        const less = matchesViolationFilters(f, VENDOR_BY_RUN, reduced, NOW);
        check(!full || less, seed, () => `kept by ${JSON.stringify(flt)} but dropped without ${dropKey}: ${JSON.stringify(f)}`);
      }
    }
  });

  it("a source-zone and a destination-zone filter are satisfied by the SAME violated pair, never by two different pairs", () => {
    const pair = (s: string | null, d: string | null, severity = "HIGH") => ({
      source_zone_id: s, destination_zone_id: d, source_name: "ZONE-ALFA", destination_name: "ZONE-BRAVO", statement: "DENY_ALL", severity, not_allowed_services: [],
    });
    const f = makeFinding({ violated_pairs: [pair("zA", "zB"), pair("zC", "zD")] });
    const m = (flt: ViolationFilters) => matchesViolationFilters(f, VENDOR_BY_RUN, flt, NOW);
    expect(m({ sourceZoneId: "zA", destinationZoneId: "zD" })).toBe(false);
    expect(m({ sourceZoneId: "zC", destinationZoneId: "zB" })).toBe(false);
    expect(m({ sourceZoneId: "zA", destinationZoneId: "zB" })).toBe(true);
    expect(m({ sourceZoneId: "zC", destinationZoneId: "zD" })).toBe(true);
    expect(m({ sourceZoneId: "zA" })).toBe(true);
    expect(m({ destinationZoneId: "zD" })).toBe(true);
    expect(m({ sourceZoneId: "zA", destinationZoneId: ALL_ZONES_FILTER })).toBe(true);
    expect(m({ sourceZoneId: ALL_ZONES_FILTER, destinationZoneId: "zB" })).toBe(true);
    expect(m({ sourceZoneId: "zD", destinationZoneId: "zA" })).toBe(false);
    expect(m({ sourceZoneId: "zX" })).toBe(false);
    // A pair with an unreadable (null) zone id is never matched by a concrete zone; the finding without pairs never matches a zone filter.
    const withNull = makeFinding({ violated_pairs: [pair(null, "zB")] });
    expect(matchesViolationFilters(withNull, VENDOR_BY_RUN, { sourceZoneId: "zA" }, NOW)).toBe(false);
    expect(matchesViolationFilters(withNull, VENDOR_BY_RUN, { destinationZoneId: "zB" }, NOW)).toBe(true);
    expect(matchesViolationFilters(makeFinding({ violated_pairs: [] }), VENDOR_BY_RUN, { sourceZoneId: "zA" }, NOW)).toBe(false);
  });

  it("the severity filter keeps the finding's highest severity or any of its pair severities, and nothing else", () => {
    const pair = (severity: string | null) => ({
      source_zone_id: "z1", destination_zone_id: "z2", source_name: "ZONE-ALFA", destination_name: "ZONE-BRAVO", statement: "DENY_ALL", severity, not_allowed_services: [],
    });
    const f = makeFinding({ highest_severity: "HIGH", violated_pairs: [pair("LOW"), pair(null)] });
    const m = (severity: string, over: Record<string, unknown> = {}) => matchesViolationFilters(over ? makeFinding({ highest_severity: "HIGH", violated_pairs: [pair("LOW"), pair(null)], ...over }) : f, VENDOR_BY_RUN, { severity }, NOW);
    expect(m("HIGH")).toBe(true);
    expect(m("LOW")).toBe(true);
    expect(m("CRITICAL")).toBe(false);
    expect(m("MEDIUM")).toBe(false);
    expect(m("HIGH", { highest_severity: null })).toBe(false);
    expect(m("LOW", { highest_severity: null })).toBe(true);
    expect(m("HIGH", { violated_pairs: [] })).toBe(true);
    expect(m("LOW", { violated_pairs: [] })).toBe(false);
    expect(m("HIGH", { highest_severity: null, violated_pairs: [] })).toBe(false);
  });

  it("an unreadable staleness never normalises to CURRENT and is never kept by the CURRENT filter (ZM-35)", () => {
    for (const raw of [null, undefined, "", "PARTIAL", "current", " CURRENT", "CURRENT ", "Stale", "UNKNOWN", "FRESH", "OK", "0"]) {
      expect(normalizePolicyStaleness(raw as string | null | undefined), JSON.stringify(raw)).toBe("UNKNOWN");
      const f = makeFinding({ policy_staleness: raw });
      expect(matchesViolationFilters(f, VENDOR_BY_RUN, { staleness: "CURRENT" }, NOW), `CURRENT keeps ${JSON.stringify(raw)}`).toBe(false);
      expect(matchesViolationFilters(f, VENDOR_BY_RUN, { staleness: "STALE" }, NOW), `STALE keeps ${JSON.stringify(raw)}`).toBe(false);
      expect(matchesViolationFilters(f, VENDOR_BY_RUN, { staleness: "UNKNOWN" }, NOW), `UNKNOWN drops ${JSON.stringify(raw)}`).toBe(true);
    }
    expect(normalizePolicyStaleness("CURRENT")).toBe("CURRENT");
    expect(normalizePolicyStaleness("STALE")).toBe("STALE");
    // Exactly one staleness choice keeps each finding.
    for (const f of findings) {
      const kept = (["CURRENT", "STALE", "UNKNOWN"] as const).filter((s) => matchesViolationFilters(f, VENDOR_BY_RUN, { staleness: s }, NOW));
      check(kept.length === 1, seed, () => `staleness kept by ${kept.join(",")}: ${JSON.stringify(f)}`);
    }
  });

  it("an UNKNOWN or STALE finding stays visible under every first-observed choice except the one its date excludes (ZM-34, ZM-35)", () => {
    // A finding with a null date is never hidden by a dated range by accident: it is in NOT_RECORDED, and "Any" keeps it.
    const f = makeFinding({ outcome: "UNKNOWN", first_observed_at: null, policy_staleness: "STALE", flags: ["BECAME_UNDECIDED"] });
    expect(matchesViolationFilters(f, VENDOR_BY_RUN, { firstObserved: "NOT_RECORDED" }, NOW)).toBe(true);
    expect(matchesViolationFilters(f, VENDOR_BY_RUN, { firstObserved: "" }, NOW)).toBe(true);
    expect(matchesViolationFilters(f, VENDOR_BY_RUN, { staleness: "STALE", lifecycle: "undecided", flag: "BECAME_UNDECIDED" }, NOW)).toBe(true);
    for (const range of ["LAST_24_HOURS", "LAST_7_DAYS", "OLDER_THAN_7_DAYS"] as const) {
      expect(matchesViolationFilters(f, VENDOR_BY_RUN, { firstObserved: range }, NOW), range).toBe(false);
    }
  });

  it("the state filter 'undecided' keeps exactly the findings carrying BECAME_UNDECIDED and 'open' exactly the rest", () => {
    let undecided = 0;
    let open = 0;
    for (const f of findings) {
      const carries = f.flags.includes("BECAME_UNDECIDED");
      const u = matchesViolationFilters(f, VENDOR_BY_RUN, { lifecycle: "undecided" }, NOW);
      const o = matchesViolationFilters(f, VENDOR_BY_RUN, { lifecycle: "open" }, NOW);
      check(u === carries && o === !carries, seed, () => `carries=${carries} undecided=${u} open=${o}: ${JSON.stringify(f)}`);
      if (carries) undecided += 1; else open += 1;
    }
    expect(undecided).toBeGreaterThan(40);
    expect(open).toBeGreaterThan(40);
    // OBSERVED: the tab offers only "open" and "undecided"; "resolved" (contract 7.1 state list) lives in the separate
    // resolved-by-version-change list, and any other non-empty word behaves as "open".
    expect(matchesViolationFilters(makeFinding(), VENDOR_BY_RUN, { lifecycle: "resolved" }, NOW)).toBe(true);
    expect(matchesViolationFilters(makeFinding({ flags: ["BECAME_UNDECIDED"] }), VENDOR_BY_RUN, { lifecycle: "resolved" }, NOW)).toBe(false);
  });

  it("the vendor filter: unknown keeps exactly the findings with no joinable vendor, a named vendor exactly its joined findings", () => {
    for (const f of findings) {
      const joined = f.run_id !== "" ? VENDOR_BY_RUN.get(f.run_id) : undefined;
      const unknownKept = matchesViolationFilters(f, VENDOR_BY_RUN, { vendor: UNKNOWN_VENDOR_VALUE }, NOW);
      check(unknownKept === (joined === undefined), seed, () => `joined=${joined} unknownKept=${unknownKept}: ${JSON.stringify(f)}`);
      for (const v of ["CP", "PAN", "FORTI"]) {
        const kept = matchesViolationFilters(f, VENDOR_BY_RUN, { vendor: v }, NOW);
        check(kept === (joined === v), seed, () => `vendor=${v} joined=${joined} kept=${kept}: ${JSON.stringify(f)}`);
      }
    }
    // An empty vendor map: every finding is vendor UNKNOWN and no named vendor keeps any.
    for (const f of findings) {
      expect(matchesViolationFilters(f, new Map(), { vendor: UNKNOWN_VENDOR_VALUE }, NOW)).toBe(true);
      expect(matchesViolationFilters(f, new Map(), { vendor: "CP" }, NOW)).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 4. Option builders agree with the data and with the predicate
// ---------------------------------------------------------------------------------------------------------------------
const VENDOR_NAMES = ["CP", "PAN", "FORTI", "ASA", "cp", "Pan "] as const;

function makePolicy(index: number, rng: Rng): SummaryPolicy {
  const sourceId = `src-${int(rng, 1, 5)}`;
  const vendor = chance(rng, 0.1) ? "" : pick(rng, VENDOR_NAMES);
  const run = { run_id: `run-${index + 1}`, state: "COMPLETE" };
  return {
    policy_id: `pol-${index + 1}`, policy_name: `POLICY-${index + 1}`, vendor, source_id: chance(rng, 0.1) ? null : sourceId,
    source_name: chance(rng, 0.2) ? null : `FW-NAME-${sourceId}`, container_id: null, container_name: null, collected_at: null,
    rule_count: 1, staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 1, snapshot_age_known: true }, coverage: "COMPLETE",
    coverage_items: [], collection_failures: 0, has_complete_run: true,
    latest_complete_run: chance(rng, 0.1) ? null : run, latest_run: run,
  } as unknown as SummaryPolicy;
}

function generateSet(rng: Rng): { policies: SummaryPolicy[]; findings: SummaryFinding[] } {
  const policies = Array.from({ length: int(rng, 0, 6) }, (_, i) => makePolicy(i, rng));
  const findings = Array.from({ length: int(rng, 0, 15) }, () => {
    const f = generateFinding(rng).finding;
    const fresh = {
      ...f,
      run_id: chance(rng, 0.15) ? "" : `run-${int(rng, 1, 8)}`,
      policy_source_id: chance(rng, 0.1) ? "" : pick(rng, ["pol-1", "pol-2", "pol-3", "pol-7", "src-1", "src-2", "src-9"]),
    };
    return fresh as SummaryFinding;
  });
  return { policies, findings };
}

const values = (options: readonly { value: string }[]): string[] => options.map((o) => o.value);
const sameSet = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && new Set(a).size === a.length && b.every((x) => a.includes(x));

describe("option builders agree with the data and with the predicate", () => {
  it("200 seeded sets: vendor, policy source, device and reason options hold exactly the data values", () => {
    const seed = 5150;
    const rng = mulberry32(seed);
    let withUnknownVendor = 0;
    let withoutUnknownVendor = 0;
    let nonEmptySets = 0;
    for (let n = 0; n < 200; n += 1) {
      const { policies, findings } = generateSet(rng);
      const detail = () => `policies=${JSON.stringify(policies.map((p) => [p.policy_id, p.vendor, p.source_id, p.source_name, p.latest_complete_run?.run_id ?? null]))} findings=${findings.length}`;
      if (findings.length > 0 && policies.length > 0) nonEmptySets += 1;

      // Reference joined vendor, written separately from buildPolicyVendorByRunId.
      const joinedVendor = (f: SummaryFinding): string | undefined => {
        if (f.run_id === "") return undefined;
        const hit = policies.find((p) => p.latest_complete_run !== null && p.latest_complete_run.run_id === f.run_id && p.vendor !== "");
        return hit?.vendor;
      };

      // Vendor options.
      const vendorOptions = buildVendorOptions(policies, findings);
      const wantVendors = [...new Set(policies.map((p) => p.vendor).filter((v) => v !== ""))];
      const gotVendors = values(vendorOptions).filter((v) => v !== UNKNOWN_VENDOR_VALUE);
      check(sameSet(gotVendors, wantVendors), seed, () => `vendor options ${JSON.stringify(gotVendors)} vs data ${JSON.stringify(wantVendors)} ${detail()}`);
      const unknownFindings = findings.filter((f) => joinedVendor(f) === undefined);
      const hasUnknownOption = vendorOptions.some((o) => o.value === UNKNOWN_VENDOR_VALUE);
      check(hasUnknownOption === (unknownFindings.length > 0), seed, () => `Vendor unknown option=${hasUnknownOption} but ${unknownFindings.length} findings have no joinable vendor ${detail()}`);
      check(vendorOptions.filter((o) => o.value === UNKNOWN_VENDOR_VALUE).length <= 1, seed, () => `duplicate Vendor unknown ${detail()}`);
      if (hasUnknownOption) {
        check(vendorOptions[vendorOptions.length - 1].value === UNKNOWN_VENDOR_VALUE && vendorOptions[vendorOptions.length - 1].label === "Vendor unknown", seed, () => `Vendor unknown not last or mislabelled ${detail()}`);
        withUnknownVendor += 1;
      } else withoutUnknownVendor += 1;
      // The builder and the predicate agree: the UNKNOWN_VENDOR_VALUE filter keeps exactly the findings that earn the option,
      // and every finding is kept by exactly one vendor option.
      const map = buildPolicyVendorByRunId(policies);
      const keptUnknown = findings.filter((f) => matchesViolationFilters(f, map, { vendor: UNKNOWN_VENDOR_VALUE }, NOW));
      check(keptUnknown.length === unknownFindings.length && keptUnknown.every((f) => unknownFindings.includes(f)), seed, () => `UNKNOWN filter keeps ${keptUnknown.length}, joinability says ${unknownFindings.length} ${detail()}`);
      for (const f of findings) {
        const keptBy = values(vendorOptions).filter((v) => matchesViolationFilters(f, map, { vendor: v }, NOW));
        check(keptBy.length === 1, seed, () => `finding kept by ${keptBy.length} vendor options (${keptBy.join(",")}) run_id=${JSON.stringify(f.run_id)} ${detail()}`);
        const joined = joinedVendor(f);
        check(joined === undefined ? keptBy[0] === UNKNOWN_VENDOR_VALUE : keptBy[0] === joined, seed, () => `finding with joined vendor ${joined} kept by ${keptBy[0]} ${detail()}`);
      }
      // Without findings there is never a "Vendor unknown" option.
      check(!values(buildVendorOptions(policies)).includes(UNKNOWN_VENDOR_VALUE) && !values(buildVendorOptions(policies, [])).includes(UNKNOWN_VENDOR_VALUE), seed, () => `Vendor unknown with no findings ${detail()}`);

      // Policy source options.
      const sourceOptions = buildPolicySourceOptions(findings, policies);
      const wantSources = [...new Set(findings.map((f) => f.policy_source_id).filter((s) => s !== ""))];
      check(sameSet(values(sourceOptions), wantSources), seed, () => `source options ${JSON.stringify(values(sourceOptions))} vs data ${JSON.stringify(wantSources)} ${detail()}`);
      for (const o of sourceOptions) {
        const names = policies.filter((p) => (p.policy_id === o.value || p.source_id === o.value) && p.source_name).map((p) => p.source_name as string);
        check(o.label !== "" && (o.label === o.value || names.includes(o.label)), seed, () => `source label ${JSON.stringify(o.label)} for ${o.value} is neither the id nor a name of a matching policy ${detail()}`);
        if (names.length === 0) check(o.label === o.value, seed, () => `no source name known for ${o.value} but label=${o.label} ${detail()}`);
        if (policies.some((p) => p.policy_id === o.value && p.source_name)) {
          check(o.label === policies.find((p) => p.policy_id === o.value && p.source_name)!.source_name, seed, () => `policy_id match must label first ${detail()}`);
        }
        const keptBy = findings.filter((f) => matchesViolationFilters(f, map, { policySourceId: o.value }, NOW));
        check(keptBy.length > 0 && keptBy.every((f) => f.policy_source_id === o.value), seed, () => `source option ${o.value} keeps ${keptBy.length} ${detail()}`);
      }
      for (let i = 1; i < sourceOptions.length; i += 1) {
        check(sourceOptions[i - 1].label.localeCompare(sourceOptions[i].label) <= 0, seed, () => `source options not sorted by label ${JSON.stringify(sourceOptions)}`);
      }

      // Device options.
      const deviceOptions = buildDeviceOptions(findings);
      const wantDevices = [...new Set(findings.flatMap((f) => [...f.target_device_ids]).filter((d) => d !== ""))];
      check(sameSet(values(deviceOptions), wantDevices), seed, () => `device options ${JSON.stringify(values(deviceOptions))} vs data ${JSON.stringify(wantDevices)}`);
      for (const o of deviceOptions) {
        check(o.label === o.value && o.value !== "", seed, () => `device option ${JSON.stringify(o)}`);
        const keptBy = findings.filter((f) => matchesViolationFilters(f, map, { deviceId: o.value }, NOW));
        check(keptBy.length === findings.filter((f) => f.target_device_ids.includes(o.value)).length && keptBy.length > 0, seed, () => `device option ${o.value} keeps ${keptBy.length}`);
      }
      for (let i = 1; i < deviceOptions.length; i += 1) {
        check(deviceOptions[i - 1].value.localeCompare(deviceOptions[i].value) <= 0, seed, () => `device options not sorted ${JSON.stringify(values(deviceOptions))}`);
      }

      // Reason options.
      const reasonOptions = buildReasonOptions(findings);
      const wantReasons = [...new Set(findings.map((f) => f.reason).filter((r): r is string => r !== null && r !== ""))];
      check(sameSet(values(reasonOptions), wantReasons), seed, () => `reason options ${JSON.stringify(values(reasonOptions))} vs data ${JSON.stringify(wantReasons)}`);
      for (const o of reasonOptions) {
        check(o.value !== "" && o.label !== "" && o.label === reasonLabel(o.value), seed, () => `reason option ${JSON.stringify(o)}`);
      }
      for (let i = 1; i < reasonOptions.length; i += 1) {
        check(reasonOptions[i - 1].label.localeCompare(reasonOptions[i].label) <= 0, seed, () => `reason options not sorted ${JSON.stringify(reasonOptions)}`);
      }
      // Every finding is kept by exactly one of the reason options plus "no reason".
      for (const f of findings) {
        const choices = [...values(reasonOptions), NO_REASON_VALUE];
        const keptBy = choices.filter((r) => matchesViolationFilters(f, map, { reason: r }, NOW));
        check(keptBy.length === 1, seed, () => `finding reason=${JSON.stringify(f.reason)} kept by ${keptBy.length} reason choices`);
      }

      // No option anywhere carries an empty value or label.
      for (const o of [...vendorOptions, ...sourceOptions, ...deviceOptions, ...reasonOptions]) {
        check(o.value !== "" && o.label !== "", seed, () => `empty option ${JSON.stringify(o)}`);
      }
    }
    expect(withUnknownVendor).toBeGreaterThan(40);
    expect(withoutUnknownVendor).toBeGreaterThan(10);
    expect(nonEmptySets).toBeGreaterThan(100);
  });

  it("the options are the same for a shuffled input (deterministic order)", () => {
    const seed = 8086;
    const rng = mulberry32(seed);
    for (let n = 0; n < 200; n += 1) {
      const { policies, findings } = generateSet(rng);
      const sp = shuffled(rng, policies);
      const sf = shuffled(rng, findings);
      check(JSON.stringify(buildVendorOptions(policies, findings)) === JSON.stringify(buildVendorOptions(sp, sf)), seed, () => "vendor options depend on input order");
      check(JSON.stringify(buildPolicySourceOptions(findings, policies)) === JSON.stringify(buildPolicySourceOptions(sf, sp)), seed, () => `policy source options depend on input order: ${JSON.stringify(buildPolicySourceOptions(findings, policies))} vs ${JSON.stringify(buildPolicySourceOptions(sf, sp))}`);
      check(JSON.stringify(buildDeviceOptions(findings)) === JSON.stringify(buildDeviceOptions(sf)), seed, () => "device options depend on input order");
      check(JSON.stringify(buildReasonOptions(findings)) === JSON.stringify(buildReasonOptions(sf)), seed, () => "reason options depend on input order");
    }
  });

  it("the vendor map joins by the latest complete run only; a run-less or vendor-less policy joins nothing", () => {
    const rng = mulberry32(1);
    const a = makePolicy(0, rng);
    const policies = [
      { ...a, vendor: "CP", latest_complete_run: { run_id: "run-1" } },
      { ...a, policy_id: "pol-2", vendor: "PAN", latest_complete_run: null, latest_run: { run_id: "run-2" } },
      { ...a, policy_id: "pol-3", vendor: "", latest_complete_run: { run_id: "run-3" } },
      { ...a, policy_id: "pol-4", vendor: "FORTI", latest_complete_run: { run_id: "" } },
    ] as unknown as SummaryPolicy[];
    const map = buildPolicyVendorByRunId(policies);
    expect([...map.entries()]).toEqual([["run-1", "CP"]]);
    const options = buildVendorOptions(policies, [makeFinding({ run_id: "run-2" })]);
    // The vendor of a policy without a complete run still appears as an option, and the finding of run-2 is vendor unknown.
    expect(values(options)).toEqual(["CP", "FORTI", "PAN", UNKNOWN_VENDOR_VALUE]);
    expect(matchesViolationFilters(makeFinding({ run_id: "run-2" }), map, { vendor: "PAN" }, NOW)).toBe(false);
    expect(matchesViolationFilters(makeFinding({ run_id: "run-2" }), map, { vendor: UNKNOWN_VENDOR_VALUE }, NOW)).toBe(true);
  });

  it("reasonLabel keeps UNKNOWN and prose verbatim and words machine tokens", () => {
    expect(reasonLabel("UNKNOWN")).toBe("UNKNOWN");
    for (const prose of ["IPv6 not evaluated", "NAT translation unresolved", "unresolved object", "nat_unresolved", "Nat_Unresolved", "NAT UNRESOLVED", "NAT_", "_NAT", "NAT__X", "TIMEOUT", ""]) {
      expect(reasonLabel(prose), JSON.stringify(prose)).toBe(prose);
    }
    expect(reasonLabel("NAT_UNRESOLVED")).toBe("Nat unresolved");
    expect(reasonLabel("SERVICE_GROUP_BROKEN")).toBe("Service group broken");
    expect(reasonLabel("IPV6_NOT_EVALUATED")).toBe("Ipv6 not evaluated");
    expect(reasonLabel("A1_B2")).toBe("A1 b2");
    // Seeded: every UPPER_SNAKE token gets lowercase words with one capital first letter and no underscore.
    const rng = mulberry32(3);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (let n = 0; n < 300; n += 1) {
      const parts = Array.from({ length: int(rng, 2, 4) }, () => {
        const first = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[int(rng, 0, 25)];
        return first + Array.from({ length: int(rng, 0, 6) }, () => alphabet[int(rng, 0, alphabet.length - 1)]).join("");
      });
      const token = parts.join("_");
      const want = parts.join(" ").toLowerCase();
      expect(reasonLabel(token), token).toBe(want.charAt(0).toUpperCase() + want.slice(1));
    }
  });
});

describe("resolved rows (contract 7.1 state resolved): the same predicate, joined to a vendor by policy", () => {
  // A resolved row has no run_id and no policy_staleness; those two fields are what an open finding adds.
  const resolvedRow = (over: Record<string, unknown> = {}) => {
    const row = { ...(makeFinding(over) as unknown as Record<string, unknown>) };
    delete row.run_id;
    delete row.policy_staleness;
    return row as unknown as Parameters<typeof matchesViolationFilters>[0];
  };
  const policies = [
    { policy_id: "pol-1", vendor: "CP" },
    { policy_id: "pol-2", vendor: "PAN" },
    { policy_id: "pol-3", vendor: "" },
  ] as unknown as SummaryPolicy[];
  const byPolicy = buildPolicyVendorByPolicyId(policies);

  it("maps a policy to its vendor and leaves a policy without one out of the map", () => {
    expect([...byPolicy.entries()]).toEqual([["pol-1", "CP"], ["pol-2", "PAN"]]);
  });

  it("a vendor filter joins a resolved row by its policy and never by a run id", () => {
    const row1 = resolvedRow({ policy_source_id: "pol-1" });
    const row2 = resolvedRow({ policy_source_id: "pol-2" });
    const orphan = resolvedRow({ policy_source_id: "pol-3" });
    const f = (vendor: string, row: typeof row1) => matchesViolationFilters(row, byPolicy, { vendor }, NOW, vendorKeyByPolicyId);
    expect([f("CP", row1), f("CP", row2), f("PAN", row2), f("PAN", row1)]).toEqual([true, false, true, false]);
    expect([f(UNKNOWN_VENDOR_VALUE, orphan), f(UNKNOWN_VENDOR_VALUE, row1)]).toEqual([true, false]);
    // Without the policy key the default join is by run id, which a resolved row does not have: it reads vendor unknown.
    expect(matchesViolationFilters(row1, buildPolicyVendorByRunId([]), { vendor: UNKNOWN_VENDOR_VALUE }, NOW)).toBe(true);
  });

  it("offers Vendor unknown only for a resolved row whose policy has no vendor", () => {
    const withOrphan = [resolvedRow({ policy_source_id: "pol-1" }), resolvedRow({ policy_source_id: "pol-3" })];
    expect(buildVendorOptions(policies, withOrphan, byPolicy, vendorKeyByPolicyId).map((o) => o.value))
      .toEqual(["CP", "PAN", UNKNOWN_VENDOR_VALUE]);
    const joined = [resolvedRow({ policy_source_id: "pol-1" }), resolvedRow({ policy_source_id: "pol-2" })];
    expect(buildVendorOptions(policies, joined, byPolicy, vendorKeyByPolicyId).map((o) => o.value)).toEqual(["CP", "PAN"]);
  });

  it("device, policy source, zone pair, severity and first-observed filters read a resolved row like an open one", () => {
    const row = resolvedRow({
      target_device_ids: ["FW-TANGO-04"], policy_source_id: "pol-1", highest_severity: "HIGH",
      violated_pairs: [{ source_zone_id: "z1", destination_zone_id: "z2", severity: "HIGH" }],
      first_observed_at: "2026-11-26T12:00:00Z",
    });
    const m = (filters: ViolationFilters) => matchesViolationFilters(row, byPolicy, filters, NOW, vendorKeyByPolicyId);
    expect([
      m({ deviceId: "FW-TANGO-04" }), m({ deviceId: "FW-JULIET-06" }),
      m({ policySourceId: "pol-1" }), m({ policySourceId: "pol-2" }),
      m({ sourceZoneId: "z1", destinationZoneId: "z2" }), m({ sourceZoneId: "z2" }),
      m({ severity: "HIGH" }), m({ severity: "LOW" }),
      m({ firstObserved: "LAST_7_DAYS" }), m({ firstObserved: "LAST_24_HOURS" }),
    ]).toEqual([true, false, true, false, true, false, true, false, true, false]);
    // Staleness is not a resolved-row filter: with no staleness choice the missing field never narrows the list.
    expect(m({})).toBe(true);
  });
});
