/**
 * The one device match of the list search, used by the Devices list, the Configuration list and the search box's device
 * hits and count, so the three always agree (PO, 2026-12-24).
 *
 * A term is an address, a network, a partly typed IPv4 address, or text. An address is never matched as text: an exact
 * address first, then the interface networks that contain it. Matching works on what the payload shows; in a masked view
 * only exact matches are offered, because masking does not keep networks intact (each prefix length gets its own
 * pseudonym, and an address without a prefix may land outside its interface's network).
 */

export interface SearchableDevice {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly serial_number?: string | null;
  readonly model?: string | null;
  readonly platform_family?: string | null;
  readonly software_version?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly management_ip?: string | null;
  /** Interface addresses, space separated, each `address` or `address/prefix`. */
  readonly ip_addresses?: string | null;
  readonly virtual_systems?: string | null;
}

export type SearchTermKind = "empty" | "text" | "partial" | "address" | "network" | "invalid";

export interface SearchTerm {
  readonly kind: SearchTermKind;
  /** The term, trimmed. */
  readonly value: string;
  /** `address` and `network` only: 4 or 16 bytes. */
  readonly bytes?: readonly number[];
  /** `network` only. */
  readonly prefix?: number;
}

export interface MatchReason {
  readonly text: string;
  readonly exact: boolean;
  /** Network matches: the prefix length, the most specific first. */
  readonly rank: number;
}

export interface DeviceMatch {
  /** The labelled group of an address or network term; null for other terms. A cluster shares one group. */
  readonly group: "exact" | "network" | null;
  readonly rank: number;
  /** Why this device itself matched; empty for a cluster member shown only because another member matched. */
  readonly reasons: readonly MatchReason[];
}

export interface DeviceSearch<D extends SearchableDevice> {
  readonly term: SearchTerm;
  /** The matching devices, in the order given. */
  readonly devices: D[];
  readonly matches: ReadonlyMap<string, DeviceMatch>;
  /** True for an address or network term: exact and network matches are two groups. */
  readonly grouped: boolean;
  readonly masked: boolean;
  /** How many devices were searched, how many of them have no collected address, and how many have them hidden. */
  readonly searched: number;
  readonly withoutAddresses: number;
  readonly hiddenAddresses: number;
}

export const MASKED_SEARCH_NOTE =
  "Masked view: only exact matches. Masking does not keep networks intact, so containing and overlapping networks are not offered.";

const HIDDEN = "[REDACTED_IP]";

/** The server's IpQuery octet rules: four octets, no leading zeroes, 0-255. */
function isOctet(text: string): boolean {
  return /^(0|[1-9][0-9]{0,2})$/.test(text) && Number(text) <= 255;
}

function parseIpv4(text: string): number[] | null {
  const parts = text.split(".");
  return parts.length === 4 && parts.every(isOctet) ? parts.map(Number) : null;
}

function parseIpv6(text: string): number[] | null {
  if (!text.includes(":") || !/^[0-9a-fA-F:.]+$/.test(text)) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const read = (part: string, last: boolean): number[] | null => {
    if (part === "") return [];
    const groups = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      if (g.includes(".")) {
        const v4 = last && i === groups.length - 1 ? parseIpv4(g) : null;
        if (!v4) return null;
        out.push(...v4);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
        const n = parseInt(g, 16);
        out.push(n >> 8, n & 255);
      }
    }
    return out;
  };
  const head = read(halves[0], halves.length === 1);
  if (halves.length === 1) return head?.length === 16 ? head : null;
  const tail = read(halves[1], true);
  if (!head || !tail || head.length + tail.length > 14) return null;
  return [...head, ...new Array<number>(16 - head.length - tail.length).fill(0), ...tail];
}

const parseAddress = (text: string): number[] | null => (text.includes(":") ? parseIpv6(text) : parseIpv4(text));

/** True when the first `bits` bits of two addresses of one family are equal. */
function samePrefix(a: readonly number[], b: readonly number[], bits: number): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const take = Math.min(8, bits - i * 8);
    if (take <= 0) break;
    const mask = (0xff << (8 - take)) & 0xff;
    if ((a[i] & mask) !== (b[i] & mask)) return false;
  }
  return true;
}

function networkText(bytes: readonly number[], prefix: number): string {
  const net = bytes.map((b, i) => b & ((0xff << (8 - Math.max(0, Math.min(8, prefix - i * 8)))) & 0xff));
  if (net.length === 4) return `${net.join(".")}/${prefix}`;
  const groups = Array.from({ length: 8 }, (_, i) => (net[i * 2] << 8) | net[i * 2 + 1]);
  // The longest run of zero groups (two or more) is written "::".
  let start = -1;
  let length = 1;
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > length) { start = i; length = j - i; }
  }
  const hex = (part: readonly number[]) => part.map((g) => g.toString(16)).join(":");
  return `${start < 0 ? hex(groups) : `${hex(groups.slice(0, start))}::${hex(groups.slice(start + length))}`}/${prefix}`;
}

/** Partly typed IPv4: digits with at least one dot, every octet so far a possible one. */
function isPartialIpv4(text: string): boolean {
  if (!/^\d{1,3}(\.\d{1,3}){0,2}\.?$/.test(text) || !text.includes(".")) return false;
  const parts = text.split(".");
  return parts.every((p, i) => (p === "" ? i === parts.length - 1 : isOctet(p)));
}

/** Address-shaped text that no further typing turns into an address. */
function isBrokenAddress(text: string): boolean {
  const address = text.split("/")[0];
  if (/^\d+(\.\d+){3}$/.test(address)) return true;
  if (text.includes("/") && /^\d+(\.\d*)+$/.test(address)) return true;
  if (!/^[0-9a-fA-F:.]+$/.test(address) || address.split(":").length < 3) return false;
  return parseIpv6(address) !== null || address.split("::").length > 2
    || address.split(":").some((g) => !g.includes(".") && g.length > 4);
}

export function classifySearchTerm(raw: string): SearchTerm {
  const value = raw.trim();
  if (!value) return { kind: "empty", value };
  const parts = value.split("/");
  const bytes = parts.length <= 2 ? parseAddress(parts[0]) : null;
  if (bytes) {
    // A trailing "/" is a network still being typed.
    if (parts.length === 1 || parts[1] === "") return { kind: "address", value, bytes };
    if (/^\d{1,3}$/.test(parts[1]) && Number(parts[1]) <= bytes.length * 8) {
      return { kind: "network", value, bytes, prefix: Number(parts[1]) };
    }
    return { kind: "invalid", value };
  }
  if (isBrokenAddress(value)) return { kind: "invalid", value };
  return { kind: isPartialIpv4(value) ? "partial" : "text", value };
}

interface Entry {
  readonly shown: string;
  readonly bytes: readonly number[];
  /** Null for an address stored without a prefix: it is only compared exactly; a prefix is never guessed. */
  readonly prefix: number | null;
  readonly source: "management" | "interface";
}

function entryOf(token: string, source: Entry["source"]): Entry | null {
  const [address, length] = token.split("/");
  const shown = address.split("%")[0];
  const bytes = parseAddress(shown);
  if (!bytes) return null;
  const prefix = length !== undefined && /^\d{1,3}$/.test(length) && Number(length) <= bytes.length * 8 ? Number(length) : null;
  return { shown, bytes, prefix, source };
}

/** The addresses the payload shows for a device, the management address first. */
function entriesOf(device: SearchableDevice): Entry[] {
  const management = device.management_ip ? entryOf(device.management_ip.trim(), "management") : null;
  const interfaces = (device.ip_addresses ?? "").split(/[\s,;]+/).filter(Boolean).map((t) => entryOf(t, "interface"));
  return [management, ...interfaces].filter((e): e is Entry => e !== null);
}

const addressReason = (e: Entry, tail = ""): string => `Address ${e.shown} (${e.source})${tail}`;

function addressReasons(entries: readonly Entry[], term: SearchTerm, masked: boolean): MatchReason[] {
  const bytes = term.bytes!;
  const bits = bytes.length * 8;
  const own = entries.filter((e) => e.bytes.length === bytes.length);
  const exact = own.filter((e) => samePrefix(e.bytes, bytes, bits)).map((e) => ({ text: addressReason(e), exact: true, rank: 0 }));
  if (exact.length > 0 || masked) return exact;
  // A /0 never matches.
  return own.filter((e) => e.prefix !== null && e.prefix > 0 && samePrefix(e.bytes, bytes, e.prefix))
    .map((e) => ({ text: `Network ${networkText(e.bytes, e.prefix!)} contains it`, exact: false, rank: e.prefix! }));
}

function networkReasons(entries: readonly Entry[], term: SearchTerm, masked: boolean): MatchReason[] {
  const bytes = term.bytes!;
  const prefix = term.prefix!;
  const bits = bytes.length * 8;
  const out: MatchReason[] = [];
  for (const e of entries) {
    if (e.bytes.length !== bytes.length) continue;
    const network = e.prefix !== null && e.prefix > 0 && e.prefix < bits ? e.prefix : null;
    if (network === prefix && samePrefix(e.bytes, bytes, prefix)) {
      out.push({ text: `Network ${networkText(e.bytes, network)} (${e.source})`, exact: true, rank: 0 });
    } else if (prefix === bits && samePrefix(e.bytes, bytes, bits)) {
      out.push({ text: addressReason(e), exact: true, rank: 0 });
    } else if (!masked && samePrefix(e.bytes, bytes, Math.min(prefix, network ?? bits))) {
      out.push(network === null
        ? { text: addressReason(e, " is in it"), exact: false, rank: bits }
        : { text: `Network ${networkText(e.bytes, network)} overlaps it`, exact: false, rank: network });
    }
  }
  return out;
}

const virtualSystemNames = (device: SearchableDevice): string[] => (device.virtual_systems ?? "").split(/,\s*/).filter(Boolean);

/** A partly typed IPv4 address: the start of an address, a software version or a name; never a serial or the device id. */
function partialReasons(device: SearchableDevice, entries: readonly Entry[], value: string): MatchReason[] {
  const out: string[] = entries.filter((e) => e.bytes.length === 4 && e.shown.startsWith(value)).map((e) => addressReason(e));
  const starts = (text: string | null | undefined) => Boolean(text && text.toLowerCase().startsWith(value));
  const version = device.software_version;
  // "R81.20" starts with its number 81.20.
  if (version && (starts(version) || starts(version.replace(/^[rRvV](?=\d)/, "")))) out.push(`Software version ${version}`);
  if (starts(device.hostname)) out.push(`Name ${device.hostname}`);
  if (starts(device.cluster_member_ref)) out.push(`Cluster name ${device.cluster_member_ref}`);
  for (const vs of virtualSystemNames(device)) if (starts(vs)) out.push(`Virtual system ${vs}`);
  return out.map((text) => ({ text, exact: false, rank: 0 }));
}

/** Text: any field holds it; the opaque device id only when the whole id is typed. */
function textMatches(device: SearchableDevice, value: string): boolean {
  const term = value.toLowerCase();
  return device.device_id === value || [device.hostname, device.model, device.platform_family, device.software_version,
    device.cluster_member_ref, device.serial_number, device.management_ip, device.ip_addresses, device.virtual_systems]
    .some((f) => Boolean(f && String(f).toLowerCase().includes(term)));
}

/** Exact matches first, then the most specific network; each reason once. */
export function mergeReasons(matches: readonly (DeviceMatch | undefined)[]): MatchReason[] {
  const seen = new Map<string, MatchReason>();
  for (const match of matches) for (const reason of match?.reasons ?? []) seen.set(reason.text, reason);
  return [...seen.values()].sort((a, b) => Number(b.exact) - Number(a.exact) || b.rank - a.rank);
}

/** The row's one line: the best reason, and how many more there are. */
export function matchLine(reasons: readonly MatchReason[]): string | null {
  if (reasons.length === 0) return null;
  return reasons.length === 1 ? reasons[0].text : `${reasons[0].text} · +${reasons.length - 1} more`;
}

export function searchDevices<D extends SearchableDevice>(devices: readonly D[], raw: string, masked = false): DeviceSearch<D> {
  const term = classifySearchTerm(raw);
  const grouped = term.kind === "address" || term.kind === "network";
  const matches = new Map<string, DeviceMatch>();
  const collected = devices.map((d) => (d.ip_addresses ?? "").trim());
  const answer = (found: D[]): DeviceSearch<D> => ({
    term, devices: found, matches, grouped, masked, searched: devices.length,
    withoutAddresses: collected.filter((a) => a === "").length,
    hiddenAddresses: collected.filter((a) => a.includes(HIDDEN)).length,
  });
  if (term.kind === "empty") return answer([...devices]);
  if (term.kind === "invalid") return answer([]);
  if (term.kind === "text") return answer(devices.filter((d) => textMatches(d, term.value)));

  const own = new Map<string, MatchReason[]>();
  for (const d of devices) {
    const entries = entriesOf(d);
    const reasons = term.kind === "address" ? addressReasons(entries, term, masked)
      : term.kind === "network" ? networkReasons(entries, term, masked)
        : partialReasons(d, entries, term.value.toLowerCase());
    if (reasons.length > 0) own.set(d.device_id, mergeReasons([{ group: null, rank: 0, reasons }]));
  }
  // A cluster stays together, in the group of its best member.
  const unitOf = (d: D) => (d.cluster_member_ref ? `cluster:${d.cluster_member_ref}` : `device:${d.device_id}`);
  const units = new Map<string, MatchReason>();
  for (const d of devices) {
    const best = own.get(d.device_id)?.[0];
    const held = units.get(unitOf(d));
    if (best && (!held || Number(best.exact) - Number(held.exact) > 0 || (best.exact === held.exact && best.rank > held.rank))) {
      units.set(unitOf(d), best);
    }
  }
  return answer(devices.filter((d) => {
    const best = units.get(unitOf(d));
    if (!best) return false;
    matches.set(d.device_id, {
      group: grouped ? (best.exact ? "exact" : "network") : null,
      rank: best.exact ? 0 : best.rank,
      reasons: own.get(d.device_id) ?? [],
    });
    return true;
  }));
}

/** Exact matches first, then the most specific network; the given order holds within each. */
export function orderByMatch<D extends SearchableDevice>(devices: readonly D[], search: DeviceSearch<D>): D[] {
  if (!search.grouped) return [...devices];
  const key = (d: D) => search.matches.get(d.device_id);
  return [...devices].sort((a, b) =>
    Number(key(a)?.group === "network") - Number(key(b)?.group === "network") || (key(b)?.rank ?? 0) - (key(a)?.rank ?? 0));
}

/** What an empty list says about an address term (or a broken one); null for a text term. */
export function emptySearchText(search: DeviceSearch<SearchableDevice>): { readonly title: string; readonly body: string } | null {
  const { kind, value } = search.term;
  if (kind === "invalid") {
    return { title: "Not a valid address", body: `${value} is not a valid address. Type an IPv4 or IPv6 address, or a network such as 192.0.2.0/24.` };
  }
  if (kind !== "address" && kind !== "network" && kind !== "partial") return null;
  const of = `of the ${search.searched} ${search.searched === 1 ? "device" : "devices"} searched`;
  const parts = [`No listed device matches ${value}.`];
  parts.push(`${search.withoutAddresses} ${of} ${search.withoutAddresses === 1 ? "has" : "have"} no collected interface addresses.`);
  if (search.hiddenAddresses > 0) {
    parts.push(`${search.hiddenAddresses} ${search.hiddenAddresses === 1 ? "has its" : "have their"} interface addresses hidden in this view.`);
  }
  return { title: "No matches", body: parts.join(" ") };
}

/** For `useSyncExternalStore`: the API client announces the first masked answer with this event. */
export function subscribeMasked(onChange: () => void): () => void {
  window.addEventListener("nx-masked", onChange);
  return () => window.removeEventListener("nx-masked", onChange);
}
