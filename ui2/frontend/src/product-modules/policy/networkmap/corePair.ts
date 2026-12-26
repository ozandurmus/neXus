/**
 * The core pair rule of the simple Network map, written only here: two single switches that are linked to each other and
 * join (nearly) the same switches and fabrics are drawn as one box. It reads the links of the answer, never a name. It is
 * how the map draws them, not proof that the two are configured as a pair, and the box says so.
 */
import type { TopologyMiddle, TopologyMiddleDevice } from "../../../auth/adminApi";

/** A middle device as the map draws it; `core_pair` marks the box this rule made of two. */
export type SwitchDevice = TopologyMiddleDevice & { readonly core_pair?: boolean };

/** At least this many neighbours in common, besides each other. */
export const CORE_PAIR_MIN_SHARED = 2;
/** "Nearly the same": the neighbours in common are at least this part of the neighbours either of the two has. */
export const CORE_PAIR_MIN_SHARE = 0.75;

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** A link no record says, only a read device's default next hop: not a link between two devices here. */
export function hopOnly(middle: TopologyMiddle): (link: TopologyMiddle["links"][number]) => boolean {
  const hops = new Set((middle.next_hops ?? []).flatMap((h) => (h.default && h.holder_id
    ? [`${h.device_id}|${h.holder_id}`, `${h.holder_id}|${h.device_id}`] : [])));
  return (link) => link.records === 0 && !link.shared_networks && hops.has(`${link.a}|${link.b}`);
}

/** The pairs the rule finds, each switch in one pair at most; the pair with the most neighbours in common goes first. */
export function corePairs(middle: TopologyMiddle): readonly (readonly [TopologyMiddleDevice, TopologyMiddleDevice])[] {
  const devices = new Map(middle.devices.map((d) => [d.id, d]));
  const skipped = hopOnly(middle);
  const links = middle.links.filter((l) => l.a !== l.b && devices.has(l.a) && devices.has(l.b) && !skipped(l));
  const around = new Map<string, Set<string>>();
  const join = (from: string, to: string) => {
    if (!["switch", "aci"].includes(devices.get(to)!.kind)) return;
    const set = around.get(from);
    if (set) set.add(to); else around.set(from, new Set([to]));
  };
  for (const l of links) { join(l.a, l.b); join(l.b, l.a); }
  const single = (d: TopologyMiddleDevice) => d.kind === "switch" && d.members.length <= 1;
  const order = (d: TopologyMiddleDevice) => `${d.name}|${d.id}`;
  const found = links.flatMap((l) => {
    const [a, b] = [devices.get(l.a)!, devices.get(l.b)!].sort((x, y) => byText(order(x), order(y)));
    if (!single(a) || !single(b) || (a.site && b.site && a.site !== b.site)) return [];
    const mine = [...around.get(a.id) ?? []].filter((id) => id !== b.id);
    const theirs = new Set([...around.get(b.id) ?? []].filter((id) => id !== a.id));
    const shared = mine.filter((id) => theirs.has(id)).length;
    const share = shared / (mine.length + theirs.size - shared);
    return shared >= CORE_PAIR_MIN_SHARED && share >= CORE_PAIR_MIN_SHARE ? [{ a, b, shared, share }] : [];
  }).sort((x, y) => y.shared - x.shared || y.share - x.share || byText(`${order(x.a)}|${order(x.b)}`, `${order(y.a)}|${order(y.b)}`));
  const taken = new Set<string>();
  return found.flatMap(({ a, b }) => {
    if (taken.has(a.id) || taken.has(b.id)) return [];
    taken.add(a.id).add(b.id);
    return [[a, b] as const];
  });
}

/** One device for two: the weaker evidence and the older read of them, and what both count added up. */
function fold(a: TopologyMiddleDevice, b: TopologyMiddleDevice): SwitchDevice {
  const members = (d: TopologyMiddleDevice) => (d.members.length ? d.members : [d.name]);
  const read = a.evidence === "DEVICE_READ" && b.evidence === "DEVICE_READ";
  const unread = (a.unread_links ?? 0) + (b.unread_links ?? 0);
  return {
    ...a, name: `${a.name} / ${b.name}`, members: [...members(a), ...members(b)], shown_together: false, core_pair: true,
    site: a.site ?? b.site, records: a.records + b.records,
    evidence: read ? "DEVICE_READ" : a.evidence === "DEVICE_READ" ? b.evidence : a.evidence,
    read_at: read && a.read_at && b.read_at ? [a.read_at, b.read_at].sort(byText)[0] : null,
    ...(unread ? { unread_links: unread } : {}),
  };
}

/** The answer's middle with each core pair as one device; everything that named the second now names the first. */
export function foldCorePairs(middle: TopologyMiddle): TopologyMiddle {
  const pairs = corePairs(middle);
  if (!pairs.length) return middle;
  const folded = new Map(pairs.map(([a, b]) => [a.id, fold(a, b)]));
  const gone = new Map(pairs.map(([a, b]) => [b.id, a.id]));
  const id = (of: string) => gone.get(of) ?? of;
  const skipped = hopOnly(middle);
  return {
    ...middle,
    devices: middle.devices.filter((d) => !gone.has(d.id)).map((d) => folded.get(d.id) ?? d),
    gateways: middle.gateways.map((g) => ({ ...g, device_id: id(g.device_id) })),
    // Left out before the ids move, so that a hop of one of the two does not take the other's own link along.
    links: middle.links.filter((l) => !skipped(l)).map((l) => ({ ...l, a: id(l.a), b: id(l.b) })),
    unread_links: middle.unread_links?.map((u) => ({ ...u, device_id: id(u.device_id) })),
    networks_of: middle.networks_of?.map((s) => ({ ...s, device_id: id(s.device_id) })),
    next_hops: middle.next_hops?.map((h) => ({ ...h, device_id: id(h.device_id), holder_id: h.holder_id ? id(h.holder_id) : h.holder_id })),
  };
}
