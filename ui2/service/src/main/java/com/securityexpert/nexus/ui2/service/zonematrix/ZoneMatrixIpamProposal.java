package com.securityexpert.nexus.ui2.service.zonematrix;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Field;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Network;
import com.securityexpert.nexus.ui2.service.ipam.IpamNetworkService;
import java.math.BigInteger;
import java.time.Instant;
import java.util.*;

/**
 * Draft zones proposed from the stored IPAM network list (PO 2026-12-23): one proposed zone per zone value, with that
 * value's networks as blocks. Pure: it reads stored rows and a zone definition and writes nothing. A person adds a
 * proposed zone to the draft through the zone route, with its validation; no matrix cell is ever proposed, a zone that
 * already exists is never changed (the difference is shown), and nothing is published.
 *
 * <p>Left out, and counted: networks missing from the last import, disabled networks, networks whose role only links
 * devices, networks without a zone value (never guessed, and listed), and the networks of a block that two zone values
 * hold (listed as a conflict; it goes into neither). Zone values are compared exactly.</p>
 *
 * <p>Blocks are merged without changing any address: two halves become their supernet and a block inside another block
 * of the same zone is dropped, but never across a block of another zone, so the longest-prefix partition (contract 3.2)
 * of the merged blocks equals that of the networks.</p>
 */
public final class ZoneMatrixIpamProposal {
    /** The most entries one printed list carries; its count is always the full one. */
    public static final int LIST_CAP = 200;
    /** IPAM roles of networks that only link devices. */
    static final Set<String> LINK_ONLY_ROLES = Set.of("interface net", "node", "nat");
    /** The owner of a conflicted block: no zone value equals it (a zone value is never blank). */
    private static final String NOBODY = "";

    private ZoneMatrixIpamProposal() {}

    /** One stored network as the proposal reads it. */
    public record Source(String block, String zone, String role, boolean disabled, boolean missing, boolean personZone) {
        @Override public String toString() { return "Source[redacted]"; }
    }

    /** One zone of the definition the proposal is compared with. */
    public record Existing(String name, List<ZoneBlock> blocks) {}

    public enum Status {
        /** No zone of this name: it can be added. */
        NEW,
        /** A zone of this name holds exactly these addresses. */
        SAME,
        /** A zone of this name holds other addresses; it is not changed. */
        DIFFERS,
        /** Another zone name, or another proposed value, differs from this one in letter case only. */
        NAME_CLASH,
        /** The value cannot be a zone name (too long, or a reserved or unusable text). */
        NAME_NOT_USABLE,
        /** More blocks than one zone may hold; nothing is cut off. */
        TOO_MANY_BLOCKS,
        /** Every block of the value is held by another zone or is in conflict. */
        NOTHING_TO_ADD,
        /** The view does not see the definition. */
        NOT_COMPARED
    }

    public record Zone(String value, Status status, int networks, int personZoneNetworks, List<ZoneBlock> blocks,
            BigInteger addresses, List<ZoneBlock> ipamOnly, List<ZoneBlock> zoneOnly, List<ZoneBlock> heldElsewhere) {}

    public record Conflict(ZoneBlock block, List<String> values) {}

    /** Every network is in exactly one of used, unzoned, linkOnly, disabled, missing, conflicted and unreadable. */
    public record Counts(int total, int used, int unzoned, int linkOnly, int disabled, int missing, int conflicted,
            int unreadable, int personZone) {}

    public record Result(List<Zone> zones, List<Conflict> conflicts, List<ZoneBlock> unzoned, Counts counts) {}

    static Source source(Network n) {
        return new Source(n.row().block(), n.effective(Field.ZONE), n.effective(Field.ROLE), n.row().disabled(),
                n.missingSince() != null, n.zone().value() != null);
    }

    /** {@code definition}: the zones to compare with; empty when the view does not see them ({@code compare} false). */
    public static Result of(List<Source> sources, List<Existing> definition, boolean compare) {
        int linkOnly = 0, disabled = 0, missing = 0, unreadable = 0, unzonedCount = 0;
        List<Source> zoned = new ArrayList<>();
        List<ZoneBlock> zonedBlocks = new ArrayList<>();
        TreeSet<ZoneBlock> unzoned = new TreeSet<>(ZoneBlock.ORDER);
        for (Source s : sources) {
            if (s.missing()) { missing++; continue; }
            if (s.disabled()) { disabled++; continue; }
            if (s.role() != null && LINK_ONLY_ROLES.contains(s.role().strip().toLowerCase(Locale.ROOT))) { linkOnly++; continue; }
            ZoneBlock block;
            try { block = ZoneBlock.parse(s.block()); }
            catch (IllegalArgumentException e) { unreadable++; continue; }
            if (s.zone() == null || s.zone().isBlank()) { unzonedCount++; unzoned.add(block); continue; }
            zoned.add(s);
            zonedBlocks.add(block);
        }

        Map<ZoneBlock, TreeSet<String>> valuesByBlock = new TreeMap<>(ZoneBlock.ORDER);
        for (int i = 0; i < zoned.size(); i++)
            valuesByBlock.computeIfAbsent(zonedBlocks.get(i), k -> new TreeSet<>()).add(zoned.get(i).zone());
        List<Conflict> conflicts = new ArrayList<>();
        valuesByBlock.forEach((block, values) -> { if (values.size() > 1) conflicts.add(new Conflict(block, List.copyOf(values))); });
        Set<ZoneBlock> conflicted = new HashSet<>();
        conflicts.forEach(c -> conflicted.add(c.block()));

        Map<String, Set<ZoneBlock>> raw = new TreeMap<>();
        Map<String, int[]> networkCounts = new HashMap<>();
        int used = 0, inConflict = 0, personZone = 0;
        for (int i = 0; i < zoned.size(); i++) {
            Source s = zoned.get(i);
            Set<ZoneBlock> blocks = raw.computeIfAbsent(s.zone(), k -> new TreeSet<>(ZoneBlock.ORDER));
            if (conflicted.contains(zonedBlocks.get(i))) { inConflict++; continue; }
            blocks.add(zonedBlocks.get(i));
            int[] count = networkCounts.computeIfAbsent(s.zone(), k -> new int[2]);
            count[0]++;
            used++;
            if (s.personZone()) { count[1]++; personZone++; }
        }

        Map<ZoneBlock, Set<String>> definitionOwners = new HashMap<>();
        for (Existing zone : definition)
            for (ZoneBlock block : zone.blocks()) definitionOwners.computeIfAbsent(block, k -> new HashSet<>()).add(zone.name());
        Map<String, List<ZoneBlock>> held = new HashMap<>();
        Map<String, Set<ZoneBlock>> addable = new TreeMap<>();
        raw.forEach((value, blocks) -> {
            Set<ZoneBlock> free = new TreeSet<>(ZoneBlock.ORDER);
            for (ZoneBlock block : blocks) {
                if (heldByOther(definitionOwners, block, value)) held.computeIfAbsent(value, k -> new ArrayList<>()).add(block);
                else free.add(block);
            }
            addable.put(value, free);
        });
        Map<String, List<ZoneBlock>> merged = merge(addable, definitionOwners, conflicted);

        Map<String, List<String>> caseGroups = new HashMap<>();
        Set<String> allNames = new HashSet<>(raw.keySet());
        definition.forEach(z -> allNames.add(z.name()));
        allNames.forEach(n -> caseGroups.computeIfAbsent(n.toLowerCase(Locale.ROOT), k -> new ArrayList<>()).add(n));

        List<Zone> zones = new ArrayList<>();
        for (var entry : raw.entrySet()) {
            String value = entry.getKey();
            List<ZoneBlock> blocks = merged.get(value);
            Optional<Existing> same = definition.stream().filter(z -> z.name().equals(value)).findFirst();
            List<ZoneBlock> ipamOnly = same.map(z -> difference(entry.getValue(), z.blocks())).orElse(List.of());
            List<ZoneBlock> zoneOnly = same.map(z -> difference(z.blocks(), entry.getValue())).orElse(List.of());
            Status status;
            if (!compare) status = Status.NOT_COMPARED;
            else if (same.isPresent()) status = ipamOnly.isEmpty() && zoneOnly.isEmpty() ? Status.SAME : Status.DIFFERS;
            else if (!usableName(value)) status = Status.NAME_NOT_USABLE;
            else if (caseGroups.get(value.toLowerCase(Locale.ROOT)).size() > 1) status = Status.NAME_CLASH;
            else if (blocks.isEmpty()) status = Status.NOTHING_TO_ADD;
            else if (blocks.size() > ZoneMatrixContent.MAX_BLOCKS_PER_ZONE) status = Status.TOO_MANY_BLOCKS;
            else status = Status.NEW;
            int[] count = networkCounts.getOrDefault(value, new int[2]);
            zones.add(new Zone(value, status, count[0], count[1], blocks, addresses(blocks), ipamOnly, zoneOnly,
                    held.getOrDefault(value, List.of())));
        }
        return new Result(zones, conflicts, List.copyOf(unzoned),
                new Counts(sources.size(), used, unzonedCount, linkOnly, disabled, missing, inConflict, unreadable, personZone));
    }

    private static boolean usableName(String value) {
        try {
            ZoneMatrixContent.validateName(value);
            ZoneMatrixContent.requireFaithfulName(value);
            return true;
        } catch (ZoneMatrixContent.Invalid e) {
            return false;
        }
    }

    private static boolean heldByOther(Map<ZoneBlock, Set<String>> owners, ZoneBlock block, String value) {
        Set<String> names = owners.get(block);
        return names != null && names.stream().anyMatch(n -> !n.equals(value));
    }

    /**
     * The fewest blocks per value that keep every address where it was. {@code definitionOwners}: the blocks of the zones
     * that already exist; {@code conflicted}: blocks that go into no zone and are never rebuilt by merging.
     */
    static Map<String, List<ZoneBlock>> merge(Map<String, Set<ZoneBlock>> raw, Map<ZoneBlock, Set<String>> definitionOwners,
            Set<ZoneBlock> conflicted) {
        Map<ZoneBlock, Set<String>> owners = new HashMap<>();
        definitionOwners.forEach((block, names) -> owners.put(block, new HashSet<>(names)));
        raw.forEach((value, blocks) -> blocks.forEach(b -> owners.computeIfAbsent(b, k -> new HashSet<>()).add(value)));
        conflicted.forEach(b -> owners.computeIfAbsent(b, k -> new HashSet<>()).add(NOBODY));

        // Two halves become their supernet, longest prefixes first, unless the supernet is another zone's block.
        Map<String, Set<ZoneBlock>> joined = new TreeMap<>();
        raw.forEach((value, blocks) -> {
            Set<ZoneBlock> set = new HashSet<>(blocks);
            List<List<ZoneBlock>> byPrefix = new ArrayList<>();
            for (int i = 0; i <= ZoneBlock.Family.IPV6.bits; i++) byPrefix.add(new ArrayList<>());
            blocks.forEach(b -> byPrefix.get(b.prefix()).add(b));
            for (int prefix = byPrefix.size() - 1; prefix > 0; prefix--) {
                for (ZoneBlock block : byPrefix.get(prefix)) {
                    if (!set.contains(block)) continue;
                    ZoneBlock parent = ancestor(block, prefix - 1);
                    ZoneBlock low = new ZoneBlock(block.family(), parent.start(), prefix);
                    ZoneBlock high = new ZoneBlock(block.family(), parent.end().subtract(low.size()).add(BigInteger.ONE), prefix);
                    if (!set.contains(low) || !set.contains(high) || heldByOther(owners, parent, value)) continue;
                    set.remove(low);
                    set.remove(high);
                    if (set.add(parent)) byPrefix.get(prefix - 1).add(parent);
                }
            }
            joined.put(value, set);
        });

        // A block inside a block of the same zone, with no other zone's block in between, adds nothing.
        Map<ZoneBlock, Set<String>> placed = new HashMap<>();
        definitionOwners.forEach((block, names) -> placed.put(block, new HashSet<>(names)));
        joined.forEach((value, blocks) -> blocks.forEach(b -> placed.computeIfAbsent(b, k -> new HashSet<>()).add(value)));
        Map<String, List<ZoneBlock>> out = new TreeMap<>();
        joined.forEach((value, blocks) -> out.put(value, blocks.stream().filter(b -> !covered(b, blocks, placed, value))
                .sorted(ZoneBlock.ORDER).toList()));
        return out;
    }

    private static boolean covered(ZoneBlock block, Set<ZoneBlock> own, Map<ZoneBlock, Set<String>> placed, String value) {
        for (int prefix = block.prefix() - 1; prefix >= 0; prefix--) {
            ZoneBlock up = ancestor(block, prefix);
            if (heldByOther(placed, up, value)) return false;
            if (own.contains(up)) return true;
        }
        return false;
    }

    private static ZoneBlock ancestor(ZoneBlock block, int prefix) {
        int hostBits = block.family().bits - prefix;
        return new ZoneBlock(block.family(), block.start().shiftRight(hostBits).shiftLeft(hostBits), prefix);
    }

    // ------------------------------------------------------------------------------------------ address sets

    private record Range(BigInteger start, BigInteger end) {}

    private static List<Range> union(Collection<ZoneBlock> blocks, ZoneBlock.Family family) {
        List<Range> out = new ArrayList<>();
        blocks.stream().filter(b -> b.family() == family).sorted(ZoneBlock.ORDER).forEach(b -> {
            Range last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last == null || b.start().compareTo(last.end().add(BigInteger.ONE)) > 0) out.add(new Range(b.start(), b.end()));
            else if (b.end().compareTo(last.end()) > 0) out.set(out.size() - 1, new Range(last.start(), b.end()));
        });
        return out;
    }

    /** The number of addresses the blocks cover, each counted once. */
    static BigInteger addresses(Collection<ZoneBlock> blocks) {
        BigInteger sum = BigInteger.ZERO;
        for (ZoneBlock.Family family : ZoneBlock.Family.values())
            for (Range r : union(blocks, family)) sum = sum.add(r.end().subtract(r.start()).add(BigInteger.ONE));
        return sum;
    }

    /** The addresses of {@code of} that {@code without} does not cover, as the fewest blocks. */
    static List<ZoneBlock> difference(Collection<ZoneBlock> of, Collection<ZoneBlock> without) {
        List<ZoneBlock> out = new ArrayList<>();
        for (ZoneBlock.Family family : ZoneBlock.Family.values()) {
            List<Range> minus = union(without, family);
            int j = 0;
            for (Range r : union(of, family)) {
                BigInteger cursor = r.start();
                while (j < minus.size() && minus.get(j).end().compareTo(cursor) < 0) j++;
                for (int k = j; k < minus.size() && minus.get(k).start().compareTo(r.end()) <= 0; k++) {
                    if (minus.get(k).start().compareTo(cursor) > 0)
                        cidrs(family, cursor, minus.get(k).start().subtract(BigInteger.ONE), out);
                    cursor = cursor.max(minus.get(k).end().add(BigInteger.ONE));
                }
                if (cursor.compareTo(r.end()) <= 0) cidrs(family, cursor, r.end(), out);
            }
        }
        return out;
    }

    private static void cidrs(ZoneBlock.Family family, BigInteger start, BigInteger end, List<ZoneBlock> out) {
        while (start.compareTo(end) <= 0) {
            int hostBits = start.signum() == 0 ? family.bits : Math.min(start.getLowestSetBit(), family.bits);
            while (start.add(BigInteger.ONE.shiftLeft(hostBits)).subtract(BigInteger.ONE).compareTo(end) > 0) hostBits--;
            out.add(new ZoneBlock(family, start, family.bits - hostBits));
            start = start.add(BigInteger.ONE.shiftLeft(hostBits));
        }
    }

    // ------------------------------------------------------------------------------------------ the answer

    /**
     * The answer of the preview. {@code masked} (aiview) carries counts and the zone values as the IPAM list shows them
     * to that view: no block, no list and no comparison.
     */
    static Map<String, Object> answer(List<Network> networks, List<Existing> definition, boolean masked) {
        Result result = of(networks.stream().map(ZoneMatrixIpamProposal::source).toList(), definition, !masked);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("masked", masked);
        out.put("last_import_at", networks.stream().map(Network::importedAt).filter(Objects::nonNull)
                .max(Instant::compareTo).map(Instant::toString).orElse(null));
        out.put("import_sources", networks.stream().map(Network::source).filter(Objects::nonNull).distinct().sorted().toList());
        Counts c = result.counts();
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("total", c.total());
        counts.put("used", c.used());
        counts.put("unzoned", c.unzoned());
        counts.put("link_only", c.linkOnly());
        counts.put("disabled", c.disabled());
        counts.put("missing", c.missing());
        counts.put("conflicted", c.conflicted());
        counts.put("unreadable", c.unreadable());
        counts.put("person_zone", c.personZone());
        out.put("counts", counts);
        List<Map<String, Object>> zones = new ArrayList<>();
        for (Zone z : result.zones()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("value", IpamNetworkService.shownValue(z.value(), masked));
            row.put("status", z.status().name());
            row.put("networks", z.networks());
            row.put("person_zone_networks", z.personZoneNetworks());
            row.put("block_count", z.blocks().size());
            row.put("addresses", z.addresses().toString());
            if (!masked) {
                // Only an addable zone needs its whole block list; it is never cut.
                row.put("blocks", z.status() == Status.NEW ? z.blocks().stream().map(ZoneBlock::toString).toList() : null);
                list(row, "ipam_only", z.ipamOnly());
                list(row, "zone_only", z.zoneOnly());
                list(row, "held_elsewhere", z.heldElsewhere());
            }
            zones.add(row);
        }
        out.put("zones", zones);
        out.put("conflict_count", result.conflicts().size());
        if (!masked) {
            out.put("conflicts", result.conflicts().stream().limit(LIST_CAP)
                    .map(x -> Map.of("block", x.block().toString(), "values", x.values())).toList());
            list(out, "unzoned", result.unzoned());
        }
        return out;
    }

    /** {@code <key>}: the first {@link #LIST_CAP} blocks; {@code <key>_count}: all of them. */
    private static void list(Map<String, Object> into, String key, List<ZoneBlock> blocks) {
        into.put(key, blocks.stream().limit(LIST_CAP).map(ZoneBlock::toString).toList());
        into.put(key + "_count", blocks.size());
    }
}
