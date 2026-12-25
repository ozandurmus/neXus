package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Cell;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RuleRef;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.Computed;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.Group;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.Masking;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.NoEntry;

/**
 * The "Source reach" screen's answer: the same computation as SRC-01 ({@link SourceReachReportBuilder#compute}), written
 * as data for a matrix. Nothing is stored. A masked view gets the pseudonyms the SRC-01 report gives the same values.
 *
 * <p>The one thing added to the report is a result per row, from the entry policy and the firewall the destination sits
 * behind: {@link #overall}. It is never {@code PASSES} where an answer it depends on is not known.</p>
 */
public final class SourceReachView {

    /** Rows one answer carries; the counts cover every computed row. */
    static final int SCREEN_ROWS = 1000;
    /** Choices offered where the inventory names no entry policy. */
    private static final int CANDIDATES = 10;

    private SourceReachView() {
    }

    /**
     * @param policyId   the chosen entry policy; {@code null}: found from the inventory
     * @param checkpoint run between the steps of the computation; throwing from it ends it
     */
    public static Map<String, Object> of(SourceReachReportBuilder.Source source, List<DeviceSummaryRecord> listed,
            String sourceAddresses, String policyId, boolean masked, Instant now, Runnable checkpoint) {
        Computed computed = SourceReachReportBuilder.compute(source, sourceAddresses, policyId, listed, now, checkpoint);
        Masking mask = masked ? source.masking() : Masking.NONE;
        Map<String, String> labels = SourceReachReportBuilder.labels(computed.catalog(), computed.devices(), mask);

        Map<CellValue, Integer> results = new LinkedHashMap<>();
        for (CellValue value : CellValue.values()) results.put(value, 0);
        int notCompared = 0;
        Map<String, Integer> holds = new HashMap<>();
        Map<String, String> behind = new HashMap<>();
        Map<Cell, Integer> cellIndex = new HashMap<>();
        List<Map<String, Object>> cells = new ArrayList<>();
        List<Map<String, Object>> rows = new ArrayList<>();
        List<Map<String, Object>> groups = new ArrayList<>();
        int moreRows = 0;
        for (int g = 0; g < computed.groups().size(); g++) {
            Group group = computed.groups().get(g);
            String entry = group.entry().metadata().id();
            groups.add(group(group, entry, labels, mask));
            for (List<Integer> indexes : SourceReachReportBuilder.byRule(group).values()) {
                for (int index : indexes) {
                    Row row = group.rows().get(index);
                    String sitsBehind = row.addresses().isEmpty() ? null : behind.computeIfAbsent(row.addresses(),
                            a -> Objects.requireNonNullElse(SourceReachReportBuilder.behind(computed.networks(), a), ""));
                    if (sitsBehind != null && sitsBehind.isEmpty()) sitsBehind = null;
                    CellValue result = overall(row, entry, sitsBehind);
                    if (result == null) notCompared++;
                    else results.merge(result, 1, Integer::sum);
                    if (sitsBehind != null) holds.merge(sitsBehind, 1, Integer::sum);
                    if (rows.size() >= SCREEN_ROWS) {
                        moreRows++;
                        continue;
                    }
                    List<Integer> others = new ArrayList<>();
                    for (Cell cell : row.others()) others.add(cell(cell, cellIndex, cells, mask));
                    Map<String, Object> line = rule(row.entryRule(), mask);
                    line.put("group", g);
                    line.put("sourceProven", row.sourceProven());
                    line.put("destination", SourceReachReportBuilder.destination(mask, row.destination()));
                    line.put("addresses", SourceReachReportBuilder.addresses(mask, row.addresses()));
                    line.put("services", row.services());
                    line.put("state", row.state().name());
                    line.put("result", result == null ? null : result.name());
                    line.put("behind", sitsBehind);
                    line.put("entry", row.entry() == null ? null : cell(row.entry(), cellIndex, cells, mask));
                    line.put("others", others);
                    rows.add(line);
                }
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("computedAt", now.toString());
        out.put("limitation", SourceReachResult.LIMITATION);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("reachable", results.get(CellValue.PASSES));
        counts.put("partly", results.get(CellValue.PARTLY));
        counts.put("blocked", results.get(CellValue.BLOCKED));
        counts.put("undecided", results.get(CellValue.UNKNOWN));
        counts.put("notCompared", notCompared);
        out.put("counts", counts);
        ages(out, computed);
        out.put("columns", columns(computed, labels, holds));
        out.put("groups", groups);
        out.put("rows", rows);
        out.put("cells", cells);
        out.put("moreRows", moreRows);
        out.put("unresolved", unresolved(computed, labels, mask));
        out.put("unreadable", computed.pasted().unreadable().entrySet().stream().map(e -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("position", e.getKey());
            // The text itself could be a name: a masked view gets the place in the list only.
            entry.put("text", masked ? null : e.getValue());
            return entry;
        }).toList());
        out.put("sourcesBeyondLimit", computed.pasted().beyondLimit().size());
        out.put("maxSources", SourceReachReportBuilder.MAX_SOURCES);
        out.put("policiesNotRead", computed.unavailable().stream().map(labels::get).sorted().toList());
        out.put("policiesWithoutNetworks", computed.withoutNetworks().stream().map(labels::get).sorted().toList());
        out.put("firewallPolicies", computed.firewalls().size());
        return out;
    }

    // ------------------------------------------------------------------ the result of one row

    /**
     * What the rules decide for one destination, over the entry policy and the firewall the destination sits behind.
     * Where the inventory does not prove that firewall it could be any of them or none: the answer is the entry policy's
     * only when every other policy passes, or when the entry policy blocks; otherwise it is {@code UNKNOWN}.
     *
     * @return {@code null} for a row that is not compared
     */
    static CellValue overall(Row row, String entryPolicy, String behind) {
        if (row.state() != RowState.COMPARED) return null;
        Cell entry = row.entry();
        if (entry.value() == CellValue.BLOCKED || entryPolicy.equals(behind)) return entry.value();
        if (behind == null) {
            return row.others().stream().allMatch(c -> c.value() == CellValue.PASSES) ? entry.value() : CellValue.UNKNOWN;
        }
        Cell there = row.others().stream().filter(c -> c.policyId().equals(behind)).findFirst().orElse(null);
        return there == null ? CellValue.UNKNOWN : both(entry, there);
    }

    /** Traffic that must pass both policies. Two partly passing answers count only for what both let through. */
    private static CellValue both(Cell first, Cell second) {
        if (first.value() == CellValue.BLOCKED || second.value() == CellValue.BLOCKED) return CellValue.BLOCKED;
        if (first.value() == CellValue.UNKNOWN || second.value() == CellValue.UNKNOWN) return CellValue.UNKNOWN;
        if (first.value() == CellValue.PASSES && second.value() == CellValue.PASSES) return CellValue.PASSES;
        for (PortResult a : first.ports()) {
            if (a.verdict() != PortVerdict.PASSES) continue;
            for (PortResult b : second.ports()) {
                if (b.verdict() != PortVerdict.PASSES) continue;
                PortSet shared = ports(a.ports()).intersect(ports(b.ports()));
                if ((!shared.opensNothing() || shared.icmp())
                        && SourceReachReportBuilder.intervals(a.addresses())
                                .intersects(SourceReachReportBuilder.intervals(b.addresses()))) {
                    return CellValue.PARTLY;
                }
            }
        }
        return CellValue.BLOCKED;
    }

    private static PortSet ports(List<String> texts) {
        if (texts.equals(List.of("any"))) return PortSet.ALL;
        PortSet out = PortSet.NONE;
        for (String text : texts) out = out.union(SourceReachReportBuilder.ports(text));
        return out;
    }

    // ------------------------------------------------------------------ the parts of the answer

    private static Map<String, Object> rule(RuleRef rule, Masking mask) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ruleId", rule.ruleId());
        out.put("ruleNumber", rule.number());
        out.put("ruleName", rule.name() == null || rule.name().isEmpty() ? "" : mask.rule(rule.name()));
        out.put("section", rule.section() == null || rule.section().isEmpty() ? "" : mask.section(rule.section()));
        return out;
    }

    private static int cell(Cell cell, Map<Cell, Integer> index, List<Map<String, Object>> cells, Masking mask) {
        Integer known = index.get(cell);
        if (known != null) return known;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policyId", cell.policyId());
        out.put("value", cell.value().name());
        out.put("reasons", cell.reasons());
        out.put("ports", cell.ports().stream().map(result -> {
            Map<String, Object> port = new LinkedHashMap<>();
            port.put("verdict", result.verdict().name());
            port.put("ports", result.ports());
            port.put("addresses", SourceReachReportBuilder.addresses(mask, result.addresses()));
            port.put("reason", result.reason());
            port.put("rule", result.rule() == null ? null : rule(result.rule(), mask));
            return port;
        }).toList());
        cells.add(out);
        index.put(cell, cells.size() - 1);
        return cells.size() - 1;
    }

    private static Map<String, Object> group(Group group, String entry, Map<String, String> labels, Masking mask) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sources", group.sources().stream().map(mask::address).toList());
        out.put("entryPolicyId", entry);
        out.put("entryPolicy", labels.get(entry));
        out.put("entryRules", group.entryRules());
        out.put("destinationAnyRules", group.destinationAny());
        out.put("destinationsNotComputed", group.rowsLeftOut());
        return out;
    }

    /** Every policy that was read: the ones proven to hold a destination of this answer first. */
    private static List<Map<String, Object>> columns(Computed computed, Map<String, String> labels,
            Map<String, Integer> holds) {
        return computed.used().values().stream()
                .sorted(Comparator.comparing((PolicySnapshot.Metadata p) -> !holds.containsKey(p.id()))
                        .thenComparing(p -> labels.get(p.id())))
                .map(p -> {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("policyId", p.id());
                    out.put("label", labels.get(p.id()));
                    out.put("destinationsBehind", holds.getOrDefault(p.id(), 0));
                    out.put("collectedAt", p.collectedAt());
                    return out;
                }).toList();
    }

    /** The oldest evidence used, and how much of it has no known time. */
    private static void ages(Map<String, Object> out, Computed computed) {
        List<Instant> snapshots = computed.used().values().stream()
                .map(p -> SourceReachReportBuilder.instant(p.collectedAt())).toList();
        out.put("oldestSnapshot", snapshots.stream().filter(Objects::nonNull).min(Comparator.naturalOrder())
                .map(Instant::toString).orElse(null));
        out.put("snapshotsUsed", snapshots.size());
        out.put("snapshotsOfUnknownAge", snapshots.stream().filter(Objects::isNull).count());
        out.put("oldestInventory", Stream.concat(computed.runs().values().stream().map(InventoryRun::collectedAt),
                computed.carried().values().stream()).filter(Objects::nonNull).min(Comparator.naturalOrder())
                .map(Instant::toString).orElse(null));
        out.put("firewallsWithoutInventory",
                computed.targets().stream().filter(id -> !computed.hasInventory(id)).count());
        out.put("firewallsInPolicies", computed.targets().size());
    }

    private static List<Map<String, Object>> unresolved(Computed computed, Map<String, String> labels, Masking mask) {
        return computed.noEntry().stream().map(none -> {
            // Where no network is known the choice is every firewall policy.
            List<String> all = none.why() == NoEntry.Why.POLICY_UNREADABLE ? List.of()
                    : none.candidates().isEmpty() ? computed.firewalls().stream().map(PolicySnapshot.Metadata::id).toList()
                            : none.candidates();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("source", mask.address(none.source()));
            out.put("why", none.why().name());
            out.put("message", SourceReachReportBuilder.why(none.why()));
            out.put("candidates", all.stream().limit(CANDIDATES).map(id -> {
                Map<String, Object> choice = new LinkedHashMap<>();
                choice.put("policyId", id);
                choice.put("label", labels.get(id));
                return choice;
            }).toList());
            out.put("moreCandidates", Math.max(0, all.size() - CANDIDATES));
            return out;
        }).toList();
    }
}
