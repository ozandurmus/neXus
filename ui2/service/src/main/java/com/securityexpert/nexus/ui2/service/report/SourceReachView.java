package com.securityexpert.nexus.ui2.service.report;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachEvaluator;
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
import com.securityexpert.nexus.ui2.service.ipam.DcNetworkLookup;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.RouteFollower;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.Computed;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.Group;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.Masking;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder.NoEntry;

/**
 * The "Source reach" screen's answer: the same computation as SRC-01 ({@link SourceReachReportBuilder#compute}), written
 * as data for a matrix. Nothing is stored. A masked view gets the pseudonyms the SRC-01 report gives the same values.
 *
 * <p>Rows that need a named user are apart: after the others, with their own counts. An answer of every firewall that the
 * time does not finish comes in parts: it names the policies not compared and carries what the next part needs
 * ({@code evaluatedPolicyIds}, {@code resume}); the next part says the results as if all had been compared at once.</p>
 *
 * <p>A row's result is what {@link SourceReachFirewalls} makes of the firewalls the destination sits behind. Where none is
 * named it is {@link #overall}'s rule: never {@code PASSES} where an answer it depends on is not known. {@code tufin} holds
 * the accesses still to ask, as request lists of the access path report; a masked view gets their number only.</p>
 */
public final class SourceReachView {

    /** Threads one screen answer uses. */
    public static final int THREADS = SourceReachReportBuilder.THREADS;
    /** Rows one answer carries; the counts cover every computed row. */
    static final int SCREEN_ROWS = 1000;
    /** Choices offered where the inventory names no entry policy. */
    private static final int CANDIDATES = 10;

    private SourceReachView() {
    }

    /** The time of a screen computation is over; a checkpoint throws it. */
    public static final class TimeUp extends RuntimeException {
        public TimeUp() {
            super(null, null, false, false);
        }
    }

    /** What an earlier part of an all-firewalls answer says: the policies it compared and its {@code resume}. */
    public record Earlier(Set<String> answeredPolicies, String resume) {
    }

    /**
     * What a later part cannot know without the earlier ones: how they grouped the sources and which rows some compared
     * firewall did not let pass. {@code rows} tells whether the rows are still the same ones.
     */
    private record Resume(String rows, List<Integer> groups, BitSet open) {

        private static final Pattern FORM = Pattern.compile("v1\\.([0-9a-f]{64})\\.([0-9]{1,4}(?:,[0-9]{1,4})*)\\.([A-Za-z0-9_-]*)");

        static Resume parse(String text) {
            var found = text == null ? null : FORM.matcher(text);
            if (found == null || !found.matches()) return null;
            try {
                return new Resume(found.group(1), Arrays.stream(found.group(2).split(",")).map(Integer::valueOf).toList(),
                        BitSet.valueOf(Base64.getUrlDecoder().decode(found.group(3))));
            } catch (IllegalArgumentException unreadable) {
                return null;
            }
        }

        String text() {
            return "v1." + rows + "." + groups.stream().map(String::valueOf).collect(Collectors.joining(",")) + "."
                    + Base64.getUrlEncoder().withoutPadding().encodeToString(open.toByteArray());
        }
    }

    /** The access path run ids of a request; {@code null}: not that. */
    public static List<String> runIds(String text) {
        return SourceReachFirewalls.runIds(text);
    }

    /**
     * @param policyId   the chosen entry policy; {@code null}: found from the inventory
     * @param checkpoint run between the steps of the computation; throwing from it ends it
     */
    public static Map<String, Object> of(SourceReachReportBuilder.Source source, List<DeviceSummaryRecord> listed,
            String sourceAddresses, String policyId, boolean masked, Instant now, Runnable checkpoint) {
        return of(source, listed, sourceAddresses, policyId, List.of(), masked, now, checkpoint);
    }

    /** As above, with the answers of the access path runs that asked Tufin. */
    public static Map<String, Object> of(SourceReachReportBuilder.Source source, List<DeviceSummaryRecord> listed,
            String sourceAddresses, String policyId, List<String> tufinRuns, boolean masked, Instant now,
            Runnable checkpoint) {
        return of(source, listed, sourceAddresses, policyId, tufinRuns, masked, true, 1, now, checkpoint);
    }

    /**
     * The screen's answer.
     *
     * @param allFirewalls {@code true}: every row against every firewall policy; {@code false}, the first answer: each row
     *                     against the firewalls on its known path only, the policies not read are named
     * @param threads      policies read and compared at a time, at most {@link SourceReachReportBuilder#THREADS}
     */
    public static Map<String, Object> of(SourceReachReportBuilder.Source source, List<DeviceSummaryRecord> listed,
            String sourceAddresses, String policyId, List<String> tufinRuns, boolean masked, boolean allFirewalls,
            int threads, Instant now, Runnable checkpoint) {
        return of(source, listed, sourceAddresses, policyId, tufinRuns, masked, allFirewalls, threads, now, checkpoint,
                () -> false, null);
    }

    /**
     * The same, in parts where {@code allFirewalls} and the time for comparing runs out.
     *
     * @param late    whether the time for comparing is over; each part compares at least one more policy
     * @param earlier {@code null} for the first part
     */
    public static Map<String, Object> of(SourceReachReportBuilder.Source source, List<DeviceSummaryRecord> listed,
            String sourceAddresses, String policyId, List<String> tufinRuns, boolean masked, boolean allFirewalls,
            int threads, Instant now, Runnable timeLimit, BooleanSupplier late, Earlier earlier) {
        Resume resume = earlier == null ? null : Resume.parse(earlier.resume());
        if (earlier != null && (resume == null || !allFirewalls)) {
            throw new ReportService.Refusal(400, "BAD_REQUEST", "Not the rest of an all-firewalls answer");
        }
        Set<String> answered = earlier == null ? Set.of() : earlier.answeredPolicies();
        // Once every firewall that could be is compared, writing the answer is not cut off any more.
        boolean[] writing = {false};
        Runnable checkpoint = () -> {
            if (!writing[0]) timeLimit.run();
        };
        int workers = Math.min(threads, SourceReachReportBuilder.THREADS);
        SourceReachReportBuilder.Located located =
                SourceReachReportBuilder.locate(source, sourceAddresses, policyId, listed, checkpoint);
        Masking mask = masked ? source.masking() : Masking.NONE;
        Map<String, String> labels = SourceReachReportBuilder.labels(located.catalog(), located.devices(), mask);

        TopologyGraph graph = source.topology().orElse(null);
        RouteFollower follower = graph == null ? null : new RouteFollower(graph, now, RouteFollower.DEFAULT_WALKS);
        SourceReachPaths.UnitPolicies unitPolicies = graph == null ? SourceReachPaths.UnitPolicies.NONE
                : SourceReachPaths.unitPolicies(graph, located.firewalls(), located.runs()::get, located.virtualSystems());
        DcNetworkLookup table = null;
        boolean tableUnread = false;
        try {
            table = source.dataCenterTable().orElse(null);
        } catch (RuntimeException unreadable) {
            tableUnread = true;
        }
        SourceReachTufin tufin = new SourceReachTufin(source.tufinAnswers(tufinRuns),
                () -> SourceReachReportBuilder.tufinRules(source, located.firewalls(), workers, checkpoint));
        SourceReachFirewalls firewalls = new SourceReachFirewalls(unitPolicies, located.networks(), table, tufin, labels,
                mask);

        // A route is walked once: what a row is compared with and what the answer says of it come from the same lines.
        Map<List<String>, List<SourceReachPaths.Line>> walked = new HashMap<>();
        SourceReachReportBuilder.Walked lineOf = (entry, from, ofRows) -> walked.computeIfAbsent(List.of(entry, from),
                k -> SourceReachReportBuilder.lines(follower, unitPolicies.byUnit(), entry, from, ofRows));
        SourceReachFirewalls onPath = new SourceReachFirewalls(unitPolicies, located.networks(), table, tufin, labels, mask);
        SourceReachReportBuilder.Needs needs = (entry, from, ofRows) -> {
            List<Set<String>> out = new ArrayList<>();
            ofRows.forEach(row -> out.add(new LinkedHashSet<>()));
            for (SourceReachPaths.Line line : lineOf.lines(entry, from, ofRows)) {
                checkpoint.run();
                Row row = ofRows.get(line.row());
                if (row.state() == RowState.COMPARED) out.get(line.row()).addAll(onPath.mayAsk(entry, from, row, line));
            }
            return out;
        };
        List<String> entered = located.pasted().sources().stream()
                .filter(s -> located.byEntry().values().stream().anyMatch(list -> list.contains(s))).toList();
        Map<String, Integer> previousGroups = new HashMap<>();
        for (int i = 0; resume != null && i < Math.min(entered.size(), resume.groups().size()); i++) {
            previousGroups.put(entered.get(i), resume.groups().get(i));
        }
        Computed computed = SourceReachReportBuilder.evaluate(source, located, now, SourceReachEvaluator.MAX_ROWS, needs,
                workers, checkpoint,
                allFirewalls ? new SourceReachReportBuilder.Partial(answered, previousGroups, late) : null);
        writing[0] = allFirewalls;
        if (allFirewalls) firewalls.notEvaluated(Set.copyOf(computed.notEvaluated()));

        // Where each source's rows start in the bits of a resume, and which rows these are.
        Map<String, Integer> offsets = new HashMap<>();
        List<Integer> groupOf = new ArrayList<>();
        MessageDigest digest = sha256();
        int offset = 0;
        for (String text : entered) {
            for (int g = 0; g < computed.groups().size(); g++) {
                Group group = computed.groups().get(g);
                if (!group.sources().contains(text)) continue;
                offsets.put(text, offset);
                offset += group.rows().size();
                groupOf.add(g);
                StringBuilder rowsOfSource = new StringBuilder(group.entry().metadata().id()).append('\n');
                group.rows().forEach(r -> rowsOfSource.append(r.entryRule().ruleId()).append('|').append(r.state())
                        .append('|').append(r.needsUser()).append('|').append(r.services()).append('\n'));
                digest.update(rowsOfSource.toString().getBytes(StandardCharsets.UTF_8));
            }
        }
        String sameRows = HexFormat.of().formatHex(digest.digest());
        if (resume != null && !resume.rows().equals(sameRows)) {
            throw new ReportService.Refusal(409, "SOURCE_REACH_CHANGED",
                    "The stored policies changed since the first part of this answer. Press Show again.");
        }
        BitSet open = resume == null ? new BitSet() : (BitSet) resume.open().clone();
        for (Group group : computed.groups()) {
            for (String text : group.sources()) {
                for (int r = 0; r < group.rows().size(); r++) {
                    if (group.rows().get(r).others().stream().anyMatch(c -> c.value() != CellValue.PASSES)) {
                        open.set(offsets.get(text) + r);
                    }
                }
            }
        }

        // Index 0: rows the source address decides; index 1: rows that also need a user.
        List<Map<String, Integer>> results = List.of(new HashMap<>(), new HashMap<>());
        List<Map<String, Integer>> whyUnknown = List.of(new HashMap<>(), new HashMap<>());
        int[] notCompared = {0, 0};
        int[] moreRows = {0, 0};
        int userRows = 0;
        Map<String, Integer> holds = new HashMap<>();
        Map<Cell, Integer> cellIndex = new HashMap<>();
        List<Map<String, Object>> cells = new ArrayList<>();
        List<Map<String, Object>> rows = new ArrayList<>();
        List<Map<String, Object>> groups = new ArrayList<>();
        var followed = SourceReachReportBuilder.follow(computed, lineOf);
        for (var same : followed) {
            Group group = same.group();
            groups.add(group(group, same.sources(), group.entry().metadata().id(), labels, mask));
            userRows += (int) group.rows().stream().filter(Row::needsUser).count() + group.userRowsLeftOut();
        }
        // The rows the source address decides first, over every source; then the ones that also need a user.
        for (int apart = 0; apart < 2; apart++) {
          for (int g = 0; g < followed.size(); g++) {
            checkpoint.run();
            Group group = followed.get(g).group();
            String entry = group.entry().metadata().id();
            int from = offsets.get(followed.get(g).sources().get(0));
            Map<Integer, List<SourceReachPaths.Line>> lines = new HashMap<>();
            followed.get(g).lines().forEach(l -> lines.computeIfAbsent(l.row(), k -> new ArrayList<>()).add(l));
            for (List<Integer> indexes : SourceReachReportBuilder.byRule(group, apart == 1)) {
                for (int index : indexes) {
                    Row row = group.rows().get(index);
                    Set<String> unknownBecause = new LinkedHashSet<>();
                    Set<String> values = new LinkedHashSet<>();
                    Set<String> holding = new LinkedHashSet<>();
                    Set<String> crossed = new LinkedHashSet<>();
                    Set<String> notes = new LinkedHashSet<>();
                    for (SourceReachPaths.Line line : lines.getOrDefault(index, List.of())) {
                        if (row.state() != RowState.COMPARED) continue;
                        var resolved = firewalls.resolve(group, followed.get(g).sources().get(0), line);
                        String value = value(resolved.result(), row, entry,
                                comparedWithAll(row, entry, computed, answered) && !resolved.finding().untied(),
                                open.get(from + index));
                        values.add(value);
                        if (CellValue.UNKNOWN.name().equals(value)) unknownBecause.addAll(reasons(row, resolved));
                        String behind = behind(resolved, entry, firewalls);
                        holding.add(behind);
                        crossed.addAll(resolved.finding().policies());
                        notes.add(note(resolved, behind, entry, labels));
                        if (line.problem() == SourceReachPaths.Problem.ENTRY_NOT_IN_TOPOLOGY
                                && unitPolicies.policyWhy().containsKey(entry)) {
                            notes.add("Path not followed: " + firewalls.problemWords(line.problem(), entry));
                        }
                        firewalls.unitReasons(line, entry).forEach(why -> notes.add("Rules not known on the path: " + why));
                    }
                    String result = combine(values);
                    String sitsBehind = holding.size() == 1 ? holding.iterator().next() : null;
                    if (sitsBehind == null) holding.stream().filter(Objects::nonNull).forEach(crossed::add);
                    else crossed.remove(sitsBehind);
                    crossed.remove(entry);
                    if (result == null) notCompared[apart]++;
                    else results.get(apart).merge(result, 1, Integer::sum);
                    if (CellValue.UNKNOWN.name().equals(result)) {
                        for (String reason : unknownBecause) whyUnknown.get(apart).merge(reason, 1, Integer::sum);
                    }
                    if (sitsBehind != null) holds.merge(sitsBehind, 1, Integer::sum);
                    if (rows.size() >= SCREEN_ROWS) {
                        moreRows[apart]++;
                        continue;
                    }
                    List<Integer> others = new ArrayList<>();
                    for (Cell cell : row.others()) others.add(cell(cell, cellIndex, cells, mask));
                    Map<String, Object> line = rule(row.entryRule(), mask);
                    line.put("group", g);
                    line.put("sourceProven", row.sourceProven());
                    line.put("needsUser", row.needsUser());
                    line.put("destination", SourceReachReportBuilder.destination(mask, row.destination()));
                    line.put("addresses", SourceReachReportBuilder.addresses(mask, row.addresses()));
                    line.put("services", row.services());
                    line.put("state", row.state().name());
                    line.put("result", result);
                    line.put("behind", sitsBehind);
                    line.put("crossed", List.copyOf(crossed));
                    line.put("firewallNote", notes.isEmpty() ? null : String.join("; ", notes));
                    line.put("entry", row.entry() == null ? null : cell(row.entry(), cellIndex, cells, mask));
                    line.put("others", others);
                    rows.add(line);
                }
            }
          }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("computedAt", now.toString());
        out.put("limitation", SourceReachResult.LIMITATION);
        out.put("counts", counts(results.get(0), notCompared[0], whyUnknown.get(0)));
        Map<String, Object> userCounts = counts(results.get(1), notCompared[1], whyUnknown.get(1));
        userCounts.put("rows", userRows);
        out.put("userCounts", userCounts);
        ages(out, computed);
        out.put("columns", columns(computed, labels, holds));
        out.put("groups", groups);
        out.put("rows", rows);
        out.put("cells", cells);
        out.put("moreRows", moreRows[0]);
        out.put("userMoreRows", moreRows[1]);
        Map<String, Object> asked = new LinkedHashMap<>();
        asked.put("accesses", firewalls.unasked().size());
        // The request lists carry real addresses, and a masked session starts no run.
        asked.put("requests", masked ? List.of() : firewalls.requests());
        asked.put("beyondLimit", firewalls.beyondLimit());
        asked.put("answered", tufin.answered());
        asked.put("failed", tufin.failed());
        out.put("tufin", asked);
        out.put("dataCenterTableUnread", tableUnread);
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
        out.put("allFirewalls", allFirewalls);
        out.put("policiesNotEvaluated", computed.notEvaluated().stream().map(labels::get).sorted().toList());
        if (allFirewalls && !computed.notEvaluated().isEmpty()) {
            out.put("evaluatedPolicyIds", Stream.concat(answered.stream(), computed.compared().stream())
                    .filter(id -> computed.firewalls().stream().anyMatch(p -> p.id().equals(id))).distinct().sorted()
                    .toList());
            out.put("resume", new Resume(sameRows, groupOf, open).text());
        }
        return out;
    }

    // ------------------------------------------------------------------ what the firewalls make of a row

    /** Whether every other firewall policy that could be read was compared, in this part or an earlier one. */
    private static boolean comparedWithAll(Row row, String entry, Computed computed, Set<String> answered) {
        Set<String> here = row.others().stream().map(Cell::policyId).collect(Collectors.toSet());
        return computed.firewalls().stream().map(PolicySnapshot.Metadata::id)
                .filter(id -> !id.equals(entry) && !computed.unavailable().contains(id))
                .allMatch(id -> here.contains(id) || answered.contains(id));
    }

    /** @param openElsewhere some compared firewall, in this part or an earlier one, does not let all of the row pass */
    private static String value(SourceReachPaths.Result result, Row row, String entry, boolean comparedWithAll,
            boolean openElsewhere) {
        return switch (result) {
            case WORKS -> CellValue.PASSES.name();
            case PARTLY, BLOCKED, NO_OTHER_FIREWALL, NOT_THROUGH_ENTRY, TO_BE_CHECKED -> result.name();
            case RULES_UNKNOWN, NOT_COMPARED -> CellValue.UNKNOWN.name();
            // No firewall is named: the entry policy's answer only where no other one can change it.
            // While firewalls are not evaluated, only the entry policy's own block is known to hold.
            case PATH_NOT_KNOWN, NOT_COMPUTED -> row.entry().value() == CellValue.BLOCKED ? CellValue.BLOCKED.name()
                    : comparedWithAll && !openElsewhere ? overall(row, entry, null).name() : CellValue.UNKNOWN.name();
        };
    }

    /** Why one line of a row is not known: the entry policy's reasons, else those of the firewalls on the way. */
    private static List<String> reasons(Row row, SourceReachFirewalls.Resolved resolved) {
        if (row.entry().value() == CellValue.UNKNOWN) return row.entry().reasons();
        List<String> out = resolved.judged().stream().flatMap(j -> j.decisions().stream())
                .filter(d -> d.value() == CellValue.UNKNOWN).flatMap(d -> d.reasons().stream()).distinct().toList();
        return out.isEmpty() ? List.of("the firewall in front of the destination is not known") : out;
    }

    private static Map<String, Object> counts(Map<String, Integer> results, int notCompared, Map<String, Integer> why) {
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("reachable", results.getOrDefault("PASSES", 0) + results.getOrDefault("NO_OTHER_FIREWALL", 0));
        counts.put("partly", results.getOrDefault("PARTLY", 0));
        counts.put("blocked", results.getOrDefault("BLOCKED", 0));
        counts.put("undecided", results.getOrDefault("UNKNOWN", 0));
        counts.put("notCompared", notCompared);
        if (results.containsKey("TO_BE_CHECKED")) counts.put("toBeChecked", results.get("TO_BE_CHECKED"));
        if (results.containsKey("NOT_THROUGH_ENTRY")) counts.put("notThroughEntry", results.get("NOT_THROUGH_ENTRY"));
        // The two most frequent reasons of the rows that are not known, each with its rows.
        counts.put("reasons", why.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .limit(2).map(e -> {
                    Map<String, Object> reason = new LinkedHashMap<>();
                    reason.put("reason", e.getKey());
                    reason.put("rows", e.getValue());
                    return reason;
                }).toList());
        return counts;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** One row whose destination the routes split: only what holds on every part is stated. */
    private static String combine(Set<String> values) {
        if (values.size() <= 1) return values.isEmpty() ? null : values.iterator().next();
        if (values.contains("TO_BE_CHECKED") || values.contains("NOT_THROUGH_ENTRY")) return "TO_BE_CHECKED";
        if (values.contains(CellValue.UNKNOWN.name())) return CellValue.UNKNOWN.name();
        return Set.of("PASSES", "NO_OTHER_FIREWALL").containsAll(values) ? "PASSES" : "PARTLY";
    }

    /** The policy of the firewall the destination sits behind; {@code null}: none is named, or the sources disagree. */
    private static String behind(SourceReachFirewalls.Resolved resolved, String entry, SourceReachFirewalls firewalls) {
        var found = resolved.finding();
        if (found.kind() != SourceReachFirewalls.Kind.FIREWALLS) return null;
        if (found.by() != SourceReachFirewalls.By.ROUTE_WALK) {
            return found.policies().isEmpty() ? entry : found.policies().get(found.policies().size() - 1);
        }
        Set<String> last = new LinkedHashSet<>();
        for (var judged : resolved.judged()) {
            last.add(judged.way().units().stream().filter(u -> !u.routingOnly()).reduce((first, second) -> second)
                    .map(u -> firewalls.policyOf(u.nodeId(), entry)).orElse(null));
        }
        return last.size() == 1 ? last.iterator().next() : null;
    }

    private static String note(SourceReachFirewalls.Resolved resolved, String behind, String entry,
            Map<String, String> labels) {
        var found = resolved.finding();
        if (resolved.check() != null && resolved.check().contradicts()) {
            return "To be checked: the route walk and the data center network table name different firewalls";
        }
        if (found.by() != SourceReachFirewalls.By.ROUTE_WALK) return "Firewall in front: " + found.words();
        if (found.kind() != SourceReachFirewalls.Kind.FIREWALLS || behind == null) return "Firewall in front: not known";
        return (behind.equals(entry) ? "Behind the entry firewall"
                : "Behind " + labels.getOrDefault(behind, "a firewall whose policy could not be read")) + ", by the route walk";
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
        String layers = SourceReachReportBuilder.layerWords(cell, mask);
        if (!layers.isEmpty()) out.put("layerWords", layers);
        out.put("ports", cell.ports().stream().map(result -> {
            Map<String, Object> port = new LinkedHashMap<>();
            port.put("verdict", result.verdict().name());
            port.put("ports", result.ports());
            port.put("addresses", SourceReachReportBuilder.addresses(mask, result.addresses()));
            port.put("reason", com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.projectedReason(result.reason(), mask::section));
            port.put("rule", result.rule() == null ? null : rule(result.rule(), mask));
            return port;
        }).toList());
        cells.add(out);
        index.put(cell, cells.size() - 1);
        return cells.size() - 1;
    }

    private static Map<String, Object> group(Group group, List<String> sources, String entry, Map<String, String> labels,
            Masking mask) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sources", sources.stream().map(mask::address).toList());
        out.put("entryPolicyId", entry);
        out.put("entryPolicy", labels.get(entry));
        out.put("entryRules", group.entryRules());
        out.put("destinationAnyRules", group.destinationAny());
        out.put("destinationsNotComputed", group.rowsLeftOut());
        out.put("userEntryRules", group.userEntryRules());
        out.put("userDestinationAnyRules", group.userDestinationAny());
        out.put("userDestinationsNotComputed", group.userRowsLeftOut());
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
