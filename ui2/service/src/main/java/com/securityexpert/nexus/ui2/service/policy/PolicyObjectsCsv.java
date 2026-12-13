package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;

/**
 * The Objects tab's filtered list as a CSV file (backlog policy_collection_gaps__policy_objects_csv): one row per object the
 * list matches, in the list's order, unpaged, up to {@link #MAX_ROWS}. It carries only closed or opaque cells (no member list,
 * no value, no address) and adds no semantics: every cell says what the list row says. A usage that is not known stays UNKNOWN
 * (never NO), a usage count that is not proven complete is printed as a lower bound ({@code 3+}), and an object without a
 * schedule leaves the schedule-state cells empty (never "expired", never "unknown"). The last two columns say whether the schedule
 * repeats (YES / NO, UNKNOWN when it is unreadable, empty without a schedule) and, only for a state that is UNKNOWN because the
 * device time zone is not stored, the closed word ZONE_UNKNOWN. Cells are written by
 * {@link PolicyQueryService#csvCell} (the formula guard); there is no second escaper. The body is already masked for a masked caller.
 */
final class PolicyObjectsCsv {
    private PolicyObjectsCsv() {}
    /** A technical bound on the file, not a policy refusal: above it the file ends with {@link #cappedLine} and the response says so. */
    static final int MAX_ROWS = 20_000;
    static final String HEADER = "Container,Object name,Type,Resolution status,Unused,Used by rules,Used by groups,Usage count is,Empty group,"
        + "Single member,Duplicate set,Members,Schedule,Schedule state,Expiring,Days left,Time zone known,Schedule evaluated at,"
        + "Schedule recurring,Schedule status basis\r\n";

    /** The file and whether more objects matched than it holds. */
    record Result(byte[] body, boolean capped) {}

    static String cappedLine(int cap) { return "capped at " + cap + " objects; narrow the filters"; }

    /**
     * @param body    {@code containerName} (absent when unknown) and {@code objects} (the written rows, in list order)
     * @param matched how many objects matched the filters (the rows written never exceed {@code cap})
     */
    static Result render(Map<String, Object> body, int matched, int cap) {
        String container = body.get("containerName") instanceof String name && !name.isEmpty() ? name : "UNKNOWN";
        StringBuilder csv = new StringBuilder(HEADER);
        if (body.get("objects") instanceof List<?> rows) for (Object r : rows) {
            if (r instanceof Map<?, ?> row) csv.append(row(container, row)).append("\r\n");
        }
        boolean capped = matched > cap;
        if (capped) csv.append(PolicyQueryService.csvCell(cappedLine(cap))).append("\r\n");
        return new Result(csv.toString().getBytes(StandardCharsets.UTF_8), capped);
    }

    private static String row(String container, Map<?, ?> row) {
        boolean complete = Boolean.TRUE.equals(row.get("usageComplete"));
        Map<?, ?> state = row.get("scheduleState") instanceof Map<?, ?> m ? m : null;
        boolean expiring = state != null && Boolean.TRUE.equals(state.get("expiring"));
        var fields = Arrays.asList(container, text(row.get("name")), text(row.get("type")), text(row.get("status")),
            tri(row.get("unused")), count(row.get("ruleCount"), complete), count(row.get("groupCount"), complete), complete ? "COMPLETE" : "LOWER BOUND",
            tri(row.get("emptyGroup")), tri(row.get("singleMember")), text(row.get("duplicateId")), members(row),
            state == null ? "none" : "defined", state == null ? "" : text(state.get("status")),
            state == null ? "" : tri(state.get("expiring")), expiring ? (state.get("daysLeft") instanceof Number n ? String.valueOf(n.longValue()) : "UNKNOWN") : "",
            state == null ? "" : tri(state.get("timezoneKnown")), state == null ? "" : text(state.get("asOf")),
            state == null ? "" : tri(state.get("recurring")), state == null ? "" : statusBasis(state.get("statusBasis")));
        return fields.stream().map(PolicyQueryService::csvCell).collect(Collectors.joining(","));
    }

    /** The one closed reason word of a state that is UNKNOWN only because the device time zone is not stored; any other value prints nothing. */
    private static String statusBasis(Object value) { return PolicyScheduleState.ZONE_UNKNOWN.equals(value) ? PolicyScheduleState.ZONE_UNKNOWN : ""; }
    /** YES / NO for a boolean; a value that is not a boolean (the list's null) is UNKNOWN, never NO. */
    private static String tri(Object value) { return value instanceof Boolean b ? (b ? "YES" : "NO") : "UNKNOWN"; }
    /** The count as the list shows it; not proven complete, it is a lower bound and says so with a trailing plus. */
    private static String count(Object value, boolean complete) {
        if (!(value instanceof Number n)) return "UNKNOWN";
        return n.longValue() + (complete ? "" : "+");
    }
    /** The member count of a row that has a member list; an empty group is 0; any other object has none. */
    private static String members(Map<?, ?> row) {
        if (row.get("memberCount") instanceof Number n) return String.valueOf(n.longValue());
        return Boolean.TRUE.equals(row.get("emptyGroup")) ? "0" : "";
    }
    private static String text(Object value) { return value == null ? "" : String.valueOf(value); }
}
