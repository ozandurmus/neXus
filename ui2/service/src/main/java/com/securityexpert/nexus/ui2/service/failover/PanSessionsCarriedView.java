package com.securityexpert.nexus.ui2.service.failover;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository.Check;

/**
 * The "Sessions carried" line of a Palo Alto run (FAILOVER_EXECUTION_PAN_CONTRACT.md section 6 row 6 and section 10),
 * derived only from the run's own stored check 6 rows and their evidence: no new read, no recomputation of the verdict.
 *
 * <p>Check 6 compares two counts (pre: the active member's count; post: the new active's count, at least 80 % of it). It is
 * not proof that sessions survived, and the view never says so. The stored result is passed through; a count that cannot
 * be read back from the evidence (missing, not a whole number, a different read before and after) leaves both counts
 * null and a PASS or FAIL result UNKNOWN, never a guessed number.</p>
 *
 * <p>Shape: {@code {status, preCount, postCount, source, reason}}. {@code status} is PASS, FAIL, WARN, UNKNOWN or NOT_RUN
 * (no comparison was made: the run stopped before the post-check or has not reached it); {@code source} is
 * {@code "session meter"}, {@code "session info"} or null; {@code reason} is a closed word, set only for UNKNOWN.</p>
 */
final class PanSessionsCarriedView {
    static final String METER = "session meter", INFO = "session info";
    /** The reason words check 6 stores today, plus the one this view adds for evidence it cannot read back. */
    static final Set<String> REASONS = Set.of("not_collected", "mixed_sources", "field not found", "unrecognised field value");
    static final String EVIDENCE_UNREADABLE = "evidence_unreadable";
    private static final ObjectMapper JSON = new ObjectMapper();

    private PanSessionsCarriedView() {}

    static Map<String, Object> of(List<Check> checks) {
        var pre = rows(checks, "pre", 6);
        var post = rows(checks, "post", 6);
        var back = rows(checks, "post_return", 6);
        // The comparison is the post-check's; a later phase only matters when it stops the run on the same check.
        String preStatus = status(pre), postStatus = status(post), backStatus = status(back);
        boolean fromBack = "PASS".equals(postStatus) && !back.isEmpty() && !"PASS".equals(backStatus);
        List<Check> decisive = fromBack ? back : !post.isEmpty() ? post : pre;
        String stored = fromBack ? backStatus : !post.isEmpty() ? postStatus : preStatus;
        if (decisive.isEmpty() || (post.isEmpty() && "PASS".equals(stored))) return view("NOT_RUN", null, null, null, null);
        if ("UNKNOWN".equals(stored)) return view("UNKNOWN", null, null, null, reason(decisive));
        if (fromBack || post.isEmpty()) return view(stored, null, null, null, null);
        String former = activeOf(checks);
        String other = former == null ? null
            : post.stream().map(Check::memberRef).filter(m -> !m.equals(former)).distinct().findFirst().orElse(null);
        Long before = count(pre, former), after = count(post, other);
        String beforeSource = source(pre, former), afterSource = source(post, other);
        if (before == null || after == null || beforeSource == null || afterSource == null)
            return view("UNKNOWN", null, null, null, EVIDENCE_UNREADABLE);
        if (!beforeSource.equals(afterSource)) return view("UNKNOWN", null, null, null, "mixed_sources");
        return view(stored, before, after, afterSource, null);
    }

    private static Map<String, Object> view(String status, Long pre, Long post, String source, String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("status", status); m.put("preCount", pre); m.put("postCount", post); m.put("source", source); m.put("reason", reason);
        return m;
    }

    private static List<Check> rows(List<Check> checks, String phase, int no) {
        return checks.stream().filter(c -> c.checkNo() == no && phase.equals(c.phase())).toList();
    }

    /** The phase's stored result: one word when every row agrees, UNKNOWN when they differ or the word is not a known one. */
    private static String status(List<Check> rows) {
        if (rows.isEmpty()) return null;
        String first = rows.get(0).status();
        boolean same = rows.stream().allMatch(c -> java.util.Objects.equals(first, c.status()));
        return same && Set.of("PASS", "FAIL", "WARN").contains(first) ? first : "UNKNOWN";
    }

    /** The member that was active in the pre phase: the only one whose stored check 1 role says so, else null. */
    private static String activeOf(List<Check> checks) {
        var active = rows(checks, "pre", 1).stream().filter(c -> {
            JsonNode d = parse(c.derived());
            return d != null && "active".equals(d.path("role").asText().toLowerCase(java.util.Locale.ROOT));
        }).map(Check::memberRef).distinct().toList();
        return active.size() == 1 ? active.get(0) : null;
    }

    private static Check rowOf(List<Check> rows, String member) {
        if (member == null) return null;
        var own = rows.stream().filter(c -> member.equals(c.memberRef())).toList();
        return own.size() == 1 ? own.get(0) : null;
    }

    private static Long count(List<Check> rows, String member) {
        Check row = rowOf(rows, member);
        JsonNode d = row == null ? null : parse(row.derived());
        JsonNode n = d == null ? null : d.get("count");
        return n != null && n.isIntegralNumber() && n.canConvertToLong() && n.asLong() >= 0 ? n.asLong() : null;
    }

    /** A count that names its source ({@code session meter}) keeps it; a bare count is the show session info read. */
    private static String source(List<Check> rows, String member) {
        Check row = rowOf(rows, member);
        JsonNode d = row == null ? null : parse(row.derived());
        if (d == null || !d.has("count")) return null;
        JsonNode s = d.get("source");
        if (s == null || s.isNull()) return INFO;
        return METER.equals(s.asText()) ? METER : null;
    }

    private static String reason(List<Check> rows) {
        for (Check c : rows) {
            JsonNode d = parse(c.derived());
            String word = d == null ? "" : d.path("reason").asText();
            if (REASONS.contains(word)) return word;
        }
        return null;
    }

    private static JsonNode parse(String text) {
        try { return text == null ? null : JSON.readTree(text); } catch (IOException invalid) { return null; }
    }
}
