package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.ChainRevision;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.*;

/**
 * The pure rules of the Policy Change Investigation, slice 1 (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md, FROZEN --
 * PO APPROVED 2026-12-16): the request and its half-open interval in an IANA zone (section 3), the per-row time placement
 * (section 6), the attribution grade (section 5), and the replay of unchanged context (section 7.1). No I/O: the service feeds
 * stored rows in, so every rule is testable on synthetic rows. Identifiers and actor values are compared by exact equality,
 * never cast, trimmed or case-folded (AGENTS.md identity law).
 */
public final class PolicyChangeInvestigation {
    private PolicyChangeInvestigation() {}

    // ------------------------------------------------------------------ closed vocabularies (contract sections 5, 6, 7)

    public static final String AUDIT_MATCHED = "AUDIT_MATCHED";
    public static final String AUDIT_SUBMITTED_PENDING = "AUDIT_SUBMITTED_PENDING";
    public static final String AUDIT_AMBIGUOUS = "AUDIT_AMBIGUOUS";
    public static final String LAST_MODIFIER_ONLY = "LAST_MODIFIER_ONLY";
    public static final String NOT_ATTRIBUTABLE = "NOT_ATTRIBUTABLE";
    public static final String UNKNOWN = "UNKNOWN";
    public static final List<String> GRADES = List.of(AUDIT_MATCHED, AUDIT_SUBMITTED_PENDING, AUDIT_AMBIGUOUS, LAST_MODIFIER_ONLY,
        NOT_ATTRIBUTABLE, UNKNOWN);
    /** Grades whose actor is a picker value (section 5.3); AUDIT_AMBIGUOUS candidate names never are. */
    public static final Set<String> ATTRIBUTED_GRADES = Set.of(AUDIT_MATCHED, AUDIT_SUBMITTED_PENDING, LAST_MODIFIER_ONLY);

    public static final String OK = "OK";
    public static final String TIME_UNCERTAIN = "TIME_UNCERTAIN";
    public static final String TIME_INCONSISTENT = "TIME_INCONSISTENT";
    public static final String STALE_VENDOR_STAMP = "STALE_VENDOR_STAMP";
    public static final String VENDOR_DATE_ONLY = "VENDOR_DATE_ONLY";
    public static final List<String> TIME_STATUSES = List.of(OK, TIME_UNCERTAIN, TIME_INCONSISTENT, STALE_VENDOR_STAMP, VENDOR_DATE_ONLY);
    public static final String VENDOR_STAMP = "VENDOR_STAMP";
    public static final String OBSERVED_AT_COLLECTION = "OBSERVED_AT_COLLECTION";
    public static final String LOWER_BOUND_CONSERVATIVE = "LOWER_BOUND_CONSERVATIVE";
    public static final String LOWER_BOUND_UNKNOWN = "UNKNOWN";

    public static final String REPLAYED = "REPLAYED";
    public static final String FROM_BASELINE = "FROM_BASELINE";
    public static final String INCONSISTENT = "INCONSISTENT";
    public static final String UNAVAILABLE = "UNAVAILABLE";
    public static final String NOT_EVALUATED_BUDGET = "NOT_EVALUATED_BUDGET";
    public static final Set<String> CONTEXT_STATUSES = Set.of(REPLAYED, FROM_BASELINE, INCONSISTENT, UNAVAILABLE, NOT_EVALUATED_BUDGET);

    public static final String CHANGED = "CHANGED";
    public static final String UNCHANGED = "UNCHANGED";
    public static final Set<String> FIELD_STATUSES = Set.of(CHANGED, UNCHANGED, UNAVAILABLE);

    public static final String CHECK_POINT = "check_point";
    public static final String PALO_ALTO = "palo_alto";
    public static final Set<String> VENDORS = Set.of(CHECK_POINT, PALO_ALTO);
    public static final Set<String> CHANGE_TYPES = Set.of("added", "modified", "removed");

    /** PCI-Q6 and PCI-Q7 (PO 2026-12-16). */
    public static final int MAX_SPAN_DAYS = 31;
    public static final int MAX_POLICIES = 20;
    public static final int MAX_CHAINS = 2000;
    public static final int MAX_ACTORS = 50;
    public static final Duration FALLBACK_HORIZON = Duration.ofHours(24);

    /** Text the history trigger writes for a reference its objects map did not resolve (V120 fn_policy_history_fields). */
    public static final String UNRESOLVED_OBJECT = "Unresolved object";

    // ------------------------------------------------------------------ request (section 3)

    /** A refused request: {@code code} is the closed error word of the 400 answer. */
    public static final class InvalidRequest extends IllegalArgumentException {
        private final String code;
        public InvalidRequest(String code) { super(code); this.code = code; }
        public String code() { return code; }
    }

    public static final String INVALID_FILTERS = "INVALID_INVESTIGATION_FILTERS";
    public static final String LOCAL_TIME_NOT_IN_ZONE = "LOCAL_TIME_NOT_IN_ZONE";
    public static final String LOCAL_TIME_AMBIGUOUS = "LOCAL_TIME_AMBIGUOUS";
    public static final String RANGE_EXCEEDS_BUDGET = "RANGE_EXCEEDS_BUDGET";
    public static final String POLICY_SCOPE_EXCEEDS_BUDGET = "POLICY_SCOPE_EXCEEDS_BUDGET";

    /** One parsed run. Single-valued filters are null when not given. */
    public record Request(Instant start, Instant end, ZoneId zone, List<String> policies, List<String> actors, String vendor,
            String changeType, String grade, String field, String timeStatus, boolean includeInitial) {
        public Request { policies = List.copyOf(policies); actors = List.copyOf(actors); }
        /** The closed filter words as stored in the access row ({@code filters} JSONB; V395 allows exactly these keys). */
        public Map<String, Object> filters() {
            Map<String, Object> out = new TreeMap<>();
            if (vendor != null) out.put("vendor", vendor);
            if (changeType != null) out.put("changeType", changeType);
            if (grade != null) out.put("grade", grade);
            if (field != null) out.put("field", field);
            if (timeStatus != null) out.put("timeStatus", timeStatus);
            out.put("includeInitial", includeInitial);
            return out;
        }
    }

    private static final java.util.regex.Pattern LOCAL = java.util.regex.Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2})?");
    private static final java.util.regex.Pattern OFFSET = java.util.regex.Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2})?(?:Z|[+-]\\d{2}:\\d{2})");
    /** An IANA region id ({@code Area/Location...}) or exactly {@code UTC}; fixed offsets and abbreviations are refused. */
    private static final java.util.regex.Pattern REGION = java.util.regex.Pattern.compile("UTC|[A-Za-z]+(?:/[A-Za-z0-9_+-]+)+");

    public static Request parse(String start, String end, String zone, List<String> policies, List<String> actors, String vendor,
            String changeType, String grade, String field, String timeStatus, boolean includeInitial) {
        ZoneId zoneId = zone(zone);
        Instant from = instant(start, zoneId), to = instant(end, zoneId);
        if (!from.isBefore(to)) throw new InvalidRequest(INVALID_FILTERS);
        if (Duration.between(from, to).compareTo(Duration.ofDays(MAX_SPAN_DAYS)) > 0) throw new InvalidRequest(RANGE_EXCEEDS_BUDGET);
        List<String> policyIds = policies == null ? List.of() : policies.stream().filter(p -> p != null && !p.isEmpty()).distinct().toList();
        if (policyIds.isEmpty()) throw new InvalidRequest(INVALID_FILTERS);
        if (policyIds.size() > MAX_POLICIES) throw new InvalidRequest(POLICY_SCOPE_EXCEEDS_BUDGET);
        if (policyIds.stream().anyMatch(p -> p.length() > 256)) throw new InvalidRequest(INVALID_FILTERS);
        List<String> actorValues = actors == null ? List.of() : actors.stream().filter(a -> a != null && !a.isEmpty()).distinct().toList();
        if (actorValues.size() > MAX_ACTORS || actorValues.stream().anyMatch(a -> a.length() > 256)) throw new InvalidRequest(INVALID_FILTERS);
        return new Request(from, to, zoneId, policyIds, actorValues, closed(vendor, VENDORS), closed(changeType, CHANGE_TYPES),
            closed(grade, new HashSet<>(GRADES)), closed(field, PolicyChangesService.FIELDS), closed(timeStatus, new HashSet<>(TIME_STATUSES)),
            includeInitial);
    }

    static ZoneId zone(String zone) {
        if (zone == null || !REGION.matcher(zone).matches() || !ZoneId.getAvailableZoneIds().contains(zone)) throw new InvalidRequest(INVALID_FILTERS);
        try {
            ZoneId id = ZoneId.of(zone);
            if (id instanceof ZoneOffset) throw new InvalidRequest(INVALID_FILTERS);
            return id;
        } catch (DateTimeException invalid) { throw new InvalidRequest(INVALID_FILTERS); }
    }

    /**
     * A bound in {@code zone}: a local date-time without offset must exist exactly once in the zone (a DST gap is
     * {@code LOCAL_TIME_NOT_IN_ZONE}, a DST overlap {@code LOCAL_TIME_AMBIGUOUS}); an explicit offset must be one the zone
     * uses at that local time, and picks one side of an overlap. Never shifted silently.
     */
    static Instant instant(String text, ZoneId zone) {
        if (text == null) throw new InvalidRequest(INVALID_FILTERS);
        try {
            if (LOCAL.matcher(text).matches()) {
                LocalDateTime local = LocalDateTime.parse(text);
                List<ZoneOffset> offsets = zone.getRules().getValidOffsets(local);
                if (offsets.isEmpty()) throw new InvalidRequest(LOCAL_TIME_NOT_IN_ZONE);
                if (offsets.size() > 1) throw new InvalidRequest(LOCAL_TIME_AMBIGUOUS);
                return local.toInstant(offsets.get(0));
            }
            if (OFFSET.matcher(text).matches()) {
                OffsetDateTime at = OffsetDateTime.parse(text);
                if (!zone.getRules().isValidOffset(at.toLocalDateTime(), at.getOffset())) throw new InvalidRequest(LOCAL_TIME_NOT_IN_ZONE);
                return at.toInstant();
            }
        } catch (DateTimeParseException invalid) { throw new InvalidRequest(INVALID_FILTERS); }
        throw new InvalidRequest(INVALID_FILTERS);
    }

    private static String closed(String value, Set<String> words) {
        if (value == null || value.isEmpty()) return null;
        if (!words.contains(value)) throw new InvalidRequest(INVALID_FILTERS);
        return value;
    }

    /** The instant as an ISO offset date-time in {@code zone} (section 3.1: every time also carries the zone's offset). */
    public static String local(Instant instant, ZoneId zone) {
        return instant == null ? null : instant.atZone(zone).toOffsetDateTime().toString();
    }

    // ------------------------------------------------------------------ time placement (section 6)

    /**
     * Where one row sits in time. {@code changedAt} is the vendor instant whenever one parsed (also when it is not trusted);
     * {@code windowAfter}/{@code windowNotAfter} is the evidenced interval of the change; {@code included} says whether it
     * belongs to {@code [start, end)}.
     */
    public record Placement(String timeBasis, String timeStatus, Instant changedAt, String vendorDate, Instant windowAfter,
            Instant windowNotAfter, String lowerBoundBasis, boolean fallbackHorizonApplied, boolean observedAfterRangeEnd, boolean included) {}

    private static final java.util.regex.Pattern DATE_ONLY = java.util.regex.Pattern.compile("\\d{4}-\\d{2}-\\d{2}");

    /**
     * Section 6.2. A trusted vendor stamp places the row by that instant. Otherwise (no stamp, a date-only stamp, a stamp
     * later than the collection, or a stale stamp: an indirect diff, or not later than the previous stamp of the same
     * {@code (policy_id, rule_key)}) the row is placed by its observed window {@code (L, collected_at]}: included when
     * {@code collected_at > start} and {@code L < end}; with no previous batch ({@code L} unknown) only when
     * {@code collected_at <= end + 24 h} (PCI-Q7).
     */
    public static Placement place(Instant vendorTime, String changedOn, Instant collectedAt, Instant previousBatch,
            Instant previousVendorTime, boolean indirectDiff, Instant start, Instant end) {
        String status;
        if (vendorTime != null) {
            if (vendorTime.isAfter(collectedAt)) status = TIME_INCONSISTENT;
            else if (indirectDiff || previousVendorTime != null && !vendorTime.isAfter(previousVendorTime)) status = STALE_VENDOR_STAMP;
            else status = OK;
        } else if (changedOn != null && DATE_ONLY.matcher(changedOn).matches()) status = VENDOR_DATE_ONLY;
        else status = TIME_UNCERTAIN;
        String vendorDate = VENDOR_DATE_ONLY.equals(status) ? changedOn : null;
        if (OK.equals(status)) {
            boolean in = !vendorTime.isBefore(start) && vendorTime.isBefore(end);
            return new Placement(VENDOR_STAMP, OK, vendorTime, null, vendorTime, vendorTime, null, false, false, in);
        }
        boolean included;
        boolean fallback = previousBatch == null;
        if (fallback) included = collectedAt.isAfter(start) && !collectedAt.isAfter(end.plus(FALLBACK_HORIZON));
        else included = collectedAt.isAfter(start) && previousBatch.isBefore(end);
        return new Placement(OBSERVED_AT_COLLECTION, status, vendorTime, vendorDate, previousBatch, collectedAt,
            fallback ? LOWER_BOUND_UNKNOWN : LOWER_BOUND_CONSERVATIVE, fallback, !collectedAt.isBefore(end), included);
    }

    /**
     * Section 5.1 "indirect diff": a modified row whose every change differs only in object display names (identical ref id
     * sets, negated flags and scalars), for example an object rename. Its vendor stamp is the rule's old one.
     */
    public static boolean indirectDiff(String changeType, List<Map<String, Object>> changes) {
        if (!"modified".equals(changeType) || changes.isEmpty()) return false;
        for (Map<String, Object> change : changes) {
            Object before = change.get("before"), after = change.get("after");
            if (Objects.equals(before, after)) continue;
            if (!Objects.equals(withoutNames(before), withoutNames(after))) return false;
        }
        return true;
    }

    /** The value with the {@code name} of every {@code {id, name}} reference dropped, so only ids, flags and scalars compare. */
    @SuppressWarnings("unchecked")
    static Object withoutNames(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new TreeMap<>();
            boolean ref = map.containsKey("id") && map.containsKey("name") && map.size() == 2;
            ((Map<String, Object>) map).forEach((k, v) -> { if (!(ref && k.equals("name"))) out.put(k, withoutNames(v)); });
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>();
            for (Object item : list) out.add(withoutNames(item));
            return out;
        }
        return value;
    }

    // ------------------------------------------------------------------ attribution (section 5)

    /** One grade: the actor shown (null when none may be), the closed reason of an unattributed row, the candidate count. */
    public record Grade(String grade, String actor, String actorReason, int ambiguousCount) {}

    /**
     * Section 5.1. Palo Alto rows are graded only from their stored config-log link (V208); until lane G2550 lands no such
     * link names anybody and every row reads UNKNOWN with its reason. Check Point: a removed rule has no remover, a stale stamp
     * describes an earlier edit, a present last-modifier is "last modifier at collection, not proof of authorship"; NAT rows
     * carry no modifier and read UNKNOWN. Any other vendor is unsupported (UNKNOWN, VENDOR_RECORDS_NO_RULE_AUTHOR).
     */
    public static Grade grade(String vendor, String changeType, String changedBy, String timeStatus, PolicyChangeActorRepository.Link link) {
        if (PALO_ALTO.equals(vendor)) {
            if (link == null) return new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0);
            if (PolicyChangeActorRepository.MATCHED.equals(link.state()) && !link.names().isEmpty() && !link.names().get(0).isBlank()) {
                String name = link.names().get(0);
                return PolicyChangeActorRepository.isPendingOutcomeActor(name)
                    ? new Grade(AUDIT_SUBMITTED_PENDING, PolicyChangeActorRepository.extractPendingOutcomeAdmin(name), null, 0)
                    : new Grade(AUDIT_MATCHED, name, null, 0);
            }
            if (PolicyChangeActorRepository.AMBIGUOUS.equals(link.state())) return new Grade(AUDIT_AMBIGUOUS, null, null, link.names().size());
            return new Grade(UNKNOWN, null, reason(link.reason()), 0);
        }
        if (CHECK_POINT.equals(vendor)) {
            if ("removed".equals(changeType)) return new Grade(NOT_ATTRIBUTABLE, null, "REMOVED_RULE_NO_VENDOR_STAMP", 0);
            if (changedBy != null && !changedBy.isBlank()) {
                if (STALE_VENDOR_STAMP.equals(timeStatus)) return new Grade(NOT_ATTRIBUTABLE, null, "VENDOR_STAMP_PREDATES_WINDOW", 0);
                return new Grade(LAST_MODIFIER_ONLY, changedBy, null, 0);
            }
            return new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0);
        }
        return new Grade(UNKNOWN, null, "VENDOR_RECORDS_NO_RULE_AUTHOR", 0);
    }

    private static String reason(String stored) {
        return stored != null && PolicyChangesService.ACTOR_REASONS.contains(stored) ? stored : "UNCLASSIFIED";
    }

    /** The vendor word of a snapshot's metadata vendor code ({@code CP}, {@code PAN}); null for every other vendor. */
    public static String vendor(Object metadataVendor) {
        if ("CP".equals(metadataVendor)) return CHECK_POINT;
        if ("PAN".equals(metadataVendor)) return PALO_ALTO;
        return null;
    }

    // ------------------------------------------------------------------ replay (section 7.1)

    /** The rule's full field state after the target revision, or null with a status when it cannot be evidenced. */
    public record Replay(String status, Map<String, Object> forward, Map<String, Object> backward) {
        public Map<String, Object> state() { return forward != null ? forward : backward; }
    }

    /**
     * Section 7.1 for one modified revision: forward from the rule's latest {@code added} (or initial capture) row at or before
     * it; backward from the nearest later {@code removed} row of the same rule, else from the comparison baseline (never the
     * snapshot), undoing every newer diff. Both agree -> REPLAYED; only backward (the rule predates history) -> FROM_BASELINE;
     * both, disagreeing on ref ids, negation or scalars (a name drift alone is not a disagreement) -> INCONSISTENT; otherwise
     * UNAVAILABLE. {@code baselineFields} is the baseline's field document of the rule key ({@code null} with
     * {@code baselineHasKey} = the key is ambiguous in the baseline).
     */
    public static Replay replay(List<ChainRevision> chain, long target, Map<String, Object> baselineFields, boolean baselineHasKey,
            java.util.function.Function<String, List<Map<String, Object>>> parse) {
        int index = -1;
        for (int i = 0; i < chain.size(); i++) if (chain.get(i).revision() == target) index = i;
        if (index < 0) return new Replay(UNAVAILABLE, null, null);
        Map<String, Object> forward = null;
        int startAt = -1;
        for (int i = index; i >= 0; i--) {
            if ("added".equals(chain.get(i).changeType())) { startAt = i; break; }
            if ("removed".equals(chain.get(i).changeType()) && i < index) break;
        }
        if (startAt >= 0) {
            forward = new TreeMap<>();
            for (int i = startAt; i <= index; i++) {
                for (Map<String, Object> change : parse.apply(chain.get(i).changes())) {
                    Object after = change.get("after");
                    if (after == null) forward.remove(String.valueOf(change.get("field")));
                    else forward.put(String.valueOf(change.get("field")), after);
                }
            }
        }
        Map<String, Object> backward = null;
        int anchor = -1;
        for (int i = index + 1; i < chain.size(); i++) if ("removed".equals(chain.get(i).changeType())) { anchor = i; break; }
        if (anchor >= 0) {
            backward = new TreeMap<>();
            for (Map<String, Object> change : parse.apply(chain.get(anchor).changes())) {
                if (change.get("before") != null) backward.put(String.valueOf(change.get("field")), change.get("before"));
            }
        } else if (baselineHasKey && baselineFields != null) {
            backward = new TreeMap<>(baselineFields);
            anchor = chain.size();
        }
        if (backward != null) {
            for (int i = anchor - 1; i > index; i--) {
                if (!"modified".equals(chain.get(i).changeType())) { backward = null; break; }
                for (Map<String, Object> change : parse.apply(chain.get(i).changes())) {
                    Object before = change.get("before");
                    if (before == null) backward.remove(String.valueOf(change.get("field")));
                    else backward.put(String.valueOf(change.get("field")), before);
                }
            }
        }
        if (forward != null && backward != null)
            return new Replay(sameContext(forward, backward) ? REPLAYED : INCONSISTENT, forward, backward);
        if (forward == null && backward != null) return new Replay(FROM_BASELINE, null, backward);
        return new Replay(UNAVAILABLE, null, null);
    }

    /**
     * Forward and backward agree when every reported cell and the rule's context (name, section, container, parent rule) carry
     * the same ref ids, negation and scalars. Names of references are compared separately (a drift alone is no disagreement),
     * and the position number is left out: renumber-only changes are not recorded (V150), so a stored number can be stale.
     */
    static boolean sameContext(Map<String, Object> forward, Map<String, Object> backward) {
        for (String path : CELLS.values()) {
            if (!Objects.equals(withoutNames(value(forward, path)), withoutNames(value(backward, path)))) return false;
        }
        for (String field : List.of("name", "section", "container", "parentRuleId")) {
            if (!Objects.equals(forward.get(field), backward.get(field))) return false;
        }
        return true;
    }

    // ------------------------------------------------------------------ cells (section 7)

    /** Report cell name -> stored field path ({@code extras.<key>} for the vendor extras, diffed as one field). */
    public static final Map<String, String> CELLS;
    static {
        Map<String, String> cells = new LinkedHashMap<>();
        cells.put("source", "source"); cells.put("destination", "destination"); cells.put("service", "service");
        cells.put("application", "application"); cells.put("action", "action"); cells.put("enabled", "enabled");
        cells.put("fromZones", "extras.from"); cells.put("toZones", "extras.to"); cells.put("installOn", "extras.install-on");
        cells.put("targetSelectors", "extras.target-selectors"); cells.put("time", "extras.time"); cells.put("schedule", "extras.schedule");
        cells.put("translatedSource", "extras.translated-source"); cells.put("translatedDestination", "extras.translated-destination");
        cells.put("translatedService", "extras.translated-service");
        CELLS = Collections.unmodifiableMap(cells);
    }
    /** The cells always reported on a modified row, even when nothing evidences their value (then UNAVAILABLE). */
    static final Set<String> CORE_CELLS = Set.of("source", "destination", "service", "application", "action", "enabled");

    /** The value of a field path in a field document ({@code extras.<key>} reads inside {@code extras}). */
    public static Object value(Map<String, Object> fields, String path) {
        if (fields == null) return null;
        if (path.startsWith("extras.")) return fields.get("extras") instanceof Map<?, ?> extras ? extras.get(path.substring(7)) : null;
        return fields.get(path);
    }

    /** Splits a diff list into field -> {before, after}. */
    public static Map<String, Object[]> diff(List<Map<String, Object>> changes) {
        Map<String, Object[]> out = new LinkedHashMap<>();
        for (Map<String, Object> change : changes) out.put(String.valueOf(change.get("field")), new Object[] {change.get("before"), change.get("after")});
        return out;
    }

    /** The before or after field document of one revision side, read from its diff alone (complete for added and removed rows). */
    public static Map<String, Object> side(Map<String, Object[]> diff, boolean after) {
        Map<String, Object> out = new TreeMap<>();
        diff.forEach((field, sides) -> { if (sides[after ? 1 : 0] != null) out.put(field, sides[after ? 1 : 0]); });
        return out;
    }
}
