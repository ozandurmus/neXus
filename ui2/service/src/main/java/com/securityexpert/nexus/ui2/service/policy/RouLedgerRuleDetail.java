package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The rule detail of the usage ledger (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md, FROZEN, section 13
 * "Rule detail"; decisions D1 and D14; rules ROU-L5, ROU-L8, ROU-L9; step L8): for one stored rule, one entry per object and
 * member of its source, destination and service cells (a group's members below it, as the one-rule offline result lists them),
 * judged from the ledger rows alone. Nothing is read from a device and nothing is written.
 *
 * <p><b>States</b> are the closed words of the usage contract, plus {@code REMOVED_FROM_RULE} for a member the ledger keeps only as
 * history. {@code USED}: traffic was seen for the member and no covered day has passed since. {@code NOT_SEEN}: at least one
 * covered day has passed since {@code max(last seen day, memberSince)} (6.8). {@code NOT_AUDITABLE} and {@code UNKNOWN} carry a
 * closed reason ({@link #REASONS}); they never count as not seen (ROU-L9), a rule that does not log is never unused (ROU-L5), and
 * a rule with no ledger row at all is {@code UNKNOWN} "{@value #NO_DAY}", never {@code NOT_SEEN}.</p>
 *
 * <p><b>Days.</b> The counted days are {@code COVERED} rule-days only (6.4, 6.8); every date is a ledger day (UTC, D8) taken from
 * the ledger rows, so every age is the age of the evidence (last covered day), never "now". A {@code NOT_SEEN} member is
 * {@link #UNDER_OBSERVATION} below {@value #CANDIDATE_COVERED_DAYS} covered days and a {@link #CANDIDATE} from there on (D1; the
 * threshold is the one {@code PolicyInsightsUnusedMember} gates I13 with).</p>
 *
 * <p><b>Window and calendar facts.</b> A {@code NOT_SEEN} entry also carries the window its count covers
 * ({@code notSeenWindowFrom} to {@code notSeenWindowTo}, both ledger days) and {@code calendarFacts} from {@link RouCalendarFacts}
 * (month end, quarter end, year end, calendar span), so a seasonal object is not mistaken for an unused one (6.8, 12). Every other
 * state carries {@code null} in these keys: no window, no fact.</p>
 *
 * <p><b>Earlier removed rule of the same name</b> (7.4 "Rule re-created", presentation only). {@code earlierRemovedRuleSameName} is
 * {@code {removedOn, count}} when a removed ledger rule with another key carried exactly this rule's trimmed name, else {@code null}.
 * It carries no name and no history: the states, counts and windows of the entries never depend on it, and a name is never a join key
 * (a name-fallback rule, a blank name, an unreadable history give {@code null}).</p>
 */
@Service
public class RouLedgerRuleDetail {
    /** D1: a NOT_SEEN member is a candidate from this many covered days on; before that it is under observation. */
    public static final int CANDIDATE_COVERED_DAYS = PolicyInsightsUnusedMember.MIN_COVERED_DAYS;
    public static final String UNDER_OBSERVATION = "UNDER_OBSERVATION", CANDIDATE = "CANDIDATE";
    public static final String USED = "USED", NOT_SEEN = "NOT_SEEN", NOT_AUDITABLE = "NOT_AUDITABLE", UNKNOWN = "UNKNOWN",
        REMOVED_FROM_RULE = "REMOVED_FROM_RULE";
    public static final Set<String> STATES = Set.of(USED, NOT_SEEN, NOT_AUDITABLE, UNKNOWN, REMOVED_FROM_RULE);
    public static final Set<String> OBSERVATIONS = Set.of(UNDER_OBSERVATION, CANDIDATE);

    // The closed reason words of UNKNOWN and NOT_AUDITABLE.
    public static final String NO_DAY = "no day uploaded for this policy";
    public static final String NO_KEY = "rule has no stable identity in the ledger";
    public static final String SHARED_KEY = "rule identity is not unique in the policy";
    public static final String ASA = "Cisco ASA rules are not in the ledger";
    public static final String NOT_LOGGED = "rule does not log";
    public static final String LOG_UNKNOWN = "log setting of the rule is not known";
    public static final String NO_COVERED_DAY = "no covered day since the member entered the rule";
    public static final String NOT_RECORDED = "member not recorded in the ledger";
    public static final String MEMBERSHIP_PENDING = "membership change not yet recorded";
    public static final String EXCLUSION = "group with exclusion is not expanded";
    public static final String ANY = "any", NEGATED = "negated cell", NOT_IN_SNAPSHOT = "object not in snapshot",
        MEMBER_NOT_IN_SNAPSHOT = "member object not in snapshot", UNRESOLVED = "unresolved object", CYCLE = "group cycle or depth limit";
    /** Every reason word an entry may carry; the AIView projection passes exactly these. */
    public static final Set<String> REASONS = Set.of(NO_DAY, NO_KEY, SHARED_KEY, ASA, NOT_LOGGED, LOG_UNKNOWN, NO_COVERED_DAY, NOT_RECORDED,
        MEMBERSHIP_PENDING, EXCLUSION, ANY, NEGATED, NOT_IN_SNAPSHOT, MEMBER_NOT_IN_SNAPSHOT, UNRESOLVED, CYCLE);
    /** The coverage words of the rule-days, as the coverage route names them. */
    public static final Set<String> COVERAGE_WORDS;
    static {
        Set<String> words = new HashSet<>();
        for (CoverageWord word : CoverageWord.values()) words.add(word.name());
        COVERAGE_WORDS = Set.copyOf(words);
    }

    /** The most coverage days listed (newest first); the older ones are counted in {@code coverageDayListNotShown}. */
    static final int MAX_COVERAGE_DAYS = 120;
    /** The snapshot bases a listed coverage day may carry. */
    public static final Set<String> COVERAGE_BASES = Set.of("SNAPSHOT_IN_FORCE", "SNAPSHOT_NEAREST");

    /** The most member entries listed; the rest are counted in {@code membersNotShown}. */
    static final int MAX_MEMBERS = 2000;
    /** The most nodes one walk visits (counting the ones not listed); beyond it the count is a lower bound. */
    static final int MAX_WALK = 50_000;
    static final int MAX_DEPTH = 32;
    private static final Set<String> GROUPS = Set.of("group", "address-group", "service-group");

    private final RouLedgerRepository repository;
    private final RouCoverageService coverage;
    /** The removed-rules read of the name hint; null: no hint is ever given. */
    private final RouLedgerRemovedRules removedRules;
    private final Clock clock;

    @Autowired
    public RouLedgerRuleDetail(TransactionBoundary transactions, RouCoverageService coverage, RouLedgerRemovedRules removedRules) {
        this(new JooqRouLedgerRepository(transactions), coverage, removedRules, Clock.systemUTC());
    }

    public RouLedgerRuleDetail(RouLedgerRepository repository, RouCoverageService coverage) {
        this(repository, coverage, null, Clock.systemUTC());
    }

    RouLedgerRuleDetail(RouLedgerRepository repository, RouCoverageService coverage, RouLedgerRemovedRules removedRules, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.coverage = Objects.requireNonNull(coverage, "coverage");
        this.removedRules = removedRules;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** What the ledger says about the rule's coverage days (one read). */
    private record Days(List<CoverageRow> rows, int covered, int span, LocalDate lastCovered, CoverageWord latest) {
        boolean any() {
            return !rows.isEmpty();
        }

        /** Covered days after (exclusive) or from (inclusive) {@code from}; every covered day when {@code from} is null. */
        int coveredSince(LocalDate from, boolean exclusive) {
            int n = 0;
            for (CoverageRow row : rows) {
                if (row.word() != CoverageWord.COVERED) continue;
                if (from == null || (exclusive ? row.day().isAfter(from) : !row.day().isBefore(from))) n++;
            }
            return n;
        }

        /** The oldest covered day; null when there is none. */
        LocalDate firstCovered() {
            LocalDate first = null;
            for (CoverageRow row : rows) if (row.word() == CoverageWord.COVERED && (first == null || row.day().isBefore(first))) first = row.day();
            return first;
        }

        /** The newest covered day after (exclusive) or from (inclusive) {@code from}; null when there is none. */
        LocalDate lastCoveredSince(LocalDate from, boolean exclusive) {
            LocalDate last = null;
            for (CoverageRow row : rows) {
                if (row.word() != CoverageWord.COVERED) continue;
                boolean inside = from == null || (exclusive ? row.day().isAfter(from) : !row.day().isBefore(from));
                if (inside && (last == null || row.day().isAfter(last))) last = row.day();
            }
            return last;
        }
    }

    /**
     * The verdict of one entry before it becomes a map. {@code windowFrom} and {@code windowTo} exist for {@code NOT_SEEN} only: the
     * first day counted (the day after the last seen day, or memberSince) and the last covered day counted (6.8).
     */
    private record Verdict(String state, String reason, Integer notSeenCoveredDays, LocalDate windowFrom, LocalDate windowTo) {
        static Verdict of(String state, String reason) {
            return new Verdict(state, reason, null, null, null);
        }

        String observation() {
            return notSeenCoveredDays == null || !NOT_SEEN.equals(state) ? null
                : notSeenCoveredDays >= CANDIDATE_COVERED_DAYS ? CANDIDATE : UNDER_OBSERVATION;
        }
    }

    /** What applies to every entry of the rule before any member is judged; null state means "judge by ledger rows". */
    private record RuleGate(String key, boolean fallback, Verdict verdict) {}

    /**
     * The detail of one rule of a stored snapshot, or empty when the snapshot holds no such rule. Read-only; the numbers equal the
     * ledger rows ({@code usage} and {@code coverage}) of the rule's key.
     */
    public Optional<Map<String, Object>> detail(PolicySnapshot snapshot, String ruleId) {
        // The one instant the removed-rule history is read up to: the day after now, as the Removed rules list reads it.
        return detail(snapshot, ruleId, clock.instant().plusSeconds(86_400));
    }

    /** As {@link #detail(PolicySnapshot, String)}, the removed-rule history read up to the explicit instant {@code readUpTo}. */
    Optional<Map<String, Object>> detail(PolicySnapshot snapshot, String ruleId, Instant readUpTo) {
        Section section = null;
        Rule rule = null;
        Map<String, Integer> keyCount = new HashMap<>();
        for (Section candidate : snapshot.sections()) {
            for (Rule each : candidate.rules()) {
                RouRuleKeys.of(snapshot, candidate, each).ifPresent(k -> keyCount.merge(k, 1, Integer::sum));
                if (rule == null && each.id() != null && each.id().equals(ruleId)) { section = candidate; rule = each; }
            }
        }
        if (rule == null) return Optional.empty();
        String scope = snapshot.metadata().id();
        String vendor = snapshot.metadata().vendor();
        Optional<String> key = RouRuleKeys.of(snapshot, section, rule);
        boolean fallback = RouRuleKeys.identityFallback(snapshot, rule);

        Verdict gate = null;
        if ("ASA".equals(vendor)) gate = Verdict.of(NOT_AUDITABLE, ASA);
        else if (key.isEmpty()) gate = Verdict.of(UNKNOWN, NO_KEY);
        else if (keyCount.get(key.get()) > 1) gate = Verdict.of(UNKNOWN, SHARED_KEY);

        List<UsageRow> usage = gate == null ? repository.usage(scope, key.get()) : List.of();
        Days days = gate == null ? days(scope, key.get()) : new Days(List.of(), 0, 0, null, null);
        if (gate == null && usage.isEmpty() && !days.any()) gate = Verdict.of(UNKNOWN, NO_DAY);

        Map<String, UsageRow> byObject = new HashMap<>();
        UsageRow ruleRow = null;
        for (UsageRow row : usage) {
            if (row.dimension() == Dimension.RULE) ruleRow = row;
            else byObject.put(row.dimension() + "\u001f" + row.objectId(), row);
        }

        List<Map<String, Object>> members = new ArrayList<>();
        Walk walk = new Walk(snapshot, rule, gate, days, byObject, members);
        walk.run();

        Verdict ruleVerdict = gate != null ? gate : judge(ruleRow, true, days);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policyId", scope);
        out.put("ruleId", rule.id());
        out.put("ruleName", rule.name());
        out.put("vendor", vendor);
        out.put("ledgerKeyed", !"ASA".equals(vendor) && key.isPresent() && keyCount.get(key.get()) == 1);
        out.put("identityFallback", fallback);
        putVerdict(out, ruleVerdict);
        putFacts(out, ruleRow);
        out.put("coveredDays", days.covered());
        out.put("calendarSpanDays", days.span());
        out.put("countedWords", List.of(CoverageWord.COVERED.name()));
        out.put("coverageDays", days.rows().size());
        out.put("lastCoveredDay", days.lastCovered() == null ? null : days.lastCovered().toString());
        out.put("latestCoverageWord", days.latest() == null ? null : days.latest().name());
        putCoverageDays(out, days.rows());
        out.put("candidateAfterCoveredDays", CANDIDATE_COVERED_DAYS);
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String state : List.of(USED, NOT_SEEN, NOT_AUDITABLE, UNKNOWN)) counts.put(state, 0);
        int candidates = 0;
        for (Map<String, Object> member : members) {
            counts.merge((String) member.get("ledgerState"), 1, Integer::sum);
            if (CANDIDATE.equals(member.get("ledgerObservation"))) candidates++;
        }
        out.put("memberCounts", counts);
        out.put("candidateMembers", candidates);
        out.put("members", members);
        out.put("membersNotShown", walk.notShown);
        out.put("membersNotShownIsLowerBound", walk.truncated);
        out.put("removedMembers", gate == null ? removed(snapshot, usage, walk.current, days) : List.of());
        out.put("earlierRemovedRuleSameName", sameNameHint(scope, vendor, rule.name(), key, fallback, keyCount, readUpTo));
        return Optional.of(out);
    }

    /**
     * 7.4 "Rule re-created": {@code {removedOn, count}} of the removed rules with another key that carried this rule's exact trimmed name, or
     * null. Given only for a rule the ledger keys by a stable identity (not ASA, no key gap, a unique non-fallback key) and a non-blank name.
     */
    private Map<String, Object> sameNameHint(String scope, String vendor, String name, Optional<String> key, boolean fallback,
            Map<String, Integer> keyCount, Instant readUpTo) {
        if (removedRules == null || fallback || key.isEmpty() || "ASA".equals(vendor) || keyCount.get(key.get()) != 1 || name == null || name.isBlank()) return null;
        return removedRules.sameNameHint(scope, vendor, name, key.get(), readUpTo).map(hint -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("removedOn", hint.removedOn().toString());
            out.put("count", hint.count());
            return out;
        }).orElse(null);
    }

    /** The newest {@link #MAX_COVERAGE_DAYS} coverage days with their words, and a word histogram over every stored day (the rows already read). */
    private static void putCoverageDays(Map<String, Object> out, List<CoverageRow> rows) {
        List<CoverageRow> newestFirst = new ArrayList<>(rows);
        newestFirst.sort(Comparator.comparing(CoverageRow::day).reversed());
        Map<String, Integer> histogram = new LinkedHashMap<>();
        for (CoverageWord word : CoverageWord.values()) {
            int n = 0;
            for (CoverageRow row : newestFirst) if (row.word() == word) n++;
            if (n > 0) histogram.put(word.name(), n);
        }
        List<Map<String, Object>> listed = new ArrayList<>();
        for (CoverageRow row : newestFirst.subList(0, Math.min(MAX_COVERAGE_DAYS, newestFirst.size()))) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("day", row.day().toString());
            entry.put("word", row.word().name());
            entry.put("missingGateways", row.missingGateways());
            entry.put("basis", row.basis() == null ? null : row.basis().name());
            listed.add(entry);
        }
        out.put("coverageDayList", listed);
        out.put("coverageDayListNotShown", newestFirst.size() - listed.size());
        out.put("coverageWordCounts", histogram);
    }

    private Days days(String scope, String key) {
        List<CoverageRow> rows = coverage.days(scope, key, null);
        var covered = coverage.coveredDays(scope, key, null);
        LocalDate lastCovered = null;
        for (CoverageRow row : rows) if (row.word() == CoverageWord.COVERED && (lastCovered == null || row.day().isAfter(lastCovered))) lastCovered = row.day();
        CoverageRow latest = rows.stream().max(Comparator.comparing(CoverageRow::day)).orElse(null);
        return new Days(rows, covered.coveredDays(), covered.calendarSpanDays(), lastCovered, latest == null ? null : latest.word());
    }

    /**
     * The verdict of one ledger row (null: the ledger holds none). N is the number of {@code COVERED} days since
     * {@code max(last seen day, memberSince)}: after the last seen day (a day with traffic is not "not seen"), from memberSince
     * when that is later.
     */
    private static Verdict judge(UsageRow row, boolean ruleLevel, Days days) {
        LocalDate lastSeen = row == null || row.lastSeen() == null ? null : row.lastSeen().atOffset(ZoneOffset.UTC).toLocalDate();
        LocalDate since = row == null ? null : row.memberSince();
        if (!ruleLevel && row == null) return Verdict.of(UNKNOWN, NOT_RECORDED);
        if (!ruleLevel && lastSeen == null && since == null) return Verdict.of(UNKNOWN, NOT_RECORDED);
        if (row != null && row.memberRemoved()) return Verdict.of(UNKNOWN, MEMBERSHIP_PENDING);
        LocalDate from;
        boolean exclusive;
        if (lastSeen != null && (since == null || !since.isAfter(lastSeen))) { from = lastSeen; exclusive = true; }
        else { from = since; exclusive = false; }
        int n = days.coveredSince(from, exclusive);
        if (lastSeen != null && n == 0) return Verdict.of(USED, null);
        if (days.latest() == CoverageWord.NOT_LOGGED) return Verdict.of(NOT_AUDITABLE, NOT_LOGGED);
        if (days.latest() == CoverageWord.LOG_UNKNOWN) return Verdict.of(UNKNOWN, LOG_UNKNOWN);
        if (n == 0) return Verdict.of(UNKNOWN, NO_COVERED_DAY);
        // No bound at all (a rule-level entry the ledger never saw): every covered day counts, so the window starts at the first one.
        LocalDate windowFrom = from == null ? days.firstCovered() : exclusive ? from.plusDays(1) : from;
        return new Verdict(NOT_SEEN, null, n, windowFrom, days.lastCoveredSince(from, exclusive));
    }

    private static void putVerdict(Map<String, Object> out, Verdict verdict) {
        out.put("ledgerState", verdict.state());
        out.put("ledgerReason", verdict.reason());
        out.put("ledgerObservation", verdict.observation());
        out.put("notSeenCoveredDays", verdict.notSeenCoveredDays());
        // The window of the not-seen count and its calendar facts (6.8, 12; Policy Insights design 3.3): null, never false, where there is no window.
        var facts = NOT_SEEN.equals(verdict.state()) ? RouCalendarFacts.of(verdict.windowFrom(), verdict.windowTo()) : Optional.<RouCalendarFacts.Facts>empty();
        boolean window = facts.isPresent();
        out.put("notSeenWindowFrom", window ? verdict.windowFrom().toString() : null);
        out.put("notSeenWindowTo", window ? verdict.windowTo().toString() : null);
        out.put("calendarFacts", window ? facts.get().toMap() : null);
    }

    private static void putFacts(Map<String, Object> out, UsageRow row) {
        out.put("ledgerFirstSeen", row == null || row.firstSeen() == null ? null : row.firstSeen().atOffset(ZoneOffset.UTC).toLocalDate().toString());
        out.put("ledgerLastSeen", row == null || row.lastSeen() == null ? null : row.lastSeen().atOffset(ZoneOffset.UTC).toLocalDate().toString());
        out.put("daysSeen", row == null ? 0 : row.daysSeen());
        out.put("flowCount", row == null ? 0L : row.flowCount());
        out.put("ledgerMemberSince", row == null || row.memberSince() == null ? null : row.memberSince().toString());
    }

    /** Members the ledger holds that the stored rule no longer lists: their history stays (7.4, ROU-L7). */
    private List<Map<String, Object>> removed(PolicySnapshot snapshot, List<UsageRow> usage, Set<String> current, Days days) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (UsageRow row : usage) {
            if (row.dimension() == Dimension.RULE || current.contains(row.dimension() + "\u001f" + row.objectId())) continue;
            if (out.size() >= MAX_MEMBERS) break;
            PolicyObject object = snapshot.objects().get(row.objectId());
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("dimension", dimensionWord(row.dimension()));
            entry.put("objectId", row.objectId());
            entry.put("name", object == null ? "" : object.name());
            entry.put("parentId", null);
            entry.put("depth", 0);
            // A member the ledger marked removed is history; one the stored rule dropped but the ledger has not recorded yet is not claimed removed.
            putVerdict(entry, row.memberRemoved() ? Verdict.of(REMOVED_FROM_RULE, null) : Verdict.of(UNKNOWN, MEMBERSHIP_PENDING));
            putFacts(entry, row);
            entry.put("ledgerRemovedOn", row.removedOn() == null ? null : row.removedOn().toString());
            out.add(entry);
        }
        return out;
    }

    private static String dimensionWord(Dimension dimension) {
        return dimension.name().toLowerCase(java.util.Locale.ROOT);
    }

    /** One walk over the rule's three cells, in tree order, as the one-rule offline result lists them. */
    private final class Walk {
        final PolicySnapshot snapshot;
        final Rule rule;
        final Verdict gate;
        final Days days;
        final Map<String, UsageRow> byObject;
        final List<Map<String, Object>> out;
        final Set<String> current = new HashSet<>();
        int notShown, visited;
        boolean truncated;

        Walk(PolicySnapshot snapshot, Rule rule, Verdict gate, Days days, Map<String, UsageRow> byObject, List<Map<String, Object>> out) {
            this.snapshot = snapshot;
            this.rule = rule;
            this.gate = gate;
            this.days = days;
            this.byObject = byObject;
            this.out = out;
        }

        void run() {
            cell(Dimension.SOURCE, rule.source());
            cell(Dimension.DESTINATION, rule.destination());
            cell(Dimension.SERVICE, rule.service());
        }

        void cell(Dimension dimension, Cell cell) {
            if (cell == null) return;
            for (String id : cell.refs()) node(dimension, cell.negated(), id, null, 0, new HashSet<>());
        }

        void node(Dimension dimension, boolean negated, String id, String parent, int depth, Set<String> path) {
            if (truncated) return;
            if (++visited > MAX_WALK) { truncated = true; return; }
            PolicyObject object = snapshot.objects().get(id);
            current.add(dimension + "\u001f" + id);
            UsageRow row = byObject.get(dimension + "\u001f" + id);
            Verdict structural = null;
            boolean group = false;
            if (object == null || object.status().equals("UNRESOLVED") && object.type().equals("unresolved") && object.members().isEmpty() && object.values().isEmpty()) {
                structural = Verdict.of(UNKNOWN, parent == null ? NOT_IN_SNAPSHOT : MEMBER_NOT_IN_SNAPSHOT);
            } else if (path.contains(id) || path.size() >= MAX_DEPTH) {
                structural = Verdict.of(UNKNOWN, CYCLE);
            } else if (object.type().equals("group") && object.status().equals("UNSUPPORTED") && object.members().isEmpty()) {
                structural = Verdict.of(UNKNOWN, EXCLUSION);
            } else if (!object.status().equals("RESOLVED")) {
                structural = Verdict.of(UNKNOWN, UNRESOLVED);
            } else if (object.type().equals("any")) {
                structural = Verdict.of(NOT_AUDITABLE, ANY);
            } else {
                group = GROUPS.contains(object.type());
            }
            Verdict verdict = gate != null ? gate : negated ? Verdict.of(NOT_AUDITABLE, NEGATED) : structural != null ? structural : judge(row, false, days);
            if (out.size() < MAX_MEMBERS) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("dimension", dimensionWord(dimension));
                entry.put("objectId", id);
                entry.put("name", object == null ? "" : object.name());
                entry.put("parentId", parent);
                entry.put("depth", depth);
                putVerdict(entry, verdict);
                putFacts(entry, row);
                entry.put("ledgerRemovedOn", null);
                out.add(entry);
            } else {
                notShown++;
            }
            if (group) {
                path.add(id);
                for (String child : object.members()) node(dimension, negated, child, id, depth + 1, path);
                path.remove(id);
            }
        }
    }
}
