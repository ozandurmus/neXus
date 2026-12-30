package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredUpload;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * Computes and reads the rule-day coverage of the usage ledger (amendment sections 6.4-6.8, 7.3; step L6; acceptance ROU-L4,
 * ROU-L5, ROU-L8, ROU-L9). {@link #recomputeDay} turns one scope-day (the policy id and a UTC ledger day, D8) into one
 * coverage word per keyed rule and writes them with one {@code replaceCoverage} call; {@link #coveredDays} is the number D1
 * uses. No device is contacted and nothing but coverage rows is written.
 *
 * <p><b>Inputs.</b> The registry rows of the day ({@code uploadsOfDay}) give the covered gateway sets (the device ids the
 * day's log rows resolved to, L5; a gateway with no row that day is UNKNOWN, never covered) and the unattributable-row count of each upload. The registry holds no per-gateway breakdown of
 * unattributable rows, so an upload's count is charged to <em>every</em> gateway of that upload (the conservative reading of
 * 6.7: such a row could belong to any rule of any gateway the upload covers); the D9 tolerance, a ratio of an upload's rows,
 * is the installation setting {@link LedgerEvidenceThresholds} (default 0 = any unattributable row), read at the start of each recompute. The snapshot is the one stored snapshot of the policy (a day is
 * attributed against the latest snapshot, 7.3): {@link SnapshotBasis#SNAPSHOT_IN_FORCE} when it was collected on or before the
 * day, {@link SnapshotBasis#SNAPSHOT_NEAREST} for a backfilled earlier day (D11) and when its collection time is unreadable.
 * The rule history (added or modified inside the day, first captures excluded) decides {@code RULE_CHANGED}; a change recorded
 * after the day was computed is picked up by recomputing the day.</p>
 *
 * <p><b>Counters.</b> The stored counter samples (V406, Check Point only today) turn a would-be {@code COVERED} day of a rule with
 * no attributed row into {@code LOG_COUNTER_MISMATCH} when the counter rose between two samples of that day
 * ({@link RouCounterCoverage}). {@code COUNTER_COVERED} is never written here: Check Point zero counters cover nothing, and no
 * other vendor has stored samples yet.</p>
 *
 * <p><b>Fail-closed.</b> A snapshot, history or counter store that cannot be read writes no coverage and raises
 * {@link CoverageUnavailableException}; nothing is ever written as {@code COVERED} on a guess. A rule with no ledger key
 * (7.1: ASA, a Check Point rule without uid) or whose key two rules share gets no row. A day with no upload gets no rows (the
 * day's old rows are removed).</p>
 */
@Service
public class RouCoverageService {
    static final String ACTOR = "system:rou-coverage";

    /** Why a day could not be computed; the day's coverage is left untouched. */
    public enum Unavailable { SNAPSHOT_UNREADABLE, SNAPSHOT_NOT_FOUND, HISTORY_UNREADABLE, COUNTERS_UNREADABLE }

    /** The named error of an unreadable snapshot or history. The message carries the word and the exception class only. */
    public static final class CoverageUnavailableException extends RuntimeException {
        private final Unavailable reason;

        CoverageUnavailableException(Unavailable reason, Throwable cause) {
            super(reason.name() + (cause == null ? "" : " (" + cause.getClass().getSimpleName() + ")"), cause);
            this.reason = reason;
        }

        public Unavailable reason() {
            return reason;
        }
    }

    /** Port: the stored snapshot of a policy. */
    @FunctionalInterface
    public interface Snapshots {
        Optional<PolicySnapshot> find(String policyId);
    }

    /** Port: the rules recorded as added or modified inside one UTC day. */
    @FunctionalInterface
    public interface History {
        List<PolicySnapshotRepository.RuleChange> changesInDay(String policyId, Instant dayStart, Instant dayEnd);
    }

    /** Port: SHA-256 hex digests of the history rule keys whose stored hit counter rose between two samples inside {@code [from, to)}. */
    @FunctionalInterface
    public interface Counters {
        Set<String> increasedIn(String policyId, Instant from, Instant to);
    }

    /** What one recompute did (counts only). */
    public record DayResult(LocalDate day, int uploads, int rulesWritten, int rulesWithoutKey, int rulesWithSharedKey,
            SnapshotBasis basis, Map<CoverageWord, Integer> words) {}

    /** The covered-day count D1 uses, and the calendar span it was counted over (6.8). */
    public record CoveredDays(int coveredDays, int calendarSpanDays, LocalDate firstDay, LocalDate lastDay) {}

    private final RouLedgerRepository repository;
    private final Snapshots snapshots;
    private final History history;
    private final RouLogSettingTable logTable;
    private final Counters counters;
    /** The unattributable-row tolerance in basis points, read at the start of each recompute (the operator setting, D9). */
    private final java.util.function.IntSupplier toleranceBp;

    /** Production: the tolerance is the installation setting (default 0 = any unattributable row), read per recompute. */
    @Autowired
    public RouCoverageService(TransactionBoundary transactions, PolicyQueryService policies, RouLedgerSettingsService settings) {
        this(new JooqRouLedgerRepository(transactions), policies::find, historyOf(new PolicySnapshotRepository(transactions)),
            new RouLogSettingTable(), () -> settings.evidence().toleranceBp(),
            new PolicyCounterSampleRepository(transactions)::increasedRuleKeys);
    }

    /** A fixed tolerance as a ratio in [0, 1] (tests); it is held as whole basis points. */
    public RouCoverageService(RouLedgerRepository repository, Snapshots snapshots, History history, RouLogSettingTable logTable,
            double unattributableTolerance) {
        this(repository, snapshots, history, logTable, fixed(unattributableTolerance));
    }

    public RouCoverageService(RouLedgerRepository repository, Snapshots snapshots, History history, RouLogSettingTable logTable,
            java.util.function.IntSupplier toleranceBp) {
        this(repository, snapshots, history, logTable, toleranceBp, (id, from, to) -> Set.of());
    }

    public RouCoverageService(RouLedgerRepository repository, Snapshots snapshots, History history, RouLogSettingTable logTable,
            java.util.function.IntSupplier toleranceBp, Counters counters) {
        this.counters = Objects.requireNonNull(counters, "counters");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.snapshots = Objects.requireNonNull(snapshots, "snapshots");
        this.history = Objects.requireNonNull(history, "history");
        this.logTable = Objects.requireNonNull(logTable, "logTable");
        this.toleranceBp = Objects.requireNonNull(toleranceBp, "toleranceBp");
    }

    private static java.util.function.IntSupplier fixed(double ratio) {
        if (!(ratio >= 0.0 && ratio <= 1.0)) throw new IllegalArgumentException("tolerance is a ratio in [0, 1]");
        int bp = (int) Math.round(ratio * LedgerEvidenceThresholds.MAX_TOLERANCE_BP);
        return () -> bp;
    }

    private static History historyOf(PolicySnapshotRepository repository) {
        return repository::ruleChangesInDay;
    }

    public DayResult recomputeDay(String scope, LocalDate day) {
        return recomputeDay(ACTOR, scope, day);
    }

    /** Idempotent: the same registry rows, snapshot and history give the same rows, replaced in one call. */
    public DayResult recomputeDay(String actor, String scope, LocalDate day) {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(day, "day");
        List<StoredUpload> uploads = repository.uploadsOfDay(scope, day);
        if (uploads.isEmpty()) {
            repository.replaceCoverage(actor, scope, day, List.of());
            return new DayResult(day, 0, 0, 0, 0, SnapshotBasis.SNAPSHOT_NEAREST, Map.of());
        }
        PolicySnapshot snapshot = read(Unavailable.SNAPSHOT_UNREADABLE, () -> snapshots.find(scope))
            .orElseThrow(() -> new CoverageUnavailableException(Unavailable.SNAPSHOT_NOT_FOUND, null));
        Instant dayStart = day.atStartOfDay().toInstant(ZoneOffset.UTC);
        List<PolicySnapshotRepository.RuleChange> changes = read(Unavailable.HISTORY_UNREADABLE,
            () -> history.changesInDay(scope, dayStart, dayStart.plus(1, ChronoUnit.DAYS)));
        Set<String> changedKeys = new HashSet<>();
        Set<String> changedIds = new HashSet<>();
        for (var change : changes) {
            changedKeys.add(change.ruleKey());
            changedIds.add(change.ruleId());
        }
        SnapshotBasis basis = basisOf(snapshot, day);
        RouCoverageEngine.DayEvidence evidence = evidence(uploads, toleranceBp.getAsInt());
        String vendor = snapshot.metadata().vendor();

        Map<String, Integer> keyCount = new LinkedHashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) RouRuleKeys.of(snapshot, section, rule).ifPresent(key -> keyCount.merge(key, 1, Integer::sum));
        }
        // A sealed upload's daily rows are folded away, so "no row" cannot be shown for its day: no mismatch then.
        Set<String> increased = uploads.stream().allMatch(upload -> "LIVE".equals(upload.status()))
            ? read(Unavailable.COUNTERS_UNREADABLE, () -> counters.increasedIn(scope, dayStart, dayStart.plus(1, ChronoUnit.DAYS)))
            : Set.of();
        Set<String> attributed = increased.isEmpty() ? Set.of() : repository.ruleKeysWithRows(scope, day);
        List<CoverageRow> rows = new ArrayList<>();
        Map<CoverageWord, Integer> words = new EnumMap<>(CoverageWord.class);
        int withoutKey = 0, shared = 0;
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                Optional<String> key = RouRuleKeys.of(snapshot, section, rule);
                if (key.isEmpty()) { withoutKey++; continue; }
                if (keyCount.get(key.get()) > 1) { shared++; continue; }
                boolean changed = changedIds.contains(rule.id())
                    || rule.uuid() != null && !rule.uuid().isEmpty() && changedKeys.contains("uuid:" + rule.uuid());
                var verdict = RouCoverageEngine.evaluate(new RouCoverageEngine.RuleFacts(logTable.classify(vendor, rule),
                    RouEnforcingGateways.of(snapshot, rule), changed), evidence);
                CoverageWord word = RouCounterCoverage.word(verdict.word(), attributed.contains(key.get()),
                    rule.uuid() != null && !rule.uuid().isEmpty() && increased.contains(digest("uuid:" + rule.uuid())), false);
                rows.add(new CoverageRow(key.get(), day, word, verdict.missingGateways(), basis));
                words.merge(word, 1, Integer::sum);
            }
        }
        rows.sort(Comparator.comparing(CoverageRow::ruleKey));
        repository.replaceCoverage(actor, scope, day, rows);
        return new DayResult(day, uploads.size(), rows.size(), withoutKey, shared, basis, words);
    }

    /** The sample store's rule key of a history rule key (V406: SHA-256 of its UTF-8 bytes). */
    private static String digest(String historyKey) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(historyKey.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /**
     * The covered gateways of the day's uploads (the device ids their log rows resolved to, stored at intake; the manifest's
     * gateway set is never a coverage source, PO decision 2026-11-30 22:10), and the unattributable rows charged to each
     * gateway of an upload above the tolerance. An enrolled gateway missing from the covered set is UNKNOWN for the day.
     */
    private static RouCoverageEngine.DayEvidence evidence(List<StoredUpload> uploads, int toleranceBp) {
        Map<String, Long> unattributable = new LinkedHashMap<>();
        List<List<String>> covered = new ArrayList<>();
        for (StoredUpload upload : uploads) {
            covered.add(upload.coveredGateways());
            if (!LedgerEvidenceThresholds.above(upload.unattributableCount(), upload.rowCount(), toleranceBp)) continue;
            for (String gateway : upload.gatewaySet()) unattributable.merge(gateway, upload.unattributableCount(), Long::sum);
        }
        return RouCoverageEngine.DayEvidence.of(covered, unattributable);
    }

    private static SnapshotBasis basisOf(PolicySnapshot snapshot, LocalDate day) {
        try {
            LocalDate collected = Instant.parse(snapshot.metadata().collectedAt()).atOffset(ZoneOffset.UTC).toLocalDate();
            return collected.isAfter(day) ? SnapshotBasis.SNAPSHOT_NEAREST : SnapshotBasis.SNAPSHOT_IN_FORCE;
        } catch (RuntimeException unreadable) {
            return SnapshotBasis.SNAPSHOT_NEAREST; // a snapshot whose collection time cannot be read is not shown to be in force
        }
    }

    private static <T> T read(Unavailable reason, java.util.function.Supplier<T> source) {
        T value;
        try {
            value = source.get();
        } catch (RuntimeException failure) {
            throw new CoverageUnavailableException(reason, failure);
        }
        if (value == null) throw new CoverageUnavailableException(reason, null);
        return value;
    }

    /**
     * The covered days of one rule on or after {@code since} (a null {@code since} reads every stored day): only
     * {@code COVERED} days count (section 6.8; {@code COUNTER_COVERED} is not counted: no vendor produces it yet), they need not be
     * consecutive, and no other word ever adds to the count. The calendar span runs from the first to the last day with any
     * coverage row in the window, inclusive, and is returned beside the count; it is 0 when the window holds no row.
     */
    public CoveredDays coveredDays(String scope, String ruleKey, LocalDate since) {
        return coveredDaysOf(repository.coverage(scope, ruleKey).stream()
            .filter(row -> since == null || !row.day().isBefore(since)).toList());
    }

    /** {@link #coveredDays} over rows already read (all of one rule): the single place the 6.8 count is made. */
    static CoveredDays coveredDaysOf(List<CoverageRow> rows) {
        if (rows.isEmpty()) return new CoveredDays(0, 0, null, null);
        LocalDate first = rows.stream().map(CoverageRow::day).min(Comparator.naturalOrder()).orElseThrow();
        LocalDate last = rows.stream().map(CoverageRow::day).max(Comparator.naturalOrder()).orElseThrow();
        int covered = (int) rows.stream().filter(row -> row.word() == CoverageWord.COVERED).map(CoverageRow::day).distinct().count();
        return new CoveredDays(covered, (int) ChronoUnit.DAYS.between(first, last) + 1, first, last);
    }

    /** Every stored coverage row of one rule, oldest day first (the read route's days). */
    public List<CoverageRow> days(String scope, String ruleKey, LocalDate since) {
        return repository.coverage(scope, ruleKey).stream().filter(row -> since == null || !row.day().isBefore(since))
            .sorted(Comparator.comparing(CoverageRow::day)).toList();
    }
}
