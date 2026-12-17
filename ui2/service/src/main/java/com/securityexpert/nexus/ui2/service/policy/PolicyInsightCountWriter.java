package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.PackageRef;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Written;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Policy Insights S4 writer (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_2026_12_16.md, FROZEN -- PO APPROVED 2026-12-17,
 * sections 3, 5, 6 and 9): on its own service tick, one package per tick, it stores the insight counts of each CP and PAN package's
 * current collection under the current unused threshold, expiring horizon and {@link PolicyInsightCounts#DEFINITION_VERSION}.
 *
 * <ul>
 * <li>Due: the current {@code policy_snapshot} row has no header for those three values (one metadata-only read per tick).</li>
 * <li>Rule-complete ({@link PolicySnapshot#ruleComplete()}): the report is computed outside the write transaction, evaluated at the
 * collection's own time with the ledger day = its UTC date ({@link PolicyQueryService#countReport}); a COUNTED header and its rows are
 * written in one audited transaction.</li>
 * <li>A failure {@code COLLECTION_PENDING}: nothing is written (the collection is still running); the package is passed over until its
 * stored collection changes.</li>
 * <li>Otherwise not rule-complete: a NOT_COUNTED header with reason COLLECTION_INCOMPLETE and no counts.</li>
 * <li>An engine or write failure rolls back its own writes only and is retried on a later tick; the third consecutive failure of one
 * collection stores a NOT_COUNTED header with reason ENGINE_FAILED, so the failure is durable and visible (ratified answer Q12).</li>
 * </ul>
 *
 * <p>Takes the shared {@link PolicyBackgroundLock} first and skips its tick when the fleet hygiene pass holds it (Q6), so background work
 * never holds both analysis slots. Reads no clock and contacts no device; logs carry counts and exception class names only.</p>
 */
@Component
public class PolicyInsightCountWriter {
    private static final System.Logger LOG = System.getLogger(PolicyInsightCountWriter.class.getName());
    static final String TAG = "[POLICY_INSIGHT_COUNTS]";
    /** Consecutive failures of one collection before its ENGINE_FAILED header (ratified answer Q12). */
    static final int MAX_ATTEMPTS = 3;
    static final String COLLECTION_PENDING = "COLLECTION_PENDING";

    /** What one tick did (tests; never logged with a package id). */
    enum Outcome { LOCKED, IDLE, COUNTED, NOT_COUNTED_INCOMPLETE, PENDING_SKIPPED, ALREADY_COUNTED, SNAPSHOT_CHANGED, FAILED, ENGINE_FAILED }

    /** The storage the writer needs; the repository in production, a fake in unit tests. */
    interface Store {
        List<PackageRef> due(int unusedDays, int expiringHorizonDays, int definitionVersion);
        Written write(Header header, List<CountRow> rows);

        static Store of(PolicyInsightCountRepository repository) {
            return new Store() {
                @Override public List<PackageRef> due(int unusedDays, int expiringHorizonDays, int definitionVersion) {
                    return repository.due(unusedDays, expiringHorizonDays, definitionVersion);
                }
                @Override public Written write(Header header, List<CountRow> rows) { return repository.write(header, rows); }
            };
        }
    }

    /** The analysis the writer needs; {@link PolicyQueryService} in production. */
    interface Engine {
        int unusedDays();
        int expiringHorizonDays();
        Optional<PolicySnapshot> find(String policyId);
        PolicyInsights.Report report(PolicySnapshot snapshot, int unusedDays, int expiringHorizonDays, Instant at, LocalDate ledgerDay);

        static Engine of(PolicyQueryService policies) {
            return new Engine() {
                @Override public int unusedDays() { return policies.unusedDays(); }
                @Override public int expiringHorizonDays() { return policies.expiringHorizonDays(); }
                @Override public Optional<PolicySnapshot> find(String policyId) { return policies.find(policyId); }
                @Override public PolicyInsights.Report report(PolicySnapshot snapshot, int unusedDays, int expiringHorizonDays, Instant at, LocalDate ledgerDay) {
                    return policies.countReport(snapshot, unusedDays, expiringHorizonDays, at, ledgerDay);
                }
            };
        }
    }

    private final Store store;
    private final Engine engine;
    private final PolicyBackgroundLock lock;
    /** Consecutive failures per collection key; only keys still due are kept. */
    private final Map<String, Integer> attempts = new HashMap<>();
    /** Collections passed over while their stored snapshot is a checkpoint (COLLECTION_PENDING); only keys still due are kept. */
    private final Set<String> pending = new HashSet<>();

    @Autowired
    public PolicyInsightCountWriter(TransactionBoundary transactions, PolicyQueryService policies, PolicyBackgroundLock lock) {
        this(Store.of(new PolicyInsightCountRepository(transactions)), Engine.of(policies), lock);
    }

    PolicyInsightCountWriter(Store store, Engine engine, PolicyBackgroundLock lock) {
        this.store = Objects.requireNonNull(store, "store");
        this.engine = Objects.requireNonNull(engine, "engine");
        this.lock = Objects.requireNonNull(lock, "lock");
    }

    @Scheduled(fixedDelay = 30_000, initialDelay = 45_000)
    public void tick() { runOnce(); }

    /** One tick: the background lock or nothing, then at most one package. */
    synchronized Outcome runOnce() {
        if (!lock.tryAcquire()) return Outcome.LOCKED;
        try {
            return next();
        } catch (RuntimeException failed) {
            LOG.log(System.Logger.Level.WARNING, TAG + " tick skipped: " + failed.getClass().getSimpleName());
            return Outcome.FAILED;
        } finally {
            lock.release();
        }
    }

    private Outcome next() {
        int unusedDays = engine.unusedDays(), horizonDays = engine.expiringHorizonDays();
        List<PackageRef> due = store.due(unusedDays, horizonDays, PolicyInsightCounts.DEFINITION_VERSION);
        Set<String> dueKeys = new HashSet<>();
        for (var ref : due) dueKeys.add(key(ref, unusedDays, horizonDays));
        attempts.keySet().retainAll(dueKeys);
        pending.retainAll(dueKeys);
        for (var ref : due) {
            String key = key(ref, unusedDays, horizonDays);
            if (pending.contains(key)) continue;
            return count(ref, key, unusedDays, horizonDays);
        }
        return Outcome.IDLE;
    }

    private static String key(PackageRef ref, int unusedDays, int horizonDays) {
        return ref.policyId() + "\u0000" + ref.collectedAt() + "\u0000" + unusedDays + "\u0000" + horizonDays;
    }

    private Outcome count(PackageRef ref, String key, int unusedDays, int horizonDays) {
        // The UTC date of the collection: the ledger day I13 and I14 are evaluated against (ratified answer Q5).
        LocalDate ledgerDay = LocalDate.ofInstant(ref.collectedAt(), ZoneOffset.UTC);
        PolicySnapshot snapshot;
        List<CountRow> rows;
        Header header;
        try {
            var found = engine.find(ref.policyId());
            if (found.isEmpty()) return Outcome.SNAPSHOT_CHANGED;
            snapshot = found.get();
            if (!snapshot.ruleComplete() && snapshot.failures().stream().anyMatch(f -> COLLECTION_PENDING.equals(f.reason()))) {
                pending.add(key);
                return Outcome.PENDING_SKIPPED;
            }
            if (!snapshot.ruleComplete()) {
                header = notCounted(ref, PolicyInsightCountRepository.COLLECTION_INCOMPLETE, unusedDays, horizonDays);
                rows = List.of();
            } else {
                var report = engine.report(snapshot, unusedDays, horizonDays, ref.collectedAt(), ledgerDay);
                rows = PolicyInsightCounts.rows(snapshot, report);
                header = new Header(null, ref.policyId(), ref.collectedAt(), ref.sourceId(), ref.containerId(), ref.vendor(),
                    PolicyInsightCountRepository.COUNTED, null, unusedDays, horizonDays, ledgerDay, PolicyInsightCounts.DEFINITION_VERSION,
                    PolicyInsightCounts.facts(snapshot, report));
            }
            Written written = store.write(header, rows);
            attempts.remove(key);
            return switch (written) {
                case WRITTEN -> PolicyInsightCountRepository.COUNTED.equals(header.countState()) ? Outcome.COUNTED : Outcome.NOT_COUNTED_INCOMPLETE;
                case ALREADY_COUNTED -> Outcome.ALREADY_COUNTED;
                case SNAPSHOT_CHANGED -> Outcome.SNAPSHOT_CHANGED;
            };
        } catch (RuntimeException failed) {
            return failed(ref, key, unusedDays, horizonDays, failed);
        }
    }

    private Outcome failed(PackageRef ref, String key, int unusedDays, int horizonDays, RuntimeException failure) {
        int n = attempts.merge(key, 1, Integer::sum);
        if (n < MAX_ATTEMPTS) {
            LOG.log(System.Logger.Level.WARNING, TAG + " one collection not counted (attempt " + n + " of " + MAX_ATTEMPTS + "): "
                + failure.getClass().getSimpleName() + "; retried on a later tick");
            return Outcome.FAILED;
        }
        try {
            store.write(notCounted(ref, PolicyInsightCountRepository.ENGINE_FAILED, unusedDays, horizonDays), List.of());
            attempts.remove(key);
            LOG.log(System.Logger.Level.WARNING, TAG + " one collection stored as ENGINE_FAILED after " + MAX_ATTEMPTS + " attempts: "
                + failure.getClass().getSimpleName());
            return Outcome.ENGINE_FAILED;
        } catch (RuntimeException alsoFailed) {
            LOG.log(System.Logger.Level.WARNING, TAG + " the ENGINE_FAILED header could not be written: " + alsoFailed.getClass().getSimpleName()
                + "; retried on a later tick");
            return Outcome.FAILED;
        }
    }

    private static Header notCounted(PackageRef ref, String reason, int unusedDays, int horizonDays) {
        return new Header(null, ref.policyId(), ref.collectedAt(), ref.sourceId(), ref.containerId(), ref.vendor(),
            PolicyInsightCountRepository.NOT_COUNTED, reason, unusedDays, horizonDays, null, PolicyInsightCounts.DEFINITION_VERSION, null);
    }
}
