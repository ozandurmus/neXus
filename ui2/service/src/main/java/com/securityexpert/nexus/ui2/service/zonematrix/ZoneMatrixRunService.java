package com.securityexpert.nexus.ui2.service.zonematrix;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository.Version;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.CompletionPlan;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.FailureReason;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.PriorFinding;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.PriorHistory;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ResolutionUpdate;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ResolvedByVersionFinding;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ResolvedFinding;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;
import com.securityexpert.nexus.ui2.service.policy.HaPolicyPairing;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.FindingIdentity;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.RuleEvaluation;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.KnownFinding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Status;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.CountHeadline;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.CoveredPolicy;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.PolicyInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.PolicyStaleness;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.RunState;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.StalenessThreshold;
import com.sun.management.ThreadMXBean;
import java.lang.management.ManagementFactory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntSupplier;
import java.util.function.LongUnaryOperator;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Zone matrix delivery steps 4b-1 and 4b-2a: durable evaluation runs on the engine's own bounded pool, atomic finding
 * lifecycle transitions, publish and completed-collection triggers, and deterministic staleness / coverage / findings
 * projections (ZONE_MATRIX_CONTRACT.md sections 5.1, 5.9, 7.1, 7.2, 8.1-8.3, 9, and Amendment 2026-11-23).
 *
 * <ul>
 *   <li><b>Own pool.</b> {@value #THREADS} threads and a bounded queue of {@value #QUEUE_CAPACITY}, never the interactive
 *       {@code PolicyBulkhead}. At most one run per policy source: a second {@link #submit} for a policy whose run is
 *       still {@code RUNNING} returns that run's id, never a parallel run (in process by the in-flight map, across
 *       pods by the database's one-{@code RUNNING}-per-policy index). A full queue ends the new run {@code FAILED}
 *       {@code POOL_SATURATED}.</li>
 *   <li><b>Hard time limit</b> ({@code ui2.zone-matrix.run-time-limit-seconds}, default 30 s per section 9), counted
 *       from the moment the run starts executing: on expiry a watchdog ends the run {@code FAILED} {@code TIME_LIMIT}
 *       and interrupts its thread; an evaluation that still finishes afterwards finds the run no longer
 *       {@code RUNNING} and writes nothing.</li>
 *   <li><b>Heap ceiling</b> (section 9). The synchronous evaluation is measured by cumulative heap bytes allocated
 *       by its own pool thread since the run started, not by JVM-wide usage or retained live heap. If thread
 *       allocation accounting is unsupported or disabled, there is no measured heap failure; an
 *       {@link OutOfMemoryError} still ends the run {@code FAILED} {@code HEAP_LIMIT}.</li>
 *   <li><b>One transaction with finding lifecycle</b> ({@code ZM-25}, {@code ZM-34}, {@code ZM-36}, {@code ZM-39},
 *       {@code ZM-42}). Prior {@code COMPLETE}-run findings of the policy source are read under the {@code FOR UPDATE}
 *       lock, passed through {@link ZoneMatrixFindingLifecycle#next}, resolved prior rows update only V267's granted
 *       lifecycle columns, and this run's findings and {@code COMPLETE} state commit together.</li>
 *   <li><b>Triggers</b> ({@code ZM-8}, section 5.1). Publishing an active version submits runs for every evaluable
 *       ({@code CP}, {@code PAN}) policy; {@link #submitCompletedCollections()} polls {@code PolicyCatalog} (which
 *       reflects completed {@code policy_snapshot} writes only, never {@code policy_collection_checkpoint}) and submits
 *       once per new {@code collected_at} against the active version. A run on the same
 *       {@code (version_id, snapshot_collected_at)} is not repeated, except that one that ended {@code FAILED}
 *       {@code POOL_SATURATED} or {@code INTERRUPTED_AT_STARTUP} is submitted once more (at most one automatic retry
 *       per snapshot); any other failure is never retried.</li>
 *   <li><b>Logging</b> ({@code ZM-10}): run id, policy id, version id / number, content sha256, state, failure or
 *       refusal code, counts and duration only; never zone names, blocks, addresses or rule names, and never an
 *       exception message or stack trace.</li>
 * </ul>
 */
public final class ZoneMatrixRunService implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(ZoneMatrixRunService.class);

    /** Section 9: at most two runs in total on the own pool. */
    public static final int THREADS = 2;
    /** Bounded queue of runs waiting for a pool thread. */
    public static final int QUEUE_CAPACITY = 64;
    /** Section 9 hard ceiling for the largest policy. */
    public static final Duration DEFAULT_TIME_LIMIT = Duration.ofSeconds(30);
    /** Section 9 hard additional-heap ceiling for the largest policy (512 MB). */
    public static final long DEFAULT_HEAP_CEILING_BYTES = 512L * 1024L * 1024L;
    /** Default interval between watchdog heap-ceiling samples during a run. */
    public static final Duration DEFAULT_HEAP_SAMPLE_INTERVAL = Duration.ofMillis(25);
    /**
     * Section 3.5 & 7.2: findings resolved by a version change are shown on the Overview for 7 days. Since Amendment
     * 2026-12-09 this is the default of the operator setting {@code resolved_window_days} (1 to 90), not the value in force:
     * {@link #resolvedByVersionWindow()} is. The stored-summary keys {@code total_last_7_days}, {@code last_7_days} and
     * {@code resolved_by_version_change_last_7_days} keep their legacy names: "last_7_days" now means "in the window".
     */
    public static final Duration DEFAULT_RESOLVED_BY_VERSION_WINDOW = Duration.ofDays(7);
    /** The shipped default window under its former name (the default of the setting; see {@link #DEFAULT_RESOLVED_BY_VERSION_WINDOW}). */
    public static final Duration RESOLVED_BY_VERSION_OVERVIEW_WINDOW = DEFAULT_RESOLVED_BY_VERSION_WINDOW;
    /**
     * Section 5.8: fixed reason for a non-evaluated policy source whose vendor has no policy collection. Stored ASA / FGT
     * policies carry {@link ZoneMatrixEvaluator#VENDOR_NOT_EVALUATED_IN_PHASE_REASON} instead (Amendment 2026-11-30);
     * {@link ZoneMatrixEvaluator#notEvaluatedReason(String)} picks one.
     */
    public static final String NOT_EVALUATED_REASON = ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON;

    private static final Set<String> STORED_OUTCOMES = Set.of(ZoneMatrixEvaluator.OUTCOME_VIOLATION,
            ZoneMatrixEvaluator.OUTCOME_UNKNOWN, ZoneMatrixEvaluator.OUTCOME_NOT_EVALUABLE);

    /** What {@link #submit} did: started a new run, or returned the policy's run that is still {@code RUNNING}. */
    public record Submission(String runId, boolean alreadyRunning, String state) {}

    /** Coverage and staleness assessment of one evaluable ({@code CP}, {@code PAN}) policy (sections 5.9, 7.1). */
    public record PolicyCoverage(
            String policyId,
            String policyName,
            String vendor,
            String sourceId,
            String sourceName,
            String containerId,
            String containerName,
            String collectedAt,
            int ruleCount,
            PolicyStaleness staleness,
            String coverage,
            List<String> coverageItems,
            int collectionFailures,
            ZoneMatrixRunRepository.Run latestCompleteRun,
            ZoneMatrixRunRepository.Run latestRun,
            boolean latestRunRetriedOnce,
            ZoneMatrixRuleCountSplit ruleCountSplit) {
        /** A coverage row without a rule count by rulebase (UNKNOWN on the screens). */
        public PolicyCoverage(String policyId, String policyName, String vendor, String sourceId, String sourceName,
                String containerId, String containerName, String collectedAt, int ruleCount, PolicyStaleness staleness,
                String coverage, List<String> coverageItems, int collectionFailures,
                ZoneMatrixRunRepository.Run latestCompleteRun, ZoneMatrixRunRepository.Run latestRun,
                boolean latestRunRetriedOnce) {
            this(policyId, policyName, vendor, sourceId, sourceName, containerId, containerName, collectedAt, ruleCount,
                    staleness, coverage, coverageItems, collectionFailures, latestCompleteRun, latestRun,
                    latestRunRetriedOnce, ZoneMatrixRuleCountSplit.UNKNOWN);
        }

        /** A coverage row whose latest run is not marked as the one bounded retry. */
        public PolicyCoverage(String policyId, String policyName, String vendor, String sourceId, String sourceName,
                String containerId, String containerName, String collectedAt, int ruleCount, PolicyStaleness staleness,
                String coverage, List<String> coverageItems, int collectionFailures,
                ZoneMatrixRunRepository.Run latestCompleteRun, ZoneMatrixRunRepository.Run latestRun) {
            this(policyId, policyName, vendor, sourceId, sourceName, containerId, containerName, collectedAt, ruleCount,
                    staleness, coverage, coverageItems, collectionFailures, latestCompleteRun, latestRun, false);
        }

        public PolicyCoverage {
            Objects.requireNonNull(policyId, "policyId");
            Objects.requireNonNull(staleness, "staleness");
            Objects.requireNonNull(coverage, "coverage");
            coverageItems = List.copyOf(coverageItems);
            if (ruleCountSplit == null) ruleCountSplit = ZoneMatrixRuleCountSplit.UNKNOWN;
        }
    }

    /** A policy or device in {@link PolicyCatalog} whose vendor has no policy collection (section 5.8). */
    public record NotEvaluatedPolicy(
            String id,
            String name,
            String vendor,
            String sourceId,
            String sourceName,
            String reason) {
        public NotEvaluatedPolicy {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(reason, "reason");
        }
    }

    /**
     * One open or undecided finding from a policy's latest {@code COMPLETE} run, with its version and staleness.
     * {@code haPairOutcome} is the policy pairing outcome ({@code SAME}, {@code HA_POLICY_DIVERGENT}, {@code UNKNOWN}) of
     * the HA pair the policy's unit belongs to (Amendment 2026-11-30, A.1 Q2), {@code null} for a unit in no pair or when
     * the pairing is unavailable. {@code sameContentAsPeer} is true for the member of a {@code SAME} pair that the
     * headline does not count because its peer, the deterministic representative, carries the same content.
     */
    public record StoredFinding(
            String runId,
            String versionId,
            int versionNumber,
            String contentSha256,
            ZoneMatrixStaleness.Verdict policyStaleness,
            Duration snapshotAge,
            ZoneMatrixRunRepository.Finding finding,
            Long findingId,
            String haPairOutcome,
            boolean sameContentAsPeer) {
        public StoredFinding {
            Objects.requireNonNull(runId, "runId");
            Objects.requireNonNull(versionId, "versionId");
            Objects.requireNonNull(contentSha256, "contentSha256");
            Objects.requireNonNull(policyStaleness, "policyStaleness");
            Objects.requireNonNull(finding, "finding");
        }

        /**
         * A stored finding of a policy that is in no HA pair, or whose pair outcome is not known: it carries no pair
         * outcome (never a guessed one) and counts as itself.
         */
        public StoredFinding(String runId, String versionId, int versionNumber, String contentSha256,
                ZoneMatrixStaleness.Verdict policyStaleness, Duration snapshotAge, ZoneMatrixRunRepository.Finding finding,
                Long findingId) {
            this(runId, versionId, versionNumber, contentSha256, policyStaleness, snapshotAge, finding, findingId,
                    null, false);
        }

        /** A stored finding without its opaque id (a store that keeps none): no per-finding witness read is offered. */
        public StoredFinding(String runId, String versionId, int versionNumber, String contentSha256,
                ZoneMatrixStaleness.Verdict policyStaleness, Duration snapshotAge, ZoneMatrixRunRepository.Finding finding) {
            this(runId, versionId, versionNumber, contentSha256, policyStaleness, snapshotAge, finding, null);
        }
    }

    /** Stored fleet headline against the active version (section 7.2, ZM-26, ZM-35). */
    public record StoredHeadline(
            String versionId,
            int versionNumber,
            int distinctViolatingRules,
            int violatedZonePairs,
            int criticalRules,
            int coveredByEarlierRule,
            int conditionalRules,
            int outsideHeadlineOrderedLayer,
            int notEvaluableFindings,
            int unknownFindings,
            int becameUndecidedFindings,
            int stalePolicies,
            int incompletePolicies,
            int olderVersionPolicies,
            int notEvaluatedPolicies,
            CountHeadline stalenessHeadline,
            boolean exact,
            String countText,
            String text,
            String outsideHeadlineText) {
        public StoredHeadline {
            Objects.requireNonNull(versionId, "versionId");
            Objects.requireNonNull(stalenessHeadline, "stalenessHeadline");
            Objects.requireNonNull(countText, "countText");
            Objects.requireNonNull(text, "text");
        }
    }

    /**
     * Open violations of one matrix cell on the active version (section 7.1 Matrix tab, 7.2 per-cell counts).
     * {@code headlineRules} = distinct open (policy source, rule uid) in the headline set that violate the cell;
     * {@code outsideHeadlineRules} = the same for rules that appear only in the outside-headline set;
     * {@code highestSeverity} is the highest severity among the counted violating cells, {@code null} when unknown.
     * A destination of {@code null} is a stored pair with no readable destination (shown as UNKNOWN).
     */
    public record CellCount(
            String sourceZoneId,
            String destinationZoneId,
            int headlineRules,
            int outsideHeadlineRules,
            String highestSeverity) {
        public CellCount {
            Objects.requireNonNull(sourceZoneId, "sourceZoneId");
        }
    }

    /** One stored zone-definition gap from a covered policy's latest {@code COMPLETE} run on the active version (§3.3). */
    public record StoredZoneDefinitionGap(
            String policySourceId,
            String runId,
            String versionId,
            int versionNumber,
            ZoneMatrixRunRepository.ZoneDefinitionGap gap) {
        public StoredZoneDefinitionGap {
            Objects.requireNonNull(policySourceId, "policySourceId");
            Objects.requireNonNull(runId, "runId");
            Objects.requireNonNull(versionId, "versionId");
            Objects.requireNonNull(gap, "gap");
        }
    }

    /** Complete deterministic read projection across stored runs, findings, staleness, gaps and version-change resolutions. */
    public record StoredSummary(
            Instant evaluatedAt,
            StalenessThreshold stalenessThreshold,
            Version activeVersion,
            List<PolicyCoverage> policies,
            List<NotEvaluatedPolicy> notEvaluated,
            List<StoredFinding> findings,
            StoredHeadline headline,
            List<ResolvedByVersionFinding> resolvedByVersionChangeLast7Days,
            Map<String, List<ResolvedByVersionFinding>> resolvedByVersionChangeByVersion,
            List<CellCount> cellCounts,
            List<StoredZoneDefinitionGap> zoneDefinitionGaps,
            int resolvedWindowDays) {
        public StoredSummary {
            if (resolvedWindowDays < 1) throw new IllegalArgumentException("resolvedWindowDays must be at least 1");
            Objects.requireNonNull(evaluatedAt, "evaluatedAt");
            Objects.requireNonNull(stalenessThreshold, "stalenessThreshold");
            policies = List.copyOf(policies);
            notEvaluated = List.copyOf(notEvaluated);
            findings = List.copyOf(findings);
            resolvedByVersionChangeLast7Days = List.copyOf(resolvedByVersionChangeLast7Days);
            Map<String, List<ResolvedByVersionFinding>> copy = new LinkedHashMap<>();
            resolvedByVersionChangeByVersion.forEach((k, v) -> copy.put(k, List.copyOf(v)));
            resolvedByVersionChangeByVersion = Collections.unmodifiableMap(copy);
            // null = no active version, so no cell counts; an empty list = an active version with no open violation.
            cellCounts = cellCounts == null ? null : List.copyOf(cellCounts);
            zoneDefinitionGaps = zoneDefinitionGaps == null ? List.of() : List.copyOf(zoneDefinitionGaps);
        }

        /** Whether gap evidence covers every evaluable policy in the requested scope on the active version. */
        public boolean zoneDefinitionGapsComplete(String policyId) {
            if (activeVersion == null || activeVersion.number() == null) return false;
            // A policy that was not evaluated has no gap evidence: UNKNOWN, never a proven zero.
            for (NotEvaluatedPolicy skipped : notEvaluated) {
                if (policyId == null || policyId.equals(skipped.id())) return false;
            }
            boolean hasPolicy = false;
            for (PolicyCoverage policy : policies) {
                if (policyId != null && !policyId.equals(policy.policyId())) continue;
                hasPolicy = true;
                var latest = policy.latestRun();
                var completed = policy.latestCompleteRun();
                if (latest == null || completed == null || !ZoneMatrixRunRepository.STATE_COMPLETE.equals(latest.state())
                        || !latest.runId().equals(completed.runId()) || !activeVersion.versionId().equals(completed.versionId())
                        || !"COMPLETE".equals(policy.coverage()) || completed.zoneDefinitionGaps() == null) {
                    return false;
                }
            }
            return hasPolicy;
        }

        public StoredSummary(
                Instant evaluatedAt,
                StalenessThreshold stalenessThreshold,
                Version activeVersion,
                List<PolicyCoverage> policies,
                List<NotEvaluatedPolicy> notEvaluated,
                List<StoredFinding> findings,
                StoredHeadline headline,
                List<ResolvedByVersionFinding> resolvedByVersionChangeLast7Days,
                Map<String, List<ResolvedByVersionFinding>> resolvedByVersionChangeByVersion,
                List<CellCount> cellCounts) {
            this(evaluatedAt, stalenessThreshold, activeVersion, policies, notEvaluated, findings, headline,
                    resolvedByVersionChangeLast7Days, resolvedByVersionChangeByVersion, cellCounts, List.of());
        }

        /** The window in force is the default 7 days: what every summary was before the setting existed. */
        public StoredSummary(
                Instant evaluatedAt,
                StalenessThreshold stalenessThreshold,
                Version activeVersion,
                List<PolicyCoverage> policies,
                List<NotEvaluatedPolicy> notEvaluated,
                List<StoredFinding> findings,
                StoredHeadline headline,
                List<ResolvedByVersionFinding> resolvedByVersionChangeLast7Days,
                Map<String, List<ResolvedByVersionFinding>> resolvedByVersionChangeByVersion,
                List<CellCount> cellCounts,
                List<StoredZoneDefinitionGap> zoneDefinitionGaps) {
            this(evaluatedAt, stalenessThreshold, activeVersion, policies, notEvaluated, findings, headline,
                    resolvedByVersionChangeLast7Days, resolvedByVersionChangeByVersion, cellCounts, zoneDefinitionGaps,
                    (int) DEFAULT_RESOLVED_BY_VERSION_WINDOW.toDays());
        }
    }

    private record HeadlineRuleKey(String policySourceId, String ruleUid) {}

    private record CellKey(String sourceZone, String destinationZone) {}

    private static final LongUnaryOperator DEFAULT_THREAD_ALLOCATED_BYTES = threadAllocationCounter();

    private static LongUnaryOperator threadAllocationCounter() {
        try {
            if (ManagementFactory.getThreadMXBean() instanceof ThreadMXBean bean
                    && bean.isThreadAllocatedMemorySupported()) {
                return bean::getThreadAllocatedBytes; // Returns -1 if allocation accounting is disabled.
            }
        } catch (NoClassDefFoundError | SecurityException ignored) {
            // Optional JDK extension unavailable (or access denied).
        }
        return threadId -> -1L;
    }

    private final ZoneMatrixRunRepository runs;
    private final ZoneMatrixRepository versions;
    private final PolicyCatalog catalog;
    private final ObjectMapper mapper;
    private final Clock clock;
    private final Duration timeLimit;
    private final long heapCeilingBytes;
    private final Duration heapSampleInterval;
    private final LongUnaryOperator threadAllocatedBytes;
    private final Supplier<StalenessThreshold> stalenessThreshold;
    /** The days a version-change resolution stays listed (Amendment 2026-12-09); {@code null} until wired = the default 7. */
    private volatile IntSupplier resolvedWindowDays;
    private final ExecutorService pool;
    private final ScheduledExecutorService watchdog;
    private final Map<String, String> inFlight = new ConcurrentHashMap<>();
    private final Object admission = new Object();
    /** Source of the stored HA policy pairing outcomes (Q2); {@code null} until wired, then every member counts itself. */
    private volatile Supplier<List<HaPolicyPairing.Result>> haPairResults;

    public ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit) {
        this(runs, versions, catalog, mapper, clock, timeLimit, ZoneMatrixStaleness.INTERIM_PO_2026_11_23,
                DEFAULT_HEAP_CEILING_BYTES, DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES,
                newPool(), newWatchdog());
    }

    public ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, long heapCeilingBytes) {
        this(runs, versions, catalog, mapper, clock, timeLimit, ZoneMatrixStaleness.INTERIM_PO_2026_11_23,
                heapCeilingBytes, DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES, newPool(), newWatchdog());
    }

    /** Injects cumulative allocated bytes by platform thread ID (negative when unavailable). */
    public ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, long heapCeilingBytes, LongUnaryOperator threadAllocatedBytes) {
        this(runs, versions, catalog, mapper, clock, timeLimit, ZoneMatrixStaleness.INTERIM_PO_2026_11_23,
                heapCeilingBytes, DEFAULT_HEAP_SAMPLE_INTERVAL, threadAllocatedBytes, newPool(), newWatchdog());
    }

    public ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, StalenessThreshold stalenessThreshold) {
        this(runs, versions, catalog, mapper, clock, timeLimit, stalenessThreshold, DEFAULT_HEAP_CEILING_BYTES,
                DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES, newPool(), newWatchdog());
    }

    public ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, StalenessThreshold stalenessThreshold,
            long heapCeilingBytes) {
        this(runs, versions, catalog, mapper, clock, timeLimit, stalenessThreshold, heapCeilingBytes,
                DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES, newPool(), newWatchdog());
    }

    ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, ExecutorService pool,
            ScheduledExecutorService watchdog) {
        this(runs, versions, catalog, mapper, clock, timeLimit, ZoneMatrixStaleness.INTERIM_PO_2026_11_23,
                DEFAULT_HEAP_CEILING_BYTES, DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES, pool, watchdog);
    }

    ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, long heapCeilingBytes, LongUnaryOperator threadAllocatedBytes,
            ExecutorService pool, ScheduledExecutorService watchdog) {
        this(runs, versions, catalog, mapper, clock, timeLimit, ZoneMatrixStaleness.INTERIM_PO_2026_11_23,
                heapCeilingBytes, DEFAULT_HEAP_SAMPLE_INTERVAL, threadAllocatedBytes, pool, watchdog);
    }

    ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, StalenessThreshold stalenessThreshold,
            ExecutorService pool, ScheduledExecutorService watchdog) {
        this(runs, versions, catalog, mapper, clock, timeLimit, stalenessThreshold, DEFAULT_HEAP_CEILING_BYTES,
                DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES, pool, watchdog);
    }

    /**
     * Production wiring (the stored operator setting): {@code stalenessThreshold} is read at the time of every summary, so a
     * change of the setting reaches the next read. A {@code null} supplier, or one that fails or answers {@code null}, is the
     * labelled interim value (Amendment 2026-11-23).
     */
    public ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, long heapCeilingBytes,
            Supplier<StalenessThreshold> stalenessThreshold) {
        this(runs, versions, catalog, mapper, clock, timeLimit, stalenessThreshold, heapCeilingBytes,
                DEFAULT_HEAP_SAMPLE_INTERVAL, DEFAULT_THREAD_ALLOCATED_BYTES, newPool(), newWatchdog());
    }

    ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, StalenessThreshold stalenessThreshold,
            long heapCeilingBytes, Duration heapSampleInterval, LongUnaryOperator threadAllocatedBytes,
            ExecutorService pool, ScheduledExecutorService watchdog) {
        this(runs, versions, catalog, mapper, clock, timeLimit, constant(stalenessThreshold), heapCeilingBytes,
                heapSampleInterval, threadAllocatedBytes, pool, watchdog);
    }

    private static Supplier<StalenessThreshold> constant(StalenessThreshold threshold) {
        StalenessThreshold fixed = threshold == null ? ZoneMatrixStaleness.INTERIM_PO_2026_11_23 : threshold;
        return () -> fixed;
    }

    ZoneMatrixRunService(ZoneMatrixRunRepository runs, ZoneMatrixRepository versions, PolicyCatalog catalog,
            ObjectMapper mapper, Clock clock, Duration timeLimit, Supplier<StalenessThreshold> stalenessThreshold,
            long heapCeilingBytes, Duration heapSampleInterval, LongUnaryOperator threadAllocatedBytes,
            ExecutorService pool, ScheduledExecutorService watchdog) {
        this.runs = Objects.requireNonNull(runs, "runs");
        this.versions = Objects.requireNonNull(versions, "versions");
        this.catalog = catalog;
        this.mapper = Objects.requireNonNull(mapper, "mapper");
        this.clock = Objects.requireNonNull(clock, "clock");
        if (timeLimit == null || timeLimit.isNegative() || timeLimit.isZero()) {
            throw new IllegalArgumentException("the zone matrix run time limit must be positive");
        }
        this.timeLimit = timeLimit;
        if (heapCeilingBytes <= 0L) {
            throw new IllegalArgumentException("the zone matrix run heap ceiling must be positive");
        }
        this.heapCeilingBytes = heapCeilingBytes;
        if (heapSampleInterval == null || heapSampleInterval.isNegative() || heapSampleInterval.isZero()) {
            throw new IllegalArgumentException("the zone matrix run heap sample interval must be positive");
        }
        this.heapSampleInterval = heapSampleInterval;
        this.threadAllocatedBytes = Objects.requireNonNull(threadAllocatedBytes, "threadAllocatedBytes");
        this.stalenessThreshold = stalenessThreshold == null
                ? () -> ZoneMatrixStaleness.INTERIM_PO_2026_11_23
                : stalenessThreshold;
        this.pool = Objects.requireNonNull(pool, "pool");
        this.watchdog = Objects.requireNonNull(watchdog, "watchdog");
    }

    /**
     * Wires the stored HA policy pairing outcomes ({@link HaPolicyPairing}): the headline counts a {@code SAME} pair once
     * while both members are {@code CURRENT} (Q2). Without a source, or when it fails, every member counts itself and no
     * finding carries a pair outcome: a pair is never merged on a guess.
     */
    public void setHaPairResults(Supplier<List<HaPolicyPairing.Result>> source) {
        this.haPairResults = source;
    }

    /**
     * Wires the operator setting for the days a finding resolved by a version change stays listed (Amendment 2026-12-09),
     * read at every summary. Without a source, or when it fails or answers a value outside 1 to 90, the window is the
     * default {@link #DEFAULT_RESOLVED_BY_VERSION_WINDOW}: a settings problem never fails a summary or a run.
     */
    public void setResolvedWindowDays(IntSupplier source) {
        this.resolvedWindowDays = source;
    }

    /** The resolved-by-version window in force at this call (the stored operator value, else the default 7 days). */
    public Duration resolvedByVersionWindow() {
        IntSupplier source = resolvedWindowDays;
        if (source != null) {
            try {
                int days = source.getAsInt();
                if (days >= ZoneMatrixSettingsService.MIN_RESOLVED_WINDOW_DAYS
                        && days <= ZoneMatrixSettingsService.MAX_RESOLVED_WINDOW_DAYS) {
                    return Duration.ofDays(days);
                }
            } catch (RuntimeException e) {
                LOG.warn("zone_matrix_resolved_window_read_failed error_class={}", e.getClass().getSimpleName());
            }
        }
        return DEFAULT_RESOLVED_BY_VERSION_WINDOW;
    }

    /**
     * The staleness threshold in force at this call (defaults to {@link ZoneMatrixStaleness#INTERIM_PO_2026_11_23}). It is
     * read from the supplier every time, never kept from construction; a supplier that fails or answers {@code null} gives
     * the interim value, so a settings problem never fails a summary or a run.
     */
    public StalenessThreshold stalenessThreshold() {
        try {
            StalenessThreshold current = stalenessThreshold.get();
            if (current != null) return current;
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_staleness_threshold_read_failed error_class={}", e.getClass().getSimpleName());
        }
        return ZoneMatrixStaleness.INTERIM_PO_2026_11_23;
    }

    /** The configured additional-heap ceiling in bytes (defaults to {@value #DEFAULT_HEAP_CEILING_BYTES}). */
    public long heapCeilingBytes() {
        return heapCeilingBytes;
    }

    /** The own bounded pool: {@value #THREADS} daemon threads, a bounded queue, refusal when full. */
    static ThreadPoolExecutor newPool() {
        AtomicInteger n = new AtomicInteger();
        return new ThreadPoolExecutor(THREADS, THREADS, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(QUEUE_CAPACITY), r -> {
                    Thread t = new Thread(r, "zone-matrix-run-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                }, new ThreadPoolExecutor.AbortPolicy());
    }

    static ScheduledExecutorService newWatchdog() {
        return Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "zone-matrix-run-watchdog");
            t.setDaemon(true);
            return t;
        });
    }

    /** The production policy catalog, read exactly as {@link ZoneMatrixService#evaluate} reads it. */
    public static PolicyCatalog catalogOf(PolicyQueryService policies) {
        if (policies == null) return null;
        return new ZoneMatrixService.InventoryPolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return policies.catalogViews(); }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                return policies.find(policyId).map(s -> ZoneMatrixPolicyBridge.withDomainObjects(policies, s));
            }
            @Override public Map<String, ClusterMemberBounds.Bound> memberBounds(PolicySnapshot snapshot) {
                return policies.memberBounds(snapshot);
            }
            @Override public Map<String, Instant> confirmedUnchanged() {
                return policies.confirmedUnchanged();
            }
        };
    }

    /**
     * Starts a durable evaluation of one stored policy against the active version, or against the named published
     * version. Refuses (as {@link ZoneMatrixService#evaluate} does) a blank policy id, no active version, an unknown
     * version and a draft. Returns the existing run id when the policy already has a {@code RUNNING} run.
     */
    public Submission submit(String policyId, String versionId) {
        if (policyId == null || policyId.isBlank()) {
            throw new Refused(400, "INVALID_POLICY", "policy_id is required");
        }
        String policy = policyId.strip();
        return submitInternal(policy, versionId, catalogCollectedAt(policy));
    }

    private Submission submitInternal(String policy, String versionId, Instant knownSnapshotCollectedAt) {
        Version version = resolve(versionId);
        String runId;
        synchronized (admission) {
            String inProcess = inFlight.get(policy);
            if (inProcess != null) return new Submission(inProcess, true, ZoneMatrixRunRepository.STATE_RUNNING);
            Optional<String> stored = runs.runningRunOf(policy);
            if (stored.isPresent()) return new Submission(stored.get(), true, ZoneMatrixRunRepository.STATE_RUNNING);
            runId = UUID.randomUUID().toString();
            try {
                runs.start(new ZoneMatrixRunRepository.NewRun(runId, version.versionId(), version.number(),
                        version.contentSha256(), policy, ZoneMatrixEvaluator.ENGINE_VERSION, clock.instant(),
                        knownSnapshotCollectedAt));
            } catch (ZoneMatrixRunRepository.RunningRunExists e) {
                if (e.existingRunId() != null) {
                    return new Submission(e.existingRunId(), true, ZoneMatrixRunRepository.STATE_RUNNING);
                }
                throw new Refused(409, "RUN_IN_PROGRESS", "an evaluation of this policy is finishing; try again");
            }
            inFlight.put(policy, runId);
        }
        LOG.info("zone_matrix_run_started run_id={} policy_id={} version_id={} version_number={} content_sha256={} state={}",
                runId, policy, version.versionId(), version.number(), version.contentSha256(),
                ZoneMatrixRunRepository.STATE_RUNNING);
        try {
            pool.execute(new RunTask(runId, policy, version, knownSnapshotCollectedAt));
        } catch (RejectedExecutionException e) {
            inFlight.remove(policy, runId);
            failAndLog(runId, policy, version, FailureReason.POOL_SATURATED, 0L, knownSnapshotCollectedAt, null);
            return new Submission(runId, false, ZoneMatrixRunRepository.STATE_FAILED);
        }
        return new Submission(runId, false, ZoneMatrixRunRepository.STATE_RUNNING);
    }

    /**
     * Post-publish trigger (section 5.1, ZM-8): submits durable runs against the newly published version for every
     * evaluable ({@code CP}, {@code PAN}, {@code ASA}, {@code FGT}) policy in {@link PolicyCatalog#catalogViews()}. Best-effort: saturation or
     * refusal on one policy is logged with safe tokens only (ZM-10) and never rolls back the published version.
     */
    public List<Submission> submitPublishedVersion(String versionId) {
        if (catalog == null || versionId == null || versionId.isBlank()) return List.of();
        List<Map<String, Object>> views;
        try {
            views = catalog.catalogViews();
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_publish_catalog_failed version_id={} error_class={}",
                    versionId, e.getClass().getSimpleName());
            return List.of();
        }
        List<Submission> out = new ArrayList<>();
        for (Map<String, Object> item : views) {
            String vendor = str(item.get("vendor"));
            if (!isEvaluableVendor(vendor)) continue;
            String id = str(item.get("id"));
            if (id == null || id.isBlank()) continue;
            String policy = id.strip();
            Instant snapCollectedAt = collectedAt(str(item.get("collectedAt")));
            if (!mayStartRunOn(vendor, snapCollectedAt)) continue;
            try {
                out.add(submitInternal(policy, versionId, snapCollectedAt));
            } catch (Refused r) {
                LOG.warn("zone_matrix_publish_submit_refused policy_id={} version_id={} refusal_code={}",
                        policy, versionId, r.code);
            } catch (RuntimeException e) {
                LOG.warn("zone_matrix_publish_submit_failed policy_id={} version_id={} error_class={}",
                        policy, versionId, e.getClass().getSimpleName());
            }
        }
        return List.copyOf(out);
    }

    /**
     * Completed-collection trigger (section 5.1, ZM-8): {@code policy_snapshot} changes only when a {@code CP} or
     * {@code PAN} policy collection finishes completely (checkpoints stay in {@code policy_collection_checkpoint}); an
     * {@code ASA} or {@code FGT} policy changes when a new configuration artefact is stored, and its catalog
     * {@code collectedAt} is that artefact's collection time (A.4, AF-17).
     * Submits a run against the active version when a policy has a parseable {@code collectedAt}, no {@code RUNNING}
     * run, and no finished ({@code COMPLETE} or {@code FAILED}) run for {@code (policyId, activeVersionId)} that
     * already evaluated that exact {@code snapshot_collected_at}; the one exception is the single bounded retry of a
     * {@code POOL_SATURATED} or {@code INTERRUPTED_AT_STARTUP} run ({@link #retryable}).
     */
    public List<Submission> submitCompletedCollections() {
        if (catalog == null) return List.of();
        Optional<Version> activeOpt = versions.active();
        if (activeOpt.isEmpty()) return List.of();
        Version active = activeOpt.get();
        List<Map<String, Object>> views;
        try {
            views = catalog.catalogViews();
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_collection_catalog_failed version_id={} error_class={}",
                    active.versionId(), e.getClass().getSimpleName());
            return List.of();
        }
        List<Submission> out = new ArrayList<>();
        for (Map<String, Object> item : views) {
            String vendor = str(item.get("vendor"));
            if (!isEvaluableVendor(vendor)) continue;
            String id = str(item.get("id"));
            if (id == null || id.isBlank()) continue;
            String policy = id.strip();
            Instant snapCollectedAt = collectedAt(str(item.get("collectedAt")));
            if (snapCollectedAt == null) continue;
            if (inFlight.containsKey(policy) || runs.runningRunOf(policy).isPresent()) continue;
            Optional<ZoneMatrixRunRepository.Run> latestForVersion =
                    runs.latestFinishedForVersion(policy, active.versionId());
            if (latestForVersion.isPresent()
                    && snapCollectedAt.equals(latestForVersion.get().snapshotCollectedAt())) {
                if (!retryable(latestForVersion.get(), policy, active.versionId(), snapCollectedAt)) continue;
                LOG.info("zone_matrix_collection_retry policy_id={} version_id={} failure_reason={}",
                        policy, active.versionId(), latestForVersion.get().failureReason());
            }
            try {
                Submission sub = submitInternal(policy, active.versionId(), snapCollectedAt);
                if (!sub.alreadyRunning()) out.add(sub);
            } catch (Refused r) {
                LOG.warn("zone_matrix_collection_submit_refused policy_id={} version_id={} refusal_code={}",
                        policy, active.versionId(), r.code);
            } catch (RuntimeException e) {
                LOG.warn("zone_matrix_collection_submit_failed policy_id={} version_id={} error_class={}",
                        policy, active.versionId(), e.getClass().getSimpleName());
            }
        }
        return List.copyOf(out);
    }

    /**
     * One automatic retry per snapshot (section 5.1; orchestrator decision 2026-12-01): a run that ended
     * {@code FAILED POOL_SATURATED} or {@code INTERRUPTED_AT_STARTUP} produced no result through no fault of the policy,
     * so the next collection pass submits it once more. Two finished runs of the same
     * {@code (policy, version, snapshotCollectedAt)} end the automation; every other failure reason is never retried.
     */
    private boolean retryable(ZoneMatrixRunRepository.Run latest, String policy, String versionId, Instant snapshotAt) {
        if (!ZoneMatrixRunRepository.STATE_FAILED.equals(latest.state())) return false;
        String reason = latest.failureReason();
        if (!ZoneMatrixRunRepository.FailureReason.POOL_SATURATED.name().equals(reason)
                && !ZoneMatrixRunRepository.FailureReason.INTERRUPTED_AT_STARTUP.name().equals(reason)) {
            return false;
        }
        return runs.finishedRunCount(policy, versionId, snapshotAt) < 2;
    }

    /**
     * True when {@code latest} is the one bounded retry (section 5.1): an earlier finished run of the same
     * {@code (policy, version, snapshotCollectedAt)} ended {@code POOL_SATURATED} or {@code INTERRUPTED_AT_STARTUP}.
     * Read from stored runs only, so it survives a restart; false when the snapshot time is unknown.
     */
    private boolean retriedOnce(ZoneMatrixRunRepository.Run latest) {
        if (latest == null || latest.snapshotCollectedAt() == null) return false;
        return runs.runs(500).stream().anyMatch(r -> !r.runId().equals(latest.runId())
                && r.policySourceId().equals(latest.policySourceId())
                && r.versionId().equals(latest.versionId())
                && latest.snapshotCollectedAt().equals(r.snapshotCollectedAt())
                && ZoneMatrixRunRepository.STATE_FAILED.equals(r.state())
                && (ZoneMatrixRunRepository.FailureReason.POOL_SATURATED.name().equals(r.failureReason())
                        || ZoneMatrixRunRepository.FailureReason.INTERRUPTED_AT_STARTUP.name().equals(r.failureReason())));
    }

    // ---------------------------------------------------------------- stored projections (step 4b-2a)

    /**
     * The stored witness tuples of one finding of a {@code COMPLETE} run (section 8.1), by its opaque id. Reads only: the
     * caller checks the right and writes the audit row before anything is returned ({@link ZoneMatrixService#findingWitness}).
     */
    public Optional<ZoneMatrixRunRepository.StoredFindingWitness> storedWitness(long findingId) {
        return runs.findingWitness(findingId);
    }

    /** Assembles stored coverage, staleness, findings, headline and version-change resolutions using the default threshold. */
    public StoredSummary storedSummary() {
        return storedSummary(stalenessThreshold());
    }

    /** Assembles stored coverage, staleness, findings, headline and version-change resolutions using {@code threshold}. */
    public StoredSummary storedSummary(StalenessThreshold threshold) {
        Objects.requireNonNull(threshold, "threshold");
        Instant now = clock.instant();
        Version active = versions.active().orElse(null);
        String activeVersionId = active == null ? null : active.versionId();

        List<Map<String, Object>> catalogItems = catalog == null ? List.of() : catalog.catalogViews();
        List<Map<String, Object>> evaluableItems = new ArrayList<>();
        List<NotEvaluatedPolicy> notEvaluated = new ArrayList<>();

        for (Map<String, Object> item : catalogItems) {
            String id = str(item.get("id"));
            if (id == null || id.isBlank()) continue;
            String vendor = str(item.get("vendor"));
            if (isEvaluableVendor(vendor)) {
                evaluableItems.add(item);
            } else {
                notEvaluated.add(new NotEvaluatedPolicy(
                        id.strip(),
                        str(item.get("name")),
                        vendor,
                        str(item.get("sourceId")),
                        str(item.get("sourceName")),
                        ZoneMatrixEvaluator.notEvaluatedReason(vendor)));
            }
        }

        evaluableItems.sort(Comparator
                .comparing((Map<String, Object> m) -> strOrEmpty(m.get("vendor")))
                .thenComparing(m -> strOrEmpty(m.get("id")).strip()));
        notEvaluated.sort(Comparator
                .comparing((NotEvaluatedPolicy p) -> strOrEmpty(p.vendor()))
                .thenComparing(NotEvaluatedPolicy::id));

        List<PolicyCoverage> policies = new ArrayList<>(evaluableItems.size());
        List<CoveredPolicy> coveredForHeadline = new ArrayList<>(evaluableItems.size());
        List<StoredFinding> storedFindings = new ArrayList<>();
        List<StoredZoneDefinitionGap> storedGaps = new ArrayList<>();

        int stalePolicies = 0;
        int incompletePolicies = 0;
        int olderVersionPolicies = 0;
        int notEvaluableFindings = 0;
        int unknownFindings = 0;
        int becameUndecidedFindings = 0;

        Map<HeadlineRuleKey, List<ZoneMatrixRunRepository.Finding>> headlineByRule = new LinkedHashMap<>();
        Set<HeadlineRuleKey> outsideHeadlineRules = new LinkedHashSet<>();
        Set<String> headlineZonePairs = new LinkedHashSet<>();
        Map<CellKey, Set<HeadlineRuleKey>> headlineRulesByCell = new LinkedHashMap<>();
        Map<CellKey, Set<HeadlineRuleKey>> outsideRulesByCell = new LinkedHashMap<>();
        Map<CellKey, Map<HeadlineRuleKey, String>> severityByCell = new LinkedHashMap<>();

        // Q2: the stored HA policy pairing outcome of each ASA / FortiGate unit and context. The headline tally of a
        // violation waits until every policy's staleness is known, because a pair counts once only while both are CURRENT.
        Map<HaSlot, HaPolicyPairing.Result> haBySlot = haPairingBySlot();
        Map<String, Boolean> currentByPolicy = new HashMap<>();
        List<PendingHeadlineTally> pendingTally = new ArrayList<>();
        // A policy a completed collection confirmed unchanged is as current as that confirmation.
        Map<String, Instant> confirmed = catalog instanceof ZoneMatrixService.InventoryPolicyCatalog inventory
                ? inventory.confirmedUnchanged() : Map.of();

        for (Map<String, Object> item : evaluableItems) {
            String policyId = str(item.get("id")).strip();
            String collectedAt = str(item.get("collectedAt"));
            int ruleCount = item.get("ruleCount") instanceof Number n ? n.intValue() : 0;

            ZoneMatrixRunRepository.Run latestRun = runs.latestRun(policyId).orElse(null);
            ZoneMatrixRunRepository.Run latestComplete = runs.latestComplete(policyId).orElse(null);

            RunState lastRunState = latestRun == null ? null : toRunState(latestRun.state());
            String citedVersionId = latestComplete == null ? null : latestComplete.versionId();

            PolicyStaleness staleness = ZoneMatrixStaleness.assess(
                    new PolicyInput(policyId, collectedAt, lastRunState, citedVersionId, activeVersionId,
                            confirmed.get(policyId)),
                    now,
                    threshold);

            String coverage = latestComplete != null && "COMPLETE".equals(latestComplete.coverage())
                    && (latestComplete.collectionFailures() == null || latestComplete.collectionFailures() == 0)
                    && Boolean.TRUE.equals(latestComplete.evaluated())
                    ? "COMPLETE"
                    : "INCOMPLETE";
            List<String> coverageItems = latestComplete == null ? List.of() : latestComplete.coverageItems();
            int failures = latestComplete == null || latestComplete.collectionFailures() == null
                    ? 0
                    : latestComplete.collectionFailures();

            currentByPolicy.put(policyId, !staleness.isStale());
            HaSlot haSlot = haSlotOf(str(item.get("vendor")), str(item.get("sourceId")), str(item.get("containerName")));
            HaPolicyPairing.Result haResult = haSlot == null ? null : haBySlot.get(haSlot);
            String haPairOutcome = haResult == null ? null : haResult.outcome().name();
            if (staleness.isStale()) stalePolicies++;
            if (!"COMPLETE".equals(coverage)) incompletePolicies++;
            if (latestComplete != null && activeVersionId != null && !activeVersionId.equals(latestComplete.versionId())) {
                olderVersionPolicies++;
            }

            policies.add(new PolicyCoverage(
                    policyId,
                    str(item.get("name")),
                    str(item.get("vendor")),
                    str(item.get("sourceId")),
                    str(item.get("sourceName")),
                    str(item.get("containerId")),
                    str(item.get("containerName")),
                    collectedAt,
                    ruleCount,
                    staleness,
                    coverage,
                    coverageItems,
                    failures,
                    latestComplete,
                    latestRun,
                    retriedOnce(latestRun),
                    ZoneMatrixRuleCountSplit.of(item)));
            coveredForHeadline.add(new CoveredPolicy(staleness, coverage));

            if (latestComplete != null) {
                boolean onActiveVersion = activeVersionId != null && activeVersionId.equals(latestComplete.versionId());
                if (onActiveVersion && latestComplete.zoneDefinitionGaps() != null) {
                    for (ZoneMatrixRunRepository.ZoneDefinitionGap g : latestComplete.zoneDefinitionGaps()) {
                        storedGaps.add(new StoredZoneDefinitionGap(
                                policyId,
                                latestComplete.runId(),
                                latestComplete.versionId(),
                                latestComplete.versionNumber(),
                                g));
                    }
                }
                for (ZoneMatrixRunRepository.IdentifiedFinding identified : runs.identifiedFindingsOf(latestComplete.runId())) {
                    ZoneMatrixRunRepository.Finding f = identified.finding();
                    if (f.resolvedAt() != null) continue;
                    storedFindings.add(new StoredFinding(
                            latestComplete.runId(),
                            latestComplete.versionId(),
                            latestComplete.versionNumber(),
                            latestComplete.contentSha256(),
                            staleness.verdict(),
                            staleness.snapshotAge(),
                            f,
                            identified.findingId(),
                            haPairOutcome,
                            false));
                    if (ZoneMatrixEvaluator.OUTCOME_NOT_EVALUABLE.equals(f.outcome())) notEvaluableFindings++;
                    else if (ZoneMatrixEvaluator.OUTCOME_UNKNOWN.equals(f.outcome())) unknownFindings++;
                    if (f.flags().contains(ZoneMatrixFindingLifecycle.FLAG_BECAME_UNDECIDED)) {
                        becameUndecidedFindings++;
                    }
                    if (onActiveVersion && ZoneMatrixEvaluator.OUTCOME_VIOLATION.equals(f.outcome())) {
                        pendingTally.add(new PendingHeadlineTally(policyId, haSlot, f));
                    }
                }
            }
        }

        // Q2: a SAME pair counts once, through its deterministic representative (member A), while both members are
        // CURRENT; the other member's findings stay listed ("same content") but are not tallied again. A pair that is
        // DIVERGENT, UNKNOWN, stale on either side or missing a member counts each member.
        Set<String> sameContentPolicies = sameContentPolicies(haBySlot, evaluableItems, currentByPolicy);
        for (PendingHeadlineTally pending : pendingTally) {
            if (sameContentPolicies.contains(pending.policyId())) continue;
            ZoneMatrixRunRepository.Finding f = pending.finding();
            HeadlineRuleKey rk = new HeadlineRuleKey(f.policySourceId(), f.ruleUid());
            boolean outsideHeadline = f.flags().contains("DENIED_BY_OTHER_ORDERED_LAYER")
                    || f.flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN");
            tallyCells(f, rk, outsideHeadline ? outsideRulesByCell : headlineRulesByCell, severityByCell);
            if (outsideHeadline) {
                outsideHeadlineRules.add(rk);
            } else {
                headlineByRule.computeIfAbsent(rk, k -> new ArrayList<>()).add(f);
                for (ZoneMatrixRunRepository.Cell c : f.violatedCells()) {
                    headlineZonePairs.add(c.sourceZone() + "->" + c.destinationZone());
                }
                if (f.violatedCells().isEmpty()) {
                    headlineZonePairs.addAll(f.violatedPairs());
                }
            }
        }
        if (!sameContentPolicies.isEmpty()) {
            storedFindings.replaceAll(sf -> sameContentPolicies.contains(sf.finding().policySourceId())
                    ? new StoredFinding(sf.runId(), sf.versionId(), sf.versionNumber(), sf.contentSha256(),
                            sf.policyStaleness(), sf.snapshotAge(), sf.finding(), sf.findingId(), sf.haPairOutcome(), true)
                    : sf);
        }

        outsideHeadlineRules.removeAll(headlineByRule.keySet());

        // Per-cell counts follow the headline: a rule in the headline set counts only as a headline rule, an
        // outside-headline rule counts only when it is not in the headline set. No active version: no cell counts (null).
        List<CellCount> cellCounts = null;
        if (active != null && active.number() != null) {
            Set<CellKey> cellKeys = new LinkedHashSet<>(headlineRulesByCell.keySet());
            cellKeys.addAll(outsideRulesByCell.keySet());
            cellCounts = new ArrayList<>();
            for (CellKey key : cellKeys) {
                Set<HeadlineRuleKey> inHeadline = headlineRulesByCell.getOrDefault(key, Set.of());
                Set<HeadlineRuleKey> outsideOnly = new LinkedHashSet<>(outsideRulesByCell.getOrDefault(key, Set.of()));
                outsideOnly.removeAll(headlineByRule.keySet());
                if (inHeadline.isEmpty() && outsideOnly.isEmpty()) continue;
                String highest = null;
                Map<HeadlineRuleKey, String> severities = severityByCell.getOrDefault(key, Map.of());
                for (HeadlineRuleKey rk : inHeadline) highest = higherSeverity(highest, severities.get(rk));
                for (HeadlineRuleKey rk : outsideOnly) highest = higherSeverity(highest, severities.get(rk));
                cellCounts.add(new CellCount(key.sourceZone(), key.destinationZone(), inHeadline.size(),
                        outsideOnly.size(), highest));
            }
        }

        StoredHeadline headline = null;
        if (active != null && active.number() != null) {
            int n = headlineByRule.size();
            int p = headlineZonePairs.size();
            int critical = 0;
            int covered = 0;
            int conditional = 0;
            for (List<ZoneMatrixRunRepository.Finding> group : headlineByRule.values()) {
                if (group.stream().anyMatch(f -> "CRITICAL".equals(f.highestSeverity()))) critical++;
                if (group.stream().anyMatch(f -> f.flags().contains("COVERED_BY_EARLIER_DENY")
                        || f.flags().contains("INLINE_LAYER_COVER"))) covered++;
                if (group.stream().anyMatch(f -> f.flags().contains("IDENTITY_IGNORED")
                        || f.flags().contains("TIME_IGNORED")
                        || f.flags().contains("CONDITION_IGNORED"))) conditional++;
            }
            int outside = outsideHeadlineRules.size();
            // One rule for both: exact only when staleness/coverage allow it and nothing is undecided (ZM-26).
            CountHeadline stalenessHeadline = ZoneMatrixStaleness.withUndecided(
                    ZoneMatrixStaleness.headline(n, coveredForHeadline),
                    notEvaluableFindings + unknownFindings + becameUndecidedFindings);
            boolean exact = stalenessHeadline.exact();
            String countText = exact ? Integer.toString(n) : "at least " + n;
            int versionNumber = active.number();
            String text;
            if (n == 0) {
                text = exact
                        ? "0 rules violate the zone matrix (v" + versionNumber + ")"
                        : "no proven violations in evaluated rules";
            } else {
                String ruleWord = n == 1 ? "rule violates" : "rules violate";
                String pairWord = p == 1 ? "zone pair" : "zone pairs";
                text = countText + " " + ruleWord + " the zone matrix (v" + versionNumber + ") across "
                        + p + " " + pairWord + "; " + critical + " critical, of which " + covered
                        + " covered by an earlier rule and " + conditional + " conditional (identity / time)";
            }
            String outsideText = outside > 0
                    ? "+" + outside + " outside the headline (other ordered layer denies or unknown)"
                    : null;
            headline = new StoredHeadline(
                    active.versionId(),
                    versionNumber,
                    n,
                    p,
                    critical,
                    covered,
                    conditional,
                    outside,
                    notEvaluableFindings,
                    unknownFindings,
                    becameUndecidedFindings,
                    stalePolicies,
                    incompletePolicies,
                    olderVersionPolicies,
                    notEvaluated.size(),
                    stalenessHeadline,
                    exact,
                    countText,
                    text,
                    outsideText);
        }

        List<ResolvedByVersionFinding> allResolvedByVersion = runs.resolvedByVersionChange(null);
        Duration window = resolvedByVersionWindow();
        Instant cutoff = now.minus(window);
        List<ResolvedByVersionFinding> recentResolved = allResolvedByVersion.stream()
                .filter(r -> !r.resolvedAt().isBefore(cutoff) && !r.resolvedAt().isAfter(now))
                .toList();
        Map<String, List<ResolvedByVersionFinding>> byVersion = groupByResolvingVersion(allResolvedByVersion);

        return new StoredSummary(
                now,
                threshold,
                active,
                policies,
                notEvaluated,
                storedFindings,
                headline,
                recentResolved,
                byVersion,
                cellCounts,
                storedGaps,
                (int) window.toDays());
    }

    /** One unit and context of a stored ASA / FortiGate policy, as {@link HaPolicyPairing} names it (vendor, device, context). */
    private record HaSlot(String vendor, String sourceId, String context) {}

    /** A violation waiting for the Q2 decision before it is counted in the headline. */
    private record PendingHeadlineTally(String policyId, HaSlot slot, ZoneMatrixRunRepository.Finding finding) {}

    private static HaSlot haSlotOf(String vendor, String sourceId, String containerName) {
        if (!isStoredConfigurationVendor(vendor) || sourceId == null || containerName == null) return null;
        return new HaSlot(vendor, sourceId, containerName);
    }

    /**
     * The stored pairing outcome per member slot; empty when the pairing source is not wired or fails (the failure is
     * logged by class only), so that no pair is ever merged without the stored outcome. A result with no context names
     * no slot and is skipped.
     */
    private Map<HaSlot, HaPolicyPairing.Result> haPairingBySlot() {
        Supplier<List<HaPolicyPairing.Result>> source = haPairResults;
        if (source == null) return Map.of();
        List<HaPolicyPairing.Result> results;
        try {
            results = source.get();
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_ha_pairing_unavailable error_class={}", e.getClass().getSimpleName());
            return Map.of();
        }
        if (results == null) return Map.of();
        Map<HaSlot, HaPolicyPairing.Result> bySlot = new HashMap<>();
        for (HaPolicyPairing.Result r : results) {
            if (r == null || r.context() == null || !isStoredConfigurationVendor(r.vendor())) continue;
            bySlot.put(new HaSlot(r.vendor(), r.memberA(), r.context()), r);
            bySlot.put(new HaSlot(r.vendor(), r.memberB(), r.context()), r);
        }
        return bySlot;
    }

    /**
     * Policy ids that the headline does not count again (Q2): the member B policy of every {@code SAME} pair context whose
     * both members are listed policies and {@code CURRENT}. Member A, the deterministic representative, is the one counted.
     */
    private static Set<String> sameContentPolicies(Map<HaSlot, HaPolicyPairing.Result> haBySlot,
            List<Map<String, Object>> evaluableItems, Map<String, Boolean> currentByPolicy) {
        if (haBySlot.isEmpty()) return Set.of();
        Map<HaSlot, String> policyBySlot = new HashMap<>();
        for (Map<String, Object> item : evaluableItems) {
            HaSlot slot = haSlotOf(str(item.get("vendor")), str(item.get("sourceId")), str(item.get("containerName")));
            if (slot != null) policyBySlot.putIfAbsent(slot, str(item.get("id")).strip());
        }
        Set<String> out = new LinkedHashSet<>();
        for (HaPolicyPairing.Result r : new LinkedHashSet<>(haBySlot.values())) {
            if (r.outcome() != HaPolicyPairing.Outcome.SAME) continue;
            String a = policyBySlot.get(new HaSlot(r.vendor(), r.memberA(), r.context()));
            String b = policyBySlot.get(new HaSlot(r.vendor(), r.memberB(), r.context()));
            if (a == null || b == null) continue;
            if (Boolean.TRUE.equals(currentByPolicy.get(a)) && Boolean.TRUE.equals(currentByPolicy.get(b))) out.add(b);
        }
        return out;
    }

    /**
     * Adds {@code rule} to the tally of each cell {@code f} violates: its {@code violatedCells()}, else its
     * {@code violatedPairs()} "src->dst" strings (a pair with no arrow keeps a {@code null} destination), the same
     * fallback the headline's zone-pair set uses. Remembers the highest severity per (cell, rule).
     */
    private static void tallyCells(ZoneMatrixRunRepository.Finding f, HeadlineRuleKey rule,
            Map<CellKey, Set<HeadlineRuleKey>> rulesByCell, Map<CellKey, Map<HeadlineRuleKey, String>> severityByCell) {
        if (!f.violatedCells().isEmpty()) {
            for (ZoneMatrixRunRepository.Cell c : f.violatedCells()) {
                tallyCell(new CellKey(c.sourceZone(), c.destinationZone()), c.severity(), rule, rulesByCell, severityByCell);
            }
            return;
        }
        for (String pair : f.violatedPairs()) {
            int arrow = pair.indexOf("->");
            CellKey key = arrow < 0
                    ? new CellKey(pair, null)
                    : new CellKey(pair.substring(0, arrow), pair.substring(arrow + 2));
            tallyCell(key, null, rule, rulesByCell, severityByCell);
        }
    }

    private static void tallyCell(CellKey key, String severity, HeadlineRuleKey rule,
            Map<CellKey, Set<HeadlineRuleKey>> rulesByCell, Map<CellKey, Map<HeadlineRuleKey, String>> severityByCell) {
        if (key.sourceZone() == null) return;
        rulesByCell.computeIfAbsent(key, k -> new LinkedHashSet<>()).add(rule);
        severityByCell.computeIfAbsent(key, k -> new LinkedHashMap<>()).merge(rule, severity == null ? "" : severity,
                ZoneMatrixRunService::higherSeverityOrEmpty);
    }

    private static final List<String> SEVERITY_RANK = List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");

    private static int severityRank(String severity) {
        int i = severity == null ? -1 : SEVERITY_RANK.indexOf(severity);
        return i < 0 ? SEVERITY_RANK.size() : i;
    }

    /** The higher of two severities; {@code null} / unknown values lose against a known one, both unknown stays {@code null}. */
    private static String higherSeverity(String a, String b) {
        String x = a != null && SEVERITY_RANK.contains(a) ? a : null;
        String y = b != null && SEVERITY_RANK.contains(b) ? b : null;
        if (x == null) return y;
        if (y == null) return x;
        return severityRank(y) < severityRank(x) ? y : x;
    }

    private static String higherSeverityOrEmpty(String a, String b) {
        String h = higherSeverity(a, b);
        return h == null ? "" : h;
    }

    /** Findings resolved with {@code MATRIX_VERSION_CHANGED} at or after {@code since} (all when {@code since == null}). */
    public List<ResolvedByVersionFinding> resolvedByVersionChange(Instant since) {
        return runs.resolvedByVersionChange(since);
    }

    /**
     * Findings resolved for any reason within the half-open period {@code [from, to)} (ZM-32), newest resolution first.
     * Read once per report assembly; the period bounds the read and nothing is capped.
     */
    public List<ResolvedFinding> resolvedInPeriod(Instant from, Instant to) {
        return runs.resolvedInPeriod(from, to);
    }

    /**
     * The findings resolved for any reason inside the resolved-window in force (Amendment 2026-12-09
     * {@code resolved_window_days}, the same value {@link #storedSummary()} prints as {@code window_days}), newest resolution
     * first (contract 7.1 state "resolved", ZM-32). The window is read from the injected clock and the settings source at
     * this call; nothing is capped here (the view caps what it lists). A read failure propagates: the caller must not show
     * an empty list as "nothing resolved".
     */
    public ResolvedWindow resolvedWithinWindow() {
        Instant now = clock.instant();
        Duration window = resolvedByVersionWindow();
        Instant cutoff = now.minus(window);
        // resolvedInPeriod is half-open [from, to): one millisecond past now keeps a resolution stamped exactly now.
        List<ResolvedFinding> inWindow = runs.resolvedInPeriod(cutoff, now.plusMillis(1)).stream()
                .filter(r -> !r.resolvedAt().isBefore(cutoff) && !r.resolvedAt().isAfter(now))
                .toList();
        return new ResolvedWindow(now, (int) window.toDays(), inWindow);
    }

    /** The resolved findings of the window ending at {@code evaluatedAt}; {@code windowDays} is the setting in force. */
    public record ResolvedWindow(Instant evaluatedAt, int windowDays, List<ResolvedFinding> findings) {
        public ResolvedWindow {
            Objects.requireNonNull(evaluatedAt, "evaluatedAt");
            if (windowDays < 1) throw new IllegalArgumentException("windowDays must be at least 1");
            findings = List.copyOf(findings);
        }
    }

    /** Findings resolved with {@code MATRIX_VERSION_CHANGED}, grouped by the version id of the resolving run (ZM-36). */
    public Map<String, List<ResolvedByVersionFinding>> resolvedByVersionChangeByVersion() {
        return groupByResolvingVersion(runs.resolvedByVersionChange(null));
    }

    private static Map<String, List<ResolvedByVersionFinding>> groupByResolvingVersion(
            List<ResolvedByVersionFinding> list) {
        Map<String, List<ResolvedByVersionFinding>> grouped = new LinkedHashMap<>();
        for (ResolvedByVersionFinding item : list) {
            String key = item.resolvedInVersionId() != null
                    ? item.resolvedInVersionId()
                    : item.resolvedFromVersionId();
            grouped.computeIfAbsent(key, k -> new ArrayList<>()).add(item);
        }
        grouped.replaceAll((k, v) -> List.copyOf(v));
        return Collections.unmodifiableMap(grouped);
    }

    /** Startup recovery (section 5.1): every run left {@code RUNNING} ends {@code FAILED INTERRUPTED_AT_STARTUP}. */
    public int recoverInterrupted() {
        int failed = runs.failInterrupted(clock.instant());
        LOG.info("zone_matrix_runs_interrupted_at_startup count={}", failed);
        return failed;
    }

    /**
     * Orderly shutdown: no new run is accepted, queued and running runs get a short grace period (the watchdog keeps
     * enforcing the time limit meanwhile), then the pool and the watchdog stop. A run cut off here stays RUNNING and is
     * set FAILED by the next startup's recovery.
     */
    @Override public void close() {
        pool.shutdown();
        try {
            if (!pool.awaitTermination(5, TimeUnit.SECONDS)) pool.shutdownNow();
        } catch (InterruptedException e) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
        } finally {
            watchdog.shutdownNow();
        }
    }

    private Instant catalogCollectedAt(String policyId) {
        if (catalog == null) return null;
        try {
            for (Map<String, Object> item : catalog.catalogViews()) {
                String id = str(item.get("id"));
                if (id != null && policyId.equals(id.strip())) {
                    return collectedAt(str(item.get("collectedAt")));
                }
            }
        } catch (RuntimeException ignored) {
            // Snapshot loading inside RunTask handles unreadable catalog state.
        }
        return null;
    }

    private Version resolve(String versionId) {
        if (versionId == null || versionId.isBlank()) {
            return versions.active().orElseThrow(() -> new Refused(
                    409, "NO_ACTIVE_VERSION", "publish a zone matrix version before evaluating policies"));
        }
        Version version = versions.find(versionId.strip())
                .orElseThrow(() -> new Refused(404, "NOT_FOUND", "no such version"));
        if (!version.state().equals("ACTIVE") && !version.state().equals("RETIRED")) {
            throw new Refused(409, "DRAFT_NOT_EVALUATED", "drafts are not evaluated; select a published version");
        }
        return version;
    }

    private ZoneMatrixContent content(Version version) {
        String json = version.content() != null ? version.content()
                : versions.find(version.versionId()).map(Version::content).orElseThrow();
        return ZoneMatrixContent.parse(json, mapper);
    }

    /** One run on a pool thread; the watchdog may interrupt it only while it is executing this run. */
    private final class RunTask implements Runnable {
        private final String runId;
        private final String policy;
        private final Version version;
        private volatile Instant snapshotCollectedAt;
        private final AtomicReference<FailureReason> limitTripped = new AtomicReference<>();
        private Thread thread;
        private long baselineAllocatedBytes = -1L;

        RunTask(String runId, String policy, Version version, Instant initialSnapshotCollectedAt) {
            this.runId = runId;
            this.policy = policy;
            this.version = version;
            this.snapshotCollectedAt = initialSnapshotCollectedAt;
        }

        @Override public void run() {
            long t0 = System.nanoTime();
            ScheduledFuture<?> deadline = null;
            ScheduledFuture<?> heapGuard = null;
            try {
                Thread worker = Thread.currentThread();
                synchronized (this) {
                    thread = worker;
                    baselineAllocatedBytes = threadAllocatedBytes.applyAsLong(worker.threadId());
                }
                deadline = scheduleDeadline(t0);
                if (baselineAllocatedBytes >= 0L) heapGuard = scheduleHeapWatchdog(t0);
                execute(t0);
            } catch (OutOfMemoryError oom) {
                limitTripped.compareAndSet(null, FailureReason.HEAP_LIMIT);
                failAndLog(runId, policy, version, FailureReason.HEAP_LIMIT, millisSince(t0), snapshotCollectedAt, oom);
            } catch (Throwable t) {
                // Anything the evaluation did not handle (an Error included) still ends the run, never leaves it RUNNING.
                FailureReason reason = trippedOrMeasuredLimit(t0);
                if (reason != null) {
                    failAndLog(runId, policy, version, reason, millisSince(t0), snapshotCollectedAt, null);
                } else {
                    failAndLog(runId, policy, version, FailureReason.ENGINE_ERROR, millisSince(t0), snapshotCollectedAt, t);
                }
            } finally {
                if (deadline != null) deadline.cancel(false);
                if (heapGuard != null) heapGuard.cancel(false);
                synchronized (this) {
                    thread = null;
                    Thread.interrupted();
                }
                inFlight.remove(policy, runId);
            }
        }

        private ScheduledFuture<?> scheduleDeadline(long t0) {
            try {
                return watchdog.schedule(() -> triggerLimit(FailureReason.TIME_LIMIT, t0),
                        timeLimit.toNanos(), TimeUnit.NANOSECONDS);
            } catch (RejectedExecutionException e) {
                return null; // shutting down: the in-thread deadline check below still applies
            }
        }

        private ScheduledFuture<?> scheduleHeapWatchdog(long t0) {
            try {
                long intervalNanos = heapSampleInterval.toNanos();
                return watchdog.scheduleWithFixedDelay(() -> {
                    if (limitTripped.get() != null) return;
                    if (overHeap()) {
                        triggerLimit(FailureReason.HEAP_LIMIT, t0);
                    }
                }, intervalNanos, intervalNanos, TimeUnit.NANOSECONDS);
            } catch (RejectedExecutionException e) {
                return null; // shutting down: the in-thread heap ceiling checks below still apply
            }
        }

        private void triggerLimit(FailureReason reason, long t0) {
            if (!limitTripped.compareAndSet(null, reason)) return;
            if (failAndLog(runId, policy, version, reason, millisSince(t0), snapshotCollectedAt, null)) {
                synchronized (this) { if (thread != null) thread.interrupt(); }
            }
        }

        private void execute(long t0) {
            ZoneMatrixEvaluator.EvaluationResult result;
            PolicySnapshot snapshot;
            try {
                snapshot = catalog == null ? null : catalog.find(policy).orElse(null);
                if (failIfLimitExceeded(t0)) return;
                if (snapshot == null) {
                    failAndLog(runId, policy, version, FailureReason.SNAPSHOT_MISSING, millisSince(t0),
                            snapshotCollectedAt, null);
                    return;
                }
                if (snapshot.metadata() != null) {
                    Instant parsed = collectedAt(snapshot.metadata().collectedAt());
                    if (parsed != null) snapshotCollectedAt = parsed;
                }
                ZoneMatrixEvaluator.CompiledVersion compiled = ZoneMatrixEvaluator.compile(
                        version.versionId(), version.number(), content(version));
                if (failIfLimitExceeded(t0)) return;
                result = ZoneMatrixEvaluator.evaluate(snapshot, compiled, clock.instant(), ZoneMatrixService.memberBounds(catalog, snapshot));
            } catch (OutOfMemoryError oom) {
                limitTripped.compareAndSet(null, FailureReason.HEAP_LIMIT);
                failAndLog(runId, policy, version, FailureReason.HEAP_LIMIT, millisSince(t0),
                        snapshotCollectedAt, oom);
                return;
            } catch (RuntimeException e) {
                FailureReason reason = trippedOrMeasuredLimit(t0);
                if (reason != null) {
                    failAndLog(runId, policy, version, reason, millisSince(t0), snapshotCollectedAt, null);
                } else {
                    failAndLog(runId, policy, version, FailureReason.ENGINE_ERROR, millisSince(t0),
                            snapshotCollectedAt, e);
                }
                return;
            }
            if (failIfLimitExceeded(t0)) return;
            Instant finishedAt = clock.instant();
            long duration = millisSince(t0);
            ZoneMatrixRunRepository.Coverage runCoverage = coverage(snapshot, result);
            ZoneMatrixRunRepository.Counts[] completedCounts = new ZoneMatrixRunRepository.Counts[1];
            int[] completedGaps = new int[1];
            boolean written;
            try {
                written = runs.complete(runId, finishedAt, duration, runCoverage, history -> {
                    CompletionPlan plan = planCompletion(policy, result, history, finishedAt);
                    completedCounts[0] = plan.counts();
                    completedGaps[0] = plan.zoneDefinitionGaps().size();
                    return plan;
                });
            } catch (OutOfMemoryError oom) {
                limitTripped.compareAndSet(null, FailureReason.HEAP_LIMIT);
                failAndLog(runId, policy, version, FailureReason.HEAP_LIMIT, duration, snapshotCollectedAt, oom);
                return;
            } catch (RuntimeException e) {
                FailureReason reason = trippedOrMeasuredLimit(t0);
                if (reason != null) {
                    failAndLog(runId, policy, version, reason, duration, snapshotCollectedAt, null);
                } else {
                    failAndLog(runId, policy, version, FailureReason.STORE_ERROR, duration, snapshotCollectedAt, e);
                }
                return;
            }
            if (written) {
                ZoneMatrixRunRepository.Counts counts = completedCounts[0];
                LOG.info("zone_matrix_run_finished run_id={} policy_id={} version_id={} version_number={} content_sha256={} state={} violation={} compliant={} not_evaluable={} unknown={} not_applicable={} findings={} gaps={} duration_ms={}",
                        runId, policy, version.versionId(), version.number(), version.contentSha256(),
                        ZoneMatrixRunRepository.STATE_COMPLETE, counts.violation(), counts.compliant(),
                        counts.notEvaluable(), counts.unknown(), counts.notApplicable(), counts.findings(),
                        completedGaps[0], duration);
            } else {
                LOG.info("zone_matrix_run_discarded run_id={} policy_id={} version_id={} version_number={} content_sha256={} state={} findings=0 duration_ms={}",
                        runId, policy, version.versionId(), version.number(), version.contentSha256(),
                        ZoneMatrixRunRepository.STATE_FAILED, duration);
            }
        }

        private boolean failIfLimitExceeded(long t0) {
            FailureReason reason = trippedOrMeasuredLimit(t0);
            if (reason == null) return false;
            limitTripped.compareAndSet(null, reason);
            failAndLog(runId, policy, version, reason, millisSince(t0), snapshotCollectedAt, null);
            return true;
        }

        private FailureReason trippedOrMeasuredLimit(long t0) {
            FailureReason tripped = limitTripped.get();
            if (tripped != null) return tripped;
            if (overHeap()) return FailureReason.HEAP_LIMIT;
            if (overTime(t0)) return FailureReason.TIME_LIMIT;
            return null;
        }

        private synchronized boolean overHeap() {
            // A late watchdog sample must not count allocations after this worker has moved to another run.
            if (thread == null || baselineAllocatedBytes < 0L) return false;
            long allocatedBytes = threadAllocatedBytes.applyAsLong(thread.threadId());
            return allocatedBytes >= baselineAllocatedBytes
                    && allocatedBytes - baselineAllocatedBytes > heapCeilingBytes;
        }

        private boolean overTime(long t0) {
            return System.nanoTime() - t0 > timeLimit.toNanos() || Thread.currentThread().isInterrupted();
        }
    }

    /** Ends the run FAILED when it is still RUNNING; logs ids, the failure code and the exception class only. */
    private boolean failAndLog(String runId, String policy, Version version, FailureReason reason, long durationMillis,
            Instant snapshotCollectedAt, Throwable cause) {
        boolean failed;
        try {
            failed = runs.fail(runId, reason, clock.instant(), snapshotCollectedAt);
        } catch (RuntimeException e) {
            LOG.warn("zone_matrix_run_fail_unrecorded run_id={} policy_id={} failure_reason={} error_class={}",
                    runId, policy, reason, e.getClass().getSimpleName());
            return false;
        }
        if (failed) {
            LOG.warn("zone_matrix_run_failed run_id={} policy_id={} version_id={} version_number={} content_sha256={} state={} failure_reason={} findings=0 duration_ms={} error_class={}",
                    runId, policy, version.versionId(), version.number(), version.contentSha256(),
                    ZoneMatrixRunRepository.STATE_FAILED, reason, durationMillis,
                    cause == null ? "none" : cause.getClass().getSimpleName());
        }
        return failed;
    }

    private static long millisSince(long t0) { return (System.nanoTime() - t0) / 1_000_000L; }

    // ---------------------------------------------------------------- lifecycle & mapping

    private record RuleKey(String policyId, String ruleUid, List<String> parentPath) {}

    private record FullKey(String policyId, String ruleUid, List<String> parentPath, Set<String> pairs) {}

    private record Provenance(String versionId, Instant runFinishedAt) {}

    private static RuleKey ruleKey(FindingIdentity id) {
        return new RuleKey(id.policyId(), id.ruleUid(), id.inlineParentPath());
    }

    private static FullKey fullKey(FindingIdentity id) {
        return new FullKey(id.policyId(), id.ruleUid(), id.inlineParentPath(), Set.copyOf(id.violatedPairs()));
    }

    static CompletionPlan planCompletion(String policy, ZoneMatrixEvaluator.EvaluationResult rawResult,
            PriorHistory history, Instant finishedAt) {
        ZoneMatrixEvaluator.EvaluationResult result = policy.equals(rawResult.policyId())
                ? rawResult
                : rekeyPolicy(rawResult, policy);

        String latestRunId = history.latestCompleteRunId();
        List<KnownFinding> known = new ArrayList<>();
        Map<FullKey, ZoneMatrixRunRepository.Finding> openStoredByFullKey = new LinkedHashMap<>();
        Map<FullKey, Provenance> provenByKey = new HashMap<>();

        for (PriorFinding pf : history.findings()) {
            ZoneMatrixRunRepository.Finding f = pf.finding();
            if (f.violatedPairs().isEmpty()) continue;

            FindingIdentity id = new FindingIdentity(policy, f.ruleUid(), f.inlineParentPath(), f.violatedPairs());
            FullKey fk = fullKey(id);

            if (ZoneMatrixEvaluator.OUTCOME_VIOLATION.equals(f.outcome())
                    && !f.flags().contains(ZoneMatrixFindingLifecycle.FLAG_BECAME_UNDECIDED)) {
                Provenance prev = provenByKey.get(fk);
                if (prev == null || pf.runCompleteScope()
                        || (pf.runFinishedAt() != null
                                && f.lastObservedAt().equals(pf.runFinishedAt())
                                && !pf.runFinishedAt().equals(prev.runFinishedAt()))) {
                    provenByKey.put(fk, new Provenance(pf.versionId(), pf.runFinishedAt()));
                }
            }

            Provenance proven = provenByKey.get(fk);
            String citedVersionId = proven != null ? proven.versionId() : pf.versionId();
            if (f.resolvedAt() != null) {
                provenByKey.remove(fk);
            }

            Instant anyVersion = f.firstObservedAnyVersion() != null
                    && !f.firstObservedAnyVersion().isAfter(f.firstObservedAt())
                    ? f.firstObservedAnyVersion()
                    : f.firstObservedAt();

            boolean isOpen = pf.runId().equals(latestRunId) && f.resolvedAt() == null;
            if (isOpen && !openStoredByFullKey.containsKey(fk)) {
                openStoredByFullKey.put(fk, f);
                known.add(new KnownFinding(id, Status.OPEN, f.firstObservedAt(), anyVersion, f.lastObservedAt(),
                        f.outcome(), Set.copyOf(f.flags()), citedVersionId));
            } else {
                known.add(new KnownFinding(id, Status.RESOLVED, f.firstObservedAt(), anyVersion, f.lastObservedAt(),
                        f.outcome(), Set.copyOf(f.flags()), citedVersionId));
            }
        }

        ZoneMatrixFindingLifecycle.Result lifecycle = ZoneMatrixFindingLifecycle.next(known, result, finishedAt);

        Map<FullKey, RuleEvaluation> violationsByFullKey = new LinkedHashMap<>();
        Map<RuleKey, RuleEvaluation> undecidedByRuleKey = new LinkedHashMap<>();
        // Q4: an ASA ACE of an ACL bound to several interfaces is one finding; its bindings are listed in the section name.
        for (RuleEvaluation ev : ZoneMatrixFindingLifecycle.collapseAsaBindings(result.rules())) {
            if (ZoneMatrixEvaluator.OUTCOME_VIOLATION.equals(ev.outcome())) {
                violationsByFullKey.putIfAbsent(fullKey(ev.identity()), ev);
            } else if (ZoneMatrixEvaluator.OUTCOME_NOT_EVALUABLE.equals(ev.outcome())
                    || ZoneMatrixEvaluator.OUTCOME_UNKNOWN.equals(ev.outcome())) {
                undecidedByRuleKey.putIfAbsent(ruleKey(ev.identity()), ev);
            }
        }

        List<ZoneMatrixRunRepository.Finding> toInsert = new ArrayList<>();
        List<ResolutionUpdate> resolutions = new ArrayList<>();
        Set<RuleKey> consumedUndecidedRuleKeys = new LinkedHashSet<>();

        for (ZoneMatrixFindingLifecycle.Finding lf : lifecycle.findings()) {
            FullKey fk = fullKey(lf.identity());
            switch (lf.transition()) {
                case RESOLVED -> resolutions.add(new ResolutionUpdate(
                        lf.identity().ruleUid(),
                        lf.identity().inlineParentPath(),
                        lf.identity().violatedPairs(),
                        lf.resolvedAt(),
                        lf.resolutionReason().name()));
                case NEW, REPRODUCED -> {
                    RuleEvaluation ev = violationsByFullKey.get(fk);
                    if (ev != null) toInsert.add(toStoredViolation(policy, ev, lf));
                }
                case BECAME_UNDECIDED -> {
                    ZoneMatrixRunRepository.Finding prior = openStoredByFullKey.get(fk);
                    RuleKey rk = ruleKey(lf.identity());
                    consumedUndecidedRuleKeys.add(rk);
                    RuleEvaluation ev = undecidedByRuleKey.get(rk);
                    if (prior != null) toInsert.add(toBecameUndecided(policy, prior, ev, lf));
                }
                case STILL_OPEN_NOT_COLLECTED -> {
                    ZoneMatrixRunRepository.Finding prior = openStoredByFullKey.get(fk);
                    if (prior != null) toInsert.add(toCarriedOver(prior, lf));
                }
            }
        }

        for (RuleEvaluation ev : result.rules()) {
            if (!ZoneMatrixEvaluator.OUTCOME_NOT_EVALUABLE.equals(ev.outcome())
                    && !ZoneMatrixEvaluator.OUTCOME_UNKNOWN.equals(ev.outcome())) {
                continue;
            }
            if (consumedUndecidedRuleKeys.contains(ruleKey(ev.identity()))) continue;
            toInsert.add(toStandaloneUndecided(policy, ev, finishedAt));
        }

        ZoneMatrixRunRepository.Counts counts = counts(result, toInsert.size());
        return new CompletionPlan(counts, toInsert, resolutions, mapZoneDefinitionGaps(result.zoneDefinitionGaps()));
    }

    static List<ZoneMatrixRunRepository.ZoneDefinitionGap> mapZoneDefinitionGaps(
            List<ZoneMatrixEvaluator.ZoneDefinitionGap> gaps) {
        if (gaps == null || gaps.isEmpty()) return List.of();
        List<ZoneMatrixRunRepository.ZoneDefinitionGap> out = new ArrayList<>(gaps.size());
        for (ZoneMatrixEvaluator.ZoneDefinitionGap g : gaps) {
            out.add(new ZoneMatrixRunRepository.ZoneDefinitionGap(
                    g.ruleId(), g.ruleNumber(), g.ruleName(), g.sectionName(), g.unassignedPrivateRanges()));
        }
        return List.copyOf(out);
    }

    private static ZoneMatrixEvaluator.EvaluationResult rekeyPolicy(
            ZoneMatrixEvaluator.EvaluationResult r, String policy) {
        List<RuleEvaluation> rules = new ArrayList<>(r.rules().size());
        for (RuleEvaluation ev : r.rules()) {
            FindingIdentity oldId = ev.identity();
            FindingIdentity newId = new FindingIdentity(
                    policy,
                    oldId != null && oldId.ruleUid() != null ? oldId.ruleUid() : ev.ruleUid(),
                    oldId != null ? oldId.inlineParentPath() : ev.inlineParentPath(),
                    oldId != null ? oldId.violatedPairs() : List.of());
            rules.add(new RuleEvaluation(newId, ev.ruleId(), ev.ruleUid(), ev.ruleNumber(), ev.ruleName(),
                    ev.sectionId(), ev.sectionName(), ev.inlineParentPath(), ev.targetDeviceIds(),
                    ev.vendorFromZones(), ev.vendorToZones(), ev.outcome(), ev.reason(), ev.highestSeverity(),
                    ev.flags(), ev.coveringRuleId(), ev.touchedPairs(), ev.violatedCells(), ev.undecidedParts(),
                    ev.natViewSummary()));
        }
        return new ZoneMatrixEvaluator.EvaluationResult(r.engineVersion(), r.version(), policy, r.policyName(),
                r.sourceId(), r.sourceName(), r.containerId(), r.containerName(), r.vendor(), r.collectedAt(),
                r.targets(), r.evaluated(), r.notEvaluatedReason(), r.coverage(), r.coverageItems(), r.failureCount(),
                r.outcomeCounts(), r.notApplicable(), r.headline(), rules, r.zoneDefinitionGaps(),
                r.hygieneBudgetReached(), r.durationMillis(), r.hygieneMillis());
    }

    private static List<ZoneMatrixRunRepository.Cell> mapCells(List<ZoneMatrixEvaluator.CellViolation> cellViolations) {
        List<ZoneMatrixRunRepository.Cell> cells = new ArrayList<>(cellViolations.size());
        for (ZoneMatrixEvaluator.CellViolation c : cellViolations) {
            ZoneMatrixEvaluator.Witness w = c.witness();
            cells.add(new ZoneMatrixRunRepository.Cell(c.sourceZone(), c.destinationZone(), c.statement(),
                    c.severity(), c.notAllowedServices(), c.natView(),
                    w == null ? null : new ZoneMatrixRunRepository.Witness(w.sourceRange(), w.destinationRange(),
                            w.service(), w.sampleSourceIp(), w.sampleDestinationIp())));
        }
        return cells;
    }

    private static ZoneMatrixRunRepository.Finding toStoredViolation(
            String policy, RuleEvaluation ev, ZoneMatrixFindingLifecycle.Finding lf) {
        return new ZoneMatrixRunRepository.Finding(
                policy,
                lf.identity().ruleUid(),
                lf.identity().inlineParentPath(),
                lf.identity().violatedPairs(),
                ev.ruleId(),
                ev.ruleNumber(),
                ev.ruleName(),
                ev.sectionId(),
                ev.sectionName(),
                ev.targetDeviceIds(),
                lf.outcome(),
                lf.reason() != null ? lf.reason() : ev.reason(),
                ev.highestSeverity(),
                List.copyOf(lf.flags()),
                ev.coveringRuleId(),
                mapCells(ev.violatedCells()),
                ev.undecidedParts(),
                ev.natViewSummary(),
                lf.firstObservedAt(),
                lf.firstObservedAnyVersion(),
                lf.lastObservedAt(),
                null,
                null);
    }

    private static ZoneMatrixRunRepository.Finding toBecameUndecided(
            String policy,
            ZoneMatrixRunRepository.Finding prior,
            RuleEvaluation ev,
            ZoneMatrixFindingLifecycle.Finding lf) {
        return new ZoneMatrixRunRepository.Finding(
                policy,
                lf.identity().ruleUid(),
                lf.identity().inlineParentPath(),
                prior.violatedPairs(),
                ev != null ? ev.ruleId() : prior.ruleId(),
                ev != null ? ev.ruleNumber() : prior.ruleNumber(),
                ev != null ? ev.ruleName() : prior.ruleName(),
                ev != null ? ev.sectionId() : prior.sectionId(),
                ev != null ? ev.sectionName() : prior.sectionName(),
                ev != null ? ev.targetDeviceIds() : prior.targetDeviceIds(),
                lf.outcome(),
                lf.reason(),
                prior.highestSeverity(),
                List.copyOf(lf.flags()),
                prior.coveringRuleId(),
                prior.violatedCells(),
                ev != null && !ev.undecidedParts().isEmpty() ? ev.undecidedParts() : prior.undecidedParts(),
                prior.natView(),
                prior.firstObservedAt(),
                prior.firstObservedAnyVersion() != null
                        ? prior.firstObservedAnyVersion()
                        : lf.firstObservedAnyVersion(),
                prior.lastObservedAt(),
                null,
                null);
    }

    private static ZoneMatrixRunRepository.Finding toCarriedOver(
            ZoneMatrixRunRepository.Finding prior, ZoneMatrixFindingLifecycle.Finding lf) {
        return new ZoneMatrixRunRepository.Finding(
                prior.policySourceId(),
                prior.ruleUid(),
                prior.inlineParentPath(),
                prior.violatedPairs(),
                prior.ruleId(),
                prior.ruleNumber(),
                prior.ruleName(),
                prior.sectionId(),
                prior.sectionName(),
                prior.targetDeviceIds(),
                prior.outcome(),
                prior.reason(),
                prior.highestSeverity(),
                prior.flags(),
                prior.coveringRuleId(),
                prior.violatedCells(),
                prior.undecidedParts(),
                prior.natView(),
                prior.firstObservedAt(),
                prior.firstObservedAnyVersion() != null
                        ? prior.firstObservedAnyVersion()
                        : lf.firstObservedAnyVersion(),
                prior.lastObservedAt(),
                null,
                null);
    }

    private static ZoneMatrixRunRepository.Finding toStandaloneUndecided(
            String policy, RuleEvaluation ev, Instant observedAt) {
        FindingIdentity id = ev.identity();
        return new ZoneMatrixRunRepository.Finding(
                policy,
                id != null && id.ruleUid() != null ? id.ruleUid() : ev.ruleUid(),
                id != null ? id.inlineParentPath() : ev.inlineParentPath(),
                List.of(),
                ev.ruleId(),
                ev.ruleNumber(),
                ev.ruleName(),
                ev.sectionId(),
                ev.sectionName(),
                ev.targetDeviceIds(),
                ev.outcome(),
                ev.reason(),
                ev.highestSeverity(),
                List.copyOf(ev.flags()),
                ev.coveringRuleId(),
                mapCells(ev.violatedCells()),
                ev.undecidedParts(),
                ev.natViewSummary(),
                observedAt,
                null,
                observedAt,
                null,
                null);
    }

    static List<ZoneMatrixRunRepository.Finding> findings(String policy, ZoneMatrixEvaluator.EvaluationResult result,
            Instant observedAt) {
        return planCompletion(policy, result, new PriorHistory(null, List.of()), observedAt).findingsToInsert();
    }

    static ZoneMatrixRunRepository.Counts counts(ZoneMatrixEvaluator.EvaluationResult result, int findings) {
        Map<String, Integer> c = result.outcomeCounts();
        return new ZoneMatrixRunRepository.Counts(
                c.getOrDefault(ZoneMatrixEvaluator.OUTCOME_VIOLATION, 0),
                c.getOrDefault(ZoneMatrixEvaluator.OUTCOME_COMPLIANT, 0),
                c.getOrDefault(ZoneMatrixEvaluator.OUTCOME_NOT_EVALUABLE, 0),
                c.getOrDefault(ZoneMatrixEvaluator.OUTCOME_UNKNOWN, 0),
                result.notApplicable() == null ? 0 : result.notApplicable().total(),
                findings);
    }

    static ZoneMatrixRunRepository.Coverage coverage(PolicySnapshot snapshot, ZoneMatrixEvaluator.EvaluationResult result) {
        List<String> codes = new ArrayList<>(result.coverageItems().size());
        for (ZoneMatrixEvaluator.CoverageItem item : result.coverageItems()) codes.add(item.code());
        return new ZoneMatrixRunRepository.Coverage(
                "COMPLETE".equals(result.coverage()) ? "COMPLETE" : "INCOMPLETE",
                codes,
                result.failureCount(),
                result.evaluated(),
                result.vendor() == null || result.vendor().isEmpty() ? null : result.vendor(),
                collectedAt(result.collectedAt()),
                snapshot.ruleCount());
    }

    /** The snapshot's collected_at as an instant; an unreadable value stays unknown (null), never guessed. */
    static Instant collectedAt(String value) {
        if (value == null || value.isBlank()) return null;
        String text = value.strip();
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException ignored) {
            // Try offset form next.
        }
        try {
            return OffsetDateTime.parse(text).toInstant();
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** Vendors the zone matrix evaluates by runs: Check Point, Palo Alto and, from AFD-3 (Amendment 2026-11-30), ASA and FortiGate. */
    private static boolean isEvaluableVendor(String vendor) {
        return "CP".equals(vendor) || "PAN".equals(vendor) || isStoredConfigurationVendor(vendor);
    }

    /**
     * Cisco ASA and FortiGate: their policy is derived on read from the stored running configuration of each enrolled
     * unit, so the catalog's {@code collectedAt} is the stored configuration artefact's collection time (A.4, 5.1).
     */
    private static boolean isStoredConfigurationVendor(String vendor) {
        return ZoneMatrixPolicyBridge.ASA.equals(vendor) || ZoneMatrixPolicyBridge.FGT.equals(vendor);
    }

    /**
     * Trigger gate for a catalog row (Amendment 2026-11-30, A.4 reading of 5.1, AF-17): an ASA or FortiGate run starts
     * on a stored configuration artefact only, so a row whose artefact time is missing or unreadable starts none (the
     * time is never invented and no other read path is added). Check Point and Palo Alto keep their earlier rule.
     */
    private static boolean mayStartRunOn(String vendor, Instant snapshotCollectedAt) {
        return !isStoredConfigurationVendor(vendor) || snapshotCollectedAt != null;
    }

    private static RunState toRunState(String state) {
        if (ZoneMatrixRunRepository.STATE_RUNNING.equals(state)) return RunState.RUNNING;
        if (ZoneMatrixRunRepository.STATE_COMPLETE.equals(state)) return RunState.COMPLETE;
        if (ZoneMatrixRunRepository.STATE_FAILED.equals(state)) return RunState.FAILED;
        return null;
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    private static String strOrEmpty(Object o) { return o == null ? "" : String.valueOf(o); }
}
