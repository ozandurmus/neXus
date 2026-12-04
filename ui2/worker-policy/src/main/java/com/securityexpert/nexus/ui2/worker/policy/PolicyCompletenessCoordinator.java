package com.securityexpert.nexus.ui2.worker.policy;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BooleanSupplier;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

/**
 * Runs after one policy collection (PO approval 2026-10-18, partial-first): optionally reads the Check Point change
 * evidence of the one trial domain (C-1, C-2), then writes the revision rows of every container the collector observed,
 * each stating CHANGED, UNCHANGED or UNKNOWN. The Palo Alto readers (P-1, P-2, P-3, P-4) run inside the Panorama collector,
 * where the job's API key lives.
 *
 * <p>It never changes what was collected and never fails the policy job: a database or reader problem becomes a fixed-code
 * note in the job transcript. Only cancellation and a lost lease propagate. The whole class is a no-op for the readers
 * unless a setting names a trial target (see {@link PolicyCompletenessSettings}).</p>
 *
 * <p><b>Show-changes cursor</b> (PO decision 2026-11-26 Q6 safeguard 5; design
 * docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md section 6.2 item 3). The cursor of the trial domain is
 * derived from its {@code policy_revision} rows (no table of its own): the last diffed marker is the newest row with
 * measured object counts. Per run of the trial domain:</p>
 * <ul>
 *   <li><b>DEFERRED</b> - the job started outside the window: no cursor read, no MDS call; the row keeps NULL object
 *       counts and the cursor stays where it is, so the next in-window run diffs across it.</li>
 *   <li><b>CURRENT</b> - the cursor equals this run's marker: nothing to diff, no MDS call (the normal reused in-window
 *       run).</li>
 *   <li><b>CATCH_UP</b> - the cursor differs: one read across {@code [cursor -> current]}; only a measured outcome
 *       advances the cursor. The cursor is the newest measured marker observed inside the bound, else the oldest marker
 *       observed inside it when that marker equals the last diffed one (a quiet domain keeps its cursor).</li>
 *   <li><b>RESTARTED</b> - no measured row inside the bound and the oldest marker inside it differs from the last diffed
 *       one (cold start, a failed, timed-out, budget-exhausted or truncated read, a missed run): that oldest marker is
 *       the start, the changes before it stay UNKNOWN (gap noted in the transcript), and one read runs only when this
 *       run's marker differs from it.</li>
 *   <li><b>STARTED</b> - no marker at all inside the bound: no MDS call; this run's row is the start for the next run.</li>
 * </ul>
 * <p>The bound is {@value #CURSOR_LOOKBACK_SLOTS} collection slot before the current slot's start: the baseline of a read
 * is always a marker observed at most one slot plus the job window before the job started, whatever happened before, so
 * a failure never widens the next attempt.</p>
 */
public final class PolicyCompletenessCoordinator {
    /** The C-1/C-2 cadence: one collection slot ({@code 00/06/12/18}, once per domain per 6 hours). */
    static final Duration COLLECTION_SLOT = Duration.ofHours(6);
    /** How many whole collection slots before the current slot's start the show-changes cursor may reach back. */
    static final int CURSOR_LOOKBACK_SLOTS = 1;

    private final PolicyCompletenessSettings settings;
    private final JobWindowPolicy windows;
    private final PolicyRevisionRecorder recorder;
    private final CpShowChangesReader cpReader;

    PolicyCompletenessCoordinator(PolicyCompletenessSettings settings, JobWindowPolicy windows, PolicyRevisionRecorder recorder,
            CpShowChangesReader cpReader) {
        this.settings = settings; this.windows = windows; this.recorder = recorder; this.cpReader = cpReader;
    }

    /** @param fingerprint the product HMAC key holder, or null in tests (the admin identity is then stored masked); the policy pod always passes it (PO 2026-10-18) */
    public static PolicyCompletenessCoordinator create(PolicyCompletenessSettings settings, JobWindowPolicy windows,
            CheckPointPolicyCollector collector, GateRegistryPort gates, PolicyChangeEvidenceRepository evidence,
            PolicyCollectionRepository policies, PolicyRevisionRecorder recorder, HostnameFingerprint fingerprint) {
        var reader = new CpShowChangesReader(collector, gates, evidence, policies, settings, windows, fingerprint,
            d -> Thread.sleep(d.toMillis()));
        return new PolicyCompletenessCoordinator(settings, windows, recorder, reader);
    }

    public Instant now() { return windows.now(); }

    /**
     * @param runReaders false after a failed collection: revision rows only, no device read
     */
    public void afterCollection(DiscoveryRun run, PolicyCollectionRepository.Request request, PolicyObservations observations,
            Instant jobStart, BooleanSupplier lease, boolean runReaders) {
        if (observations.isEmpty()) return;
        try {
            Map<String, CpShowChangesReader.Result> diffs = new LinkedHashMap<>();
            if (runReaders && cpReader != null && settings.cpShowChangesTrialDomain().isPresent()) {
                for (PolicyObservations.Cp o : observations.cp()) {
                    if (!settings.cpShowChangesTargets(o.container()) || o.markerJson() == null || o.domainName() == null) continue;
                    if (!windows.isOpen(jobStart)) {
                        cursorNote("state=DEFERRED reason=OUTSIDE_JOB_WINDOW");
                        continue;
                    }
                    var baseline = recorder.showChangesBaseline(request.sourceId(), o.container(), request.jobId(),
                        cursorSince(windows, jobStart));
                    if (baseline.isEmpty()) {
                        cursorNote("state=STARTED reason=NO_MARKER_IN_BOUND gap=UNKNOWN");
                        continue;
                    }
                    boolean current = PolicyRevisionRecorder.sameMarker(baseline.get().markerJson(), o.markerJson());
                    cursorNote(!baseline.get().continuous() ? "state=RESTARTED reason=NO_MEASURED_CURSOR_IN_BOUND gap=UNKNOWN"
                        : current ? "state=CURRENT" : "state=CATCH_UP");
                    // Only a marker that moved past the cursor asks the MDS for a diff (plan section 6, C-1 field 6).
                    if (current) continue;
                    diffs.put(o.container(), cpReader.read(run, request, o.container(), o.domainName(),
                        baseline.get().markerJson(), o.markerJson(), jobStart, lease));
                }
            }
            int rows = recorder.record(request.sourceId(), request.jobId(), jobStart, observations, diffs);
            JobTranscriptScope.add("job", "note", "POLICY_REVISIONS rows=" + rows);
        } catch (RuntimeException failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            String reason = PolicyCollectionTrace.reason(failure);
            if (reason.endsWith(": LEASE_LOST") || reason.endsWith(": CANCELLED")) throw failure;
            JobTranscriptScope.add("job", "note", "POLICY_REVISIONS outcome=UNKNOWN reason=NOT_RECORDED");
            System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, "POLICY_REVISIONS_NOT_RECORDED");
        }
    }

    /** The oldest observation the show-changes cursor may use: {@link #CURSOR_LOOKBACK_SLOTS} slot(s) before the job's slot. */
    static Instant cursorSince(JobWindowPolicy windows, Instant jobStart) {
        return windows.slotStart(jobStart).toInstant().minus(COLLECTION_SLOT.multipliedBy(CURSOR_LOOKBACK_SLOTS));
    }

    private static void cursorNote(String fixedCodes) {
        JobTranscriptScope.add("job", "note", "CP_SHOW_CHANGES_CURSOR " + fixedCodes);
    }
}
