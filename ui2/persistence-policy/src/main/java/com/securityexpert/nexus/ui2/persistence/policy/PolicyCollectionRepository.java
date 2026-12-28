package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.*;
import com.securityexpert.nexus.ui2.persistence.*;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/** Management-only admission and durable throttling; no raw response retention. */
public class PolicyCollectionRepository {
    public record Source(String sourceId, String runId, String vendor) {
        public Source(String sourceId, String runId) { this(sourceId, runId, "check_point"); }
    }
    /**
     * {@code CONFIG_LOG_BACKFILL} is not a collection: the one-time re-read of a Panorama's config log (PO 2026-12-16), started
     * only by a security administrator, never automatic, at most once per source (a failed or rejected job does not use it up).
     * {@code OBJECTS} is not a policy read either (PO 2026-12-28): the object lists of one Check Point domain and nothing else,
     * started by a person, never automatic.
     */
    public enum Mode { CHANGED_ONLY, FULL, CONFIG_LOG_BACKFILL, OBJECTS }
    /** Actor of the 00/06/12/18 discovery refresh; its policy jobs are the scheduled automatic runs. */
    public static final String SCHEDULED_REFRESH_ACTOR = "system:discovery-refresh";
    /**
     * Mode of the automatic policy job queued after a finished discovery; the one rule the worker's executor applies and
     * the Changes screen reports. The scheduled refresh reads Palo Alto fully every window. For Check Point it reads fully
     * in the 00:00 window (the only run that issues show-hits, refreshing hit counts once a day) and changed-only without
     * show-hits in the others. Any other discovery
     * (not requested by the scheduled refresh) queues the throttled CHANGED_ONLY request. {@code started} is the
     * discovery's start (explicit, never read from a clock here).
     */
    public static Mode automaticMode(boolean scheduledRefresh, String vendor, java.time.Instant started,
            com.securityexpert.nexus.ui2.platform.JobWindowPolicy windows) {
        if (!scheduledRefresh) return Mode.CHANGED_ONLY;
        if (!"check_point".equals(vendor)) return Mode.FULL;
        return windows.slotStart(started).getHour() == 0 ? Mode.FULL : Mode.CHANGED_ONLY;
    }
    /**
     * scheduled: an automatic request queued by the scheduled discovery refresh (one per job window). It runs once per
     * window by construction, so the six-hour allowance for other automatic requests does not apply to it.
     * policyId: empty for a domain or source read; else the one stored Check Point policy of {@code domainRef} this manual
     * request reads alone. Such a read moves nothing of its domain (no run row, no allowance stamp, no revision row).
     * eventTriggered: a read started by a received policy change (actor {@code system:event-trigger}). It is automatic, but
     * neither scheduled (its domains may all be reused by their published session) nor held to the six-hour allowance (its
     * own caps are applied when it is submitted), else it would read nothing.
     */
    public record Request(String sourceId, String domainRef, boolean automatic, Mode mode, String jobId, long epoch, boolean scheduled,
            String policyId, boolean eventTriggered) {
        public Request { policyId = policyId == null ? "" : policyId; }
        public Request(String sourceId, String domainRef, boolean automatic, Mode mode, String jobId, long epoch, boolean scheduled,
                String policyId) {
            this(sourceId, domainRef, automatic, mode, jobId, epoch, scheduled, policyId, false);
        }
        public Request(String sourceId, String domainRef, boolean automatic) {
            this(sourceId, domainRef, automatic, Mode.CHANGED_ONLY, "", 0);
        }
        public Request(String sourceId, String domainRef, boolean automatic, Mode mode, String jobId, long epoch) {
            this(sourceId, domainRef, automatic, mode, jobId, epoch, false);
        }
        public Request(String sourceId, String domainRef, boolean automatic, Mode mode, String jobId, long epoch, boolean scheduled) {
            this(sourceId, domainRef, automatic, mode, jobId, epoch, scheduled, "");
        }
        public boolean onePolicy() { return !policyId.isEmpty(); }
        public boolean throttledAutomatic() { return automatic && mode == Mode.CHANGED_ONLY && !scheduled && !eventTriggered; }
        public Request withLease(long epoch) {
            return new Request(sourceId, domainRef, automatic, mode, jobId, epoch, scheduled, policyId, eventTriggered);
        }
    }
    public record DomainRun(boolean complete, String signalJson, String snapshotsJson) {}
    public record FirewallEndpoint(String address, String credentialReferenceId) {}
    private final TransactionBoundary tx;
    private final com.securityexpert.nexus.ui2.platform.JobWindowPolicy windows;
    /** Policy Insights S7: whether the snapshots this repository publishes are sampled by the V406 trigger (default off). */
    private final boolean counterSamples;
    public PolicyCollectionRepository(TransactionBoundary tx) { this(tx, com.securityexpert.nexus.ui2.platform.JobWindowPolicy.SYSTEM); }
    /** {@code windows}: the admission window the policy job insert is held to, and the length of a held scheduled run's life. */
    public PolicyCollectionRepository(TransactionBoundary tx, com.securityexpert.nexus.ui2.platform.JobWindowPolicy windows) {
        this(tx, windows, false);
    }
    private PolicyCollectionRepository(TransactionBoundary tx, com.securityexpert.nexus.ui2.platform.JobWindowPolicy windows, boolean counterSamples) {
        this.tx = tx; this.windows = Objects.requireNonNull(windows); this.counterSamples = counterSamples;
    }
    /**
     * The same repository with counter sampling switched {@code on} or off for the snapshots it publishes
     * ({@code ui2.policy-insights.counter-samples.enabled}; an unreadable setting stays off).
     */
    public PolicyCollectionRepository withCounterSamples(boolean on) { return new PolicyCollectionRepository(tx, windows, on); }

    private PolicyCollectionRepository scopedTo(org.jooq.DSLContext db) { return new PolicyCollectionRepository(scoped(db), windows, counterSamples); }

    private static TransactionBoundary scoped(org.jooq.DSLContext db) {
        return new TransactionBoundary() {
            @Override public <T> T inTransaction(java.util.function.Function<org.jooq.DSLContext, T> work) { return work.apply(db); }
        };
    }

    public List<Source> sources() {
        return tx.inTransaction(db -> db.fetch("select d.device_id, r.run_id, d.vendor_hint from devices d join endpoints e on e.device_id = d.device_id "
            + "join lateral (select run_id from discovery_run where management_address = e.address_ref "
            + "and vendor = d.vendor_hint and state = 'FINISHED' order by finished_at desc limit 1) r on true "
            + "where d.vendor_hint in ('check_point', 'palo_alto') and d.role = 'management_server' and not d.disabled "
            + "and d.enrollment_state in ('ENROLLED', 'DEGRADED')")
            .map(r -> new Source(r.get("device_id", String.class), r.get("run_id", String.class), r.get("vendor_hint", String.class))));
    }

    /** A newer discovery must not invalidate an already queued, still-eligible MDS read. */
    public boolean eligible(String sourceId, String runId) {
        return tx.inTransaction(db -> !db.fetch("select 1 from devices d join endpoints e on e.device_id = d.device_id "
            + "join discovery_run r on r.management_address = e.address_ref where d.device_id = {0} and r.run_id = {1} "
            + "and d.vendor_hint in ('check_point', 'palo_alto') and d.role = 'management_server' and not d.disabled "
            + "and d.enrollment_state in ('ENROLLED', 'DEGRADED') and r.vendor = d.vendor_hint and r.state = 'FINISHED'",
            sourceId, runId).isEmpty());
    }

    public Optional<Request> request(String jobId) {
        // The job targets its discovery run; a run started by the scheduled refresh makes the automatic request scheduled.
        return tx.inTransaction(db -> db.fetch("select p.source_id, p.domain_ref, p.policy_id, p.automatic, p.mode, "
                + "coalesce(j.submitted_by_actor_fingerprint = {2}, false) as event_triggered, "
                // An event-triggered job targets the source's newest run, which may be a scheduled one; it is still not scheduled.
                + "coalesce(p.automatic and r.requested_by_actor_fingerprint = {1} "
                + "and j.submitted_by_actor_fingerprint <> {2}, false) as scheduled "
                + "from policy_collection_request p left join jobs j on j.job_id = p.job_id and j.target_kind = 'discovery_run' "
                + "left join discovery_run r on r.run_id = j.target_ref where p.job_id = {0}", jobId, SCHEDULED_REFRESH_ACTOR,
                JooqJobRecordDao.EVENT_TRIGGER_ACTOR)
            .stream().findFirst().map(r -> new Request(r.get("source_id", String.class), r.get("domain_ref", String.class), r.get("automatic", Boolean.class),
                Mode.valueOf(r.get("mode", String.class)), jobId, 0, Boolean.TRUE.equals(r.get("scheduled", Boolean.class)),
                r.get("policy_id", String.class), Boolean.TRUE.equals(r.get("event_triggered", Boolean.class)))));
    }

    /** Serialize admission per MDS, including requests against different discovery runs. */
    public Optional<String> enqueue(String sourceId, String domainRef, boolean automatic, String actor) {
        return enqueue(sourceId, domainRef, automatic, actor, Mode.CHANGED_ONLY);
    }
    /**
     * The job id, or empty. Empty means one of: no such source; an unknown domain; a Palo Alto source inside its automatic
     * allowance; or the source has an active job. In the last case an automatic request with an empty {@code domainRef} (the
     * scheduled refresh's, queued by {@code afterDiscovery}) is HELD in {@code policy_scheduled_run_hold} and started by
     * {@link #drainHeldScheduledRuns}; a manual or domain request holds nothing. {@link #enqueueOrHold} tells the two apart.
     */
    public Optional<String> enqueue(String sourceId, String domainRef, boolean automatic, String actor, Mode mode) {
        return enqueueOrHold(sourceId, domainRef, automatic, actor, mode, windows.now()).jobId();
    }

    /**
     * Result of {@link #enqueueOrHold}: {@code jobId} is the queued job, or empty. Empty means "held" only when
     * {@code held} is true (a scheduled automatic root request met an active job and its run is now recorded in
     * {@code policy_scheduled_run_hold}); every other empty answer (no such source, an unknown domain, an active job on a
     * request that holds nothing, a Palo Alto domain still inside its automatic allowance) holds nothing.
     */
    public record Admission(Optional<String> jobId, boolean held) {
        static final Admission REFUSED = new Admission(Optional.empty(), false);
        static final Admission HELD = new Admission(Optional.empty(), true);
        static Admission queued(String id) { return new Admission(Optional.of(id), false); }
    }

    /**
     * As {@link #enqueue(String, String, boolean, String, Mode)} (which calls this with the policy's clock), but the answer says
     * whether a busy source's request was held: when {@code holdNow} is given, the call is automatic and {@code domainRef} is empty, the active-job branch writes the
     * durable hold row in the same advisory-locked transaction (a FULL hold is never lowered to CHANGED_ONLY; a hold of an
     * earlier window is replaced, a hold of this window keeps its {@code held_at}) and answers {@link Admission#held()}. A
     * manual request, a domain request or a call with a null {@code holdNow} holds nothing.
     * {@code holdNow} is explicit; no clock is read here.
     */
    public Admission enqueueOrHold(String sourceId, String domainRef, boolean automatic, String actor, Mode mode,
            java.time.Instant holdNow) {
        Objects.requireNonNull(mode);
        if (mode == Mode.OBJECTS && (automatic || domainRef.isEmpty())) return Admission.REFUSED;
        boolean hold = holdNow != null && automatic && domainRef.isEmpty();
        return new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect", db -> {
            db.execute("select pg_advisory_xact_lock(hashtextextended({0}, 0))", "policy:" + sourceId);
            var self = scopedTo(db);
            var source = self.sources().stream().filter(s -> s.sourceId().equals(sourceId)).findFirst();
            if (source.isEmpty()) return Admission.REFUSED;
            if (!domainRef.isEmpty() && db.fetch("select 1 from policy_snapshot where metadata->>'sourceId' = {0} "
                    + "and metadata->>'containerId' = {1}", sourceId, domainRef).isEmpty()) return Admission.REFUSED;
            // A domain-only request cannot silently satisfy a different scope.
            if (self.hasActiveJob(db, sourceId)) {
                if (!hold) return Admission.REFUSED;
                self.recordHold(db, sourceId, mode, holdNow);
                return Admission.HELD;
            }
            return self.insertJob(db, source.get(), domainRef, automatic, actor, mode).map(Admission::queued).orElse(Admission.REFUSED);
        });
    }

    /**
     * The manual read of one stored Check Point policy alone. The policy, source and domain must belong together; otherwise,
     * or while the source has an active job, no job is made. Same audit action as {@link #enqueue}.
     */
    public Optional<String> enqueuePolicy(String sourceId, String domainRef, String policyId, String actor, Mode mode) {
        Objects.requireNonNull(mode);
        if (mode == Mode.CONFIG_LOG_BACKFILL || mode == Mode.OBJECTS || domainRef.isEmpty() || policyId.isEmpty()) return Optional.empty();
        return new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect", db -> {
            db.execute("select pg_advisory_xact_lock(hashtextextended({0}, 0))", "policy:" + sourceId);
            var self = scopedTo(db);
            var source = self.sources().stream().filter(s -> s.sourceId().equals(sourceId) && "check_point".equals(s.vendor())).findFirst();
            if (source.isEmpty() || !self.storedPolicy(sourceId, domainRef, policyId) || self.hasActiveJob(db, sourceId))
                return Optional.<String>empty();
            return self.insertJob(db, source.get(), domainRef, policyId, false, actor, mode);
        });
    }

    /** Whether {@code policyId} is a stored Check Point policy of this source and this domain. */
    public boolean storedPolicy(String sourceId, String domainRef, String policyId) {
        return tx.inTransaction(db -> !db.fetch("select 1 from policy_snapshot where policy_id = {2} and metadata->>'sourceId' = {0} "
            + "and metadata->>'containerId' = {1} and metadata->>'vendor' = 'CP'", sourceId, domainRef, policyId).isEmpty());
    }

    /** Whether a Check Point policy of this source and this domain is stored: the object-list read names only such a domain. */
    public boolean storedDomain(String sourceId, String domainRef) {
        return tx.inTransaction(db -> !db.fetch("select 1 from policy_snapshot where metadata->>'sourceId' = {0} "
            + "and metadata->>'containerId' = {1} and metadata->>'vendor' = 'CP' limit 1", sourceId, domainRef).isEmpty());
    }

    /** Whether this policy was ever asked to be read alone with hit counts: its stored counts may then be newer than the domain run's. */
    public boolean readAloneWithHits(String sourceId, String policyId) {
        return tx.inTransaction(db -> !db.fetch("select 1 from policy_collection_request where source_id = {0} and policy_id = {1} "
            + "and mode = 'FULL' limit 1", sourceId, policyId).isEmpty());
    }

    /** V458: the reads of this source are paused. A scheduled run is skipped or its hold kept; a manual one is refused by the guard. */
    public boolean readsPaused(String sourceId) {
        return tx.inTransaction(db -> db.fetch("select ui2_manager_reads_paused({0}, null) as paused", sourceId).stream()
            .anyMatch(r -> Boolean.TRUE.equals(r.get("paused", Boolean.class))));
    }

    private boolean hasActiveJob(org.jooq.DSLContext db, String sourceId) {
        return !db.fetch("select j.job_id from jobs j join policy_collection_request p on p.job_id = j.job_id "
            + "where p.source_id = {0} and j.state in ('REQUESTED','CLAIMED','EXECUTING','RECONCILING') limit 1", sourceId).isEmpty();
    }

    /** The job and its request row, under the caller's per-source advisory lock; empty when a Palo Alto domain is inside its allowance. */
    private Optional<String> insertJob(org.jooq.DSLContext db, Source source, String domainRef, boolean automatic, String actor, Mode mode) {
        return insertJob(db, source, domainRef, "", automatic, actor, mode);
    }

    private Optional<String> insertJob(org.jooq.DSLContext db, Source source, String domainRef, String policyId, boolean automatic,
            String actor, Mode mode) {
        if (mode == Mode.OBJECTS && !"check_point".equals(source.vendor())) return Optional.empty();
        if ("palo_alto".equals(source.vendor()) && !scopedTo(db).beginDomain(source.sourceId(), "", automatic && mode == Mode.CHANGED_ONLY))
            return Optional.empty();
        if (mode == Mode.CONFIG_LOG_BACKFILL && (automatic || !"palo_alto".equals(source.vendor()) || !domainRef.isEmpty()
                || !db.fetch("select 1 from policy_collection_request p join jobs j on j.job_id = p.job_id where p.source_id = {0} "
                    + "and p.mode = 'CONFIG_LOG_BACKFILL' and j.state not in ('FAILED','REJECTED','CANCELLED') limit 1", source.sourceId()).isEmpty()))
            return Optional.empty();
        String capability = "palo_alto".equals(source.vendor()) ? "pan_policy_collect" : "cp_policy_collect";
        String id = UUID.randomUUID().toString();
        new JooqJobRecordDao(scoped(db), windows).insertRequestedIfAbsentForRun(id, id, capability, source.runId(),
                "read", capability, actor, "policy_collect").orElseThrow();
        if (policyId.isEmpty())
            db.execute("insert into policy_collection_request(job_id, source_id, domain_ref, automatic, mode) values ({0},{1},{2},{3},{4})",
                id, source.sourceId(), domainRef, automatic, mode.name());
        else
            db.execute("insert into policy_collection_request(job_id, source_id, domain_ref, automatic, mode, policy_id) "
                + "values ({0},{1},{2},{3},{4},{5})", id, source.sourceId(), domainRef, automatic, mode.name(), policyId);
        return Optional.of(id);
    }

    /** True when a hold written at {@code heldAt} has outlived its job window (the next window's own run supersedes it). */
    boolean holdExpired(java.time.Instant heldAt, java.time.Instant now) {
        return !heldAt.plus(java.time.Duration.ofMinutes(windows.windowMinutes())).isAfter(now);
    }

    /** Under the source's advisory lock: FULL is sticky, a hold of a finished window is replaced, held_at survives a merge. */
    private void recordHold(org.jooq.DSLContext db, String sourceId, Mode mode, java.time.Instant now) {
        var existing = db.fetch("select mode, held_at from policy_scheduled_run_hold where source_id = {0} for update", sourceId)
            .stream().findFirst();
        var at = java.sql.Timestamp.from(now);
        if (existing.isEmpty()) {
            db.execute("insert into policy_scheduled_run_hold(source_id, mode, held_at, merged_at) values ({0},{1},{2},{2})",
                sourceId, mode.name(), at);
            return;
        }
        var heldAt = existing.get().get("held_at", java.sql.Timestamp.class).toInstant();
        if (holdExpired(heldAt, now)) {
            db.execute("update policy_scheduled_run_hold set mode = {1}, held_at = {2}, merged_at = {2} where source_id = {0}",
                sourceId, mode.name(), at);
            return;
        }
        Mode merged = Mode.valueOf(existing.get().get("mode", String.class)) == Mode.FULL || mode == Mode.FULL ? Mode.FULL : Mode.CHANGED_ONLY;
        // merged_at never moves back before held_at (a clock step between workers must not break the row's own check).
        db.execute("update policy_scheduled_run_hold set mode = {1}, merged_at = greatest({2}, held_at) where source_id = {0}",
            sourceId, merged.name(), at);
    }

    /** One held scheduled run, as stored. */
    public record Hold(String sourceId, Mode mode, java.time.Instant heldAt, java.time.Instant mergedAt) {}

    public Optional<Hold> hold(String sourceId) {
        return tx.inTransaction(db -> db.fetch("select source_id, mode, held_at, merged_at from policy_scheduled_run_hold where source_id = {0}", sourceId)
            .stream().findFirst().map(r -> new Hold(r.get("source_id", String.class), Mode.valueOf(r.get("mode", String.class)),
                r.get("held_at", java.sql.Timestamp.class).toInstant(), r.get("merged_at", java.sql.Timestamp.class).toInstant())));
    }

    /** Counts of one drain pass; sources only, never an id. */
    public record DrainCounts(int started, int keptBusy, int expired, int dropped) {
        public boolean any() { return started + keptBusy + expired + dropped > 0; }
        DrainCounts plus(DrainCounts other) {
            return new DrainCounts(started + other.started, keptBusy + other.keptBusy, expired + other.expired, dropped + other.dropped);
        }
        static final DrainCounts NONE = new DrainCounts(0, 0, 0, 0);
        static final DrainCounts STARTED = new DrainCounts(1, 0, 0, 0);
        static final DrainCounts BUSY = new DrainCounts(0, 1, 0, 0);
        static final DrainCounts EXPIRED = new DrainCounts(0, 0, 1, 0);
        static final DrainCounts DROPPED = new DrainCounts(0, 0, 0, 1);
    }

    /**
     * Starts the held scheduled runs whose source is free. For each held source, in its own transaction under the same
     * {@code policy:<sourceId>} advisory lock as {@link #enqueueOrHold}: the hold is deleted as EXPIRED when it is older than
     * one job window (or the admission window is closed at {@code now}); deleted as dropped when the source is gone or no
     * longer eligible; kept when a job of the source is still active; otherwise the ordinary job is enqueued with the held mode
     * and the hold is deleted in the same transaction. Running it again, or from two threads, starts one job. {@code now} is
     * explicit; this method reads no clock. A source whose own transaction fails keeps its hold for the next pass and the
     * others are still drained; the first failure is rethrown after the pass.
     */
    public DrainCounts drainHeldScheduledRuns(java.time.Instant now) {
        return drainHeldScheduledRuns(now, Set.of("check_point", "palo_alto"));
    }

    /**
     * As above for the vendors the caller has just proved the job's gates for: a hold whose source is of another vendor is
     * still expired or dropped by the rules above, but never started (and stays while it is young), so a missing gate keeps
     * the hold instead of starting a job that its claim would refuse.
     */
    public DrainCounts drainHeldScheduledRuns(java.time.Instant now, Set<String> startableVendors) {
        Objects.requireNonNull(now);
        Set<String> vendors = Set.copyOf(startableVendors);
        var sources = tx.inTransaction(db -> db.fetch("select source_id from policy_scheduled_run_hold order by held_at, source_id")
            .map(r -> r.get("source_id", String.class)));
        DrainCounts total = DrainCounts.NONE;
        RuntimeException failure = null;
        for (String sourceId : sources) {
            try { total = total.plus(drainOne(sourceId, now, vendors)); }
            catch (RuntimeException failed) {
                if (failure == null) failure = failed; else failure.addSuppressed(failed);
            }
        }
        if (failure != null) throw failure;
        return total;
    }

    private DrainCounts drainOne(String sourceId, java.time.Instant now, Set<String> startableVendors) {
        String actor = com.securityexpert.nexus.ui2.platform.WorkerActor.RESERVED_ACTOR_FINGERPRINT;
        return new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect", db -> {
            db.execute("select pg_advisory_xact_lock(hashtextextended({0}, 0))", "policy:" + sourceId);
            var self = scopedTo(db);
            var row = db.fetch("select mode, held_at from policy_scheduled_run_hold where source_id = {0} for update", sourceId)
                .stream().findFirst();
            if (row.isEmpty()) return DrainCounts.NONE; // another pass already started or released it
            var heldAt = row.get().get("held_at", java.sql.Timestamp.class).toInstant();
            if (holdExpired(heldAt, now) || !windows.isOpen(now)) { self.deleteHold(db, sourceId); return DrainCounts.EXPIRED; }
            var source = self.sources().stream().filter(s -> s.sourceId().equals(sourceId)).findFirst();
            if (source.isEmpty() || !self.eligible(sourceId, source.get().runId())) { self.deleteHold(db, sourceId); return DrainCounts.DROPPED; }
            if (!startableVendors.contains(source.get().vendor())) return DrainCounts.NONE; // gates not proved: the hold stays
            if (self.hasActiveJob(db, sourceId)) return DrainCounts.BUSY;
            // V458: paused reads keep the hold as a busy source does; it expires with its window like any other.
            if (self.readsPaused(sourceId)) return DrainCounts.BUSY;
            Mode mode = Mode.valueOf(row.get().get("mode", String.class));
            try {
                if (self.insertJob(db, source.get(), "", true, actor, mode).isEmpty()) { self.deleteHold(db, sourceId); return DrainCounts.DROPPED; }
            } catch (com.securityexpert.nexus.ui2.platform.JobWindowPolicy.OutsideWindow closed) {
                // The job insert holds scheduled work to the window by its own clock; a closed window ends the hold like an old one.
                self.deleteHold(db, sourceId);
                return DrainCounts.EXPIRED;
            }
            self.deleteHold(db, sourceId);
            return DrainCounts.STARTED;
        });
    }

    private void deleteHold(org.jooq.DSLContext db, String sourceId) {
        db.execute("delete from policy_scheduled_run_hold where source_id = {0}", sourceId);
    }

    /** Failed and empty collections also consume the automatic six-hour allowance. */
    public boolean beginDomain(String sourceId, String domainRef, boolean automatic) {
        return tx.inTransaction(db -> db.execute("insert into policy_collection_domain(source_id, domain_ref, attempted_at) values ({0},{1},now()) "
            + "on conflict (source_id, domain_ref) do update set attempted_at = excluded.attempted_at "
            + (automatic ? "where policy_collection_domain.attempted_at <= now() - interval '6 hours'" : ""), sourceId, domainRef) == 1);
    }

    public boolean beginDomain(Request request, String domain) {
        if (request.onePolicy()) return true; // Neither throttled nor stamped: the domain's last read does not move.
        if (!request.jobId().isEmpty() && tx.inTransaction(db -> !db.fetch(
                "select job_id from cp_policy_domain_run where job_id={0} and source_id={1} and domain_ref={2}",
                request.jobId(), request.sourceId(), domain).isEmpty())) return true;
        // A stamp made since this job was submitted is its own (one job per source at a time): the job was put back before
        // it read the domain, so its stamp must not throttle it when it starts again.
        if (request.throttledAutomatic() && !request.jobId().isEmpty() && tx.inTransaction(db -> !db.fetch(
                "select j.job_id from jobs j join policy_collection_domain d on d.attempted_at >= j.submitted_at "
                    + "where j.job_id={0} and d.source_id={1} and d.domain_ref={2}",
                request.jobId(), request.sourceId(), domain).isEmpty())) return true;
        return beginDomain(request.sourceId(), domain, request.throttledAutomatic());
    }
    public Optional<DomainRun> domainForRequest(Request request, String domain) {
        if (request.jobId().isEmpty()) return Optional.empty();
        var row = tx.inTransaction(db -> db.fetch("select complete,signal::text,snapshots::text,chunk_generation,chunk_count from cp_policy_domain_run "
            + "where job_id={0} and source_id={1} and domain_ref={2}", request.jobId(), request.sourceId(), domain)
            .stream().findFirst());
        return row.map(r -> domainRun(r, request.sourceId(), domain));
    }
    public Optional<String> resumedUnit(Request request, String unit, String version) {
        return resumedUnitLinked(request, unit, version).map(ResumedUnit::snapshot);
    }
    /** A resumed checkpoint and the inventory generations its snapshot was mapped with (empty when it holds a full object map). */
    public record ResumedUnit(String snapshot, List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links) {}
    private static final com.fasterxml.jackson.databind.ObjectMapper LINKS = new com.fasterxml.jackson.databind.ObjectMapper()
        .configure(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    public Optional<ResumedUnit> resumedUnitLinked(Request request, String unit, String version) {
        if (request.jobId().isEmpty()) return Optional.empty();
        var row = tx.inTransaction(db -> db.fetch("select snapshot::text,chunk_generation,chunk_count from policy_unit_checkpoint where job_id={0} "
            + "and unit_ref={1} and source_version={2} and complete", request.jobId(), unit, version)
            .stream().findFirst());
        return row.map(r -> r.get("chunk_generation", String.class) == null
            ? new ResumedUnit(r.get("snapshot", String.class), List.of())
            : new ResumedUnit(new PolicyChunkStore(tx).read(request.sourceId(), request.jobId(), unit, "DOMAIN",
                new PolicyChunkStore.Manifest(r.get("chunk_generation", String.class), r.get("chunk_count", Integer.class))),
                links(r.get("snapshot", String.class))));
    }
    /** The checkpoint row's own {@code snapshot} column carries the links of a chunked Palo Alto unit; {@code '{}'} otherwise. */
    private static List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links(String document) {
        if (document == null || document.isBlank()) return List.of();
        try {
            var node = LINKS.readTree(document).path("panScopeLinks");
            var out = new ArrayList<com.securityexpert.nexus.ui2.policy.PanScopeLink>();
            for (var link : node) out.add(new com.securityexpert.nexus.ui2.policy.PanScopeLink(link.path("depth").asInt(),
                link.path("scopeRef").asText(), link.path("generation").asText(), link.path("contentHash").asText()));
            return List.copyOf(out);
        } catch (java.io.IOException invalid) { throw new IllegalStateException("POLICY_CHECKPOINT_LINKS_INVALID"); }
    }
    private static String linksDocument(List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links) {
        if (links.isEmpty()) return "{}";
        var root = LINKS.createObjectNode();
        var array = root.putArray("panScopeLinks");
        for (var link : links) array.addObject().put("depth", link.depth()).put("scopeRef", link.scopeRef())
            .put("generation", link.generation()).put("contentHash", link.contentHash());
        return root.toString();
    }
    public boolean saveUnit(Request request, String unit, String version, String snapshot) {
        return saveUnit(request, unit, version, snapshot, List.of());
    }
    /**
     * As above for a Palo Alto unit whose snapshot holds only its rule closure: the inventory generations it was mapped
     * with are recorded in the row's own {@code snapshot} column, so the PAN chunk garbage collector sees them (contract 3.5).
     */
    public boolean saveUnit(Request request, String unit, String version, String snapshot,
            List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links) {
        if (request.jobId().isEmpty()) return true; // Offline collector fixtures have no ledger job.
        for (String parameter : new String[]{request.jobId(), request.sourceId(), unit, version})
            PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(parameter));
        boolean live = tx.inTransaction(db -> !db.fetch("select job_id from jobs where job_id={0} and lease_epoch={1} "
            + "and state='EXECUTING' and lease_expires_at > now() and ui2_job_owner_valid(job_id,lease_epoch)",
            request.jobId(), request.epoch()).isEmpty());
        if (!live) return false;
        String document = linksDocument(links);
        PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(document));
        var manifest = new PolicyChunkStore(tx).write(request.sourceId(), request.jobId(), unit, "DOMAIN", snapshot, "system:worker");
        return new AuditedTransactionBoundary(tx).inTransaction("system:worker", "policy_unit_checkpoint", db -> {
            if (db.fetch("select job_id from jobs where job_id={0} and lease_epoch={1} and state='EXECUTING' "
                    + "and lease_expires_at > now() and ui2_job_owner_valid(job_id,lease_epoch) for update", request.jobId(), request.epoch()).isEmpty()) return false;
            if (links.isEmpty())
                db.execute("insert into policy_unit_checkpoint(job_id,unit_ref,source_version,snapshot,complete,chunk_generation,chunk_count) "
                    + "values({0},{1},{2},'{}'::jsonb,true,{3},{4}) on conflict(job_id,unit_ref) do update "
                    + "set source_version=excluded.source_version,snapshot=excluded.snapshot,complete=true, "
                    + "chunk_generation=excluded.chunk_generation,chunk_count=excluded.chunk_count",
                    request.jobId(), unit, version, manifest.generation(), manifest.count());
            else
                db.execute("insert into policy_unit_checkpoint(job_id,unit_ref,source_version,snapshot,complete,chunk_generation,chunk_count) "
                    + "values({0},{1},{2},{3}::jsonb,true,{4},{5}) on conflict(job_id,unit_ref) do update "
                    + "set source_version=excluded.source_version,snapshot=excluded.snapshot,complete=true, "
                    + "chunk_generation=excluded.chunk_generation,chunk_count=excluded.chunk_count",
                    request.jobId(), unit, version, document, manifest.generation(), manifest.count());
            return true;
        });
    }

    /** Inspect the latest attempt, including incomplete attempts; never fall back past gaps. */
    public Optional<DomainRun> previousDomain(String source, String domain) {
        var row = tx.inTransaction(db -> db.fetch("select complete, signal::text as signal, snapshots::text as snapshots, chunk_generation, chunk_count "
            + "from cp_policy_domain_run where source_id = {0} and domain_ref = {1} order by attempted_at desc limit 1",
            source, domain).stream().findFirst());
        return row.map(r -> domainRun(r, source, domain));
    }
    private DomainRun domainRun(org.jooq.Record r, String source, String domain) {
        return new DomainRun(Boolean.TRUE.equals(r.get("complete", Boolean.class)), r.get("signal", String.class),
            r.field("chunk_generation") == null || r.get("chunk_generation", String.class) == null ? r.get("snapshots", String.class)
                : new PolicyChunkStore(tx).read(source, domain, "", "DOMAIN", new PolicyChunkStore.Manifest(
                    r.get("chunk_generation", String.class), r.get("chunk_count", Integer.class))));
    }

    /** The published-session signal of the newest domain run, without reading its snapshots. */
    public Optional<String> lastDomainSignal(String source, String domain) {
        return tx.inTransaction(db -> db.fetch("select signal::text as signal from cp_policy_domain_run "
            + "where source_id = {0} and domain_ref = {1} order by attempted_at desc limit 1", source, domain)
            .stream().findFirst().map(r -> r.get("signal", String.class)));
    }

    /** A fenced, small manifest publishes only a fully written immutable generation. */
    public boolean saveDomain(Request request, String domain, String status, boolean complete, String signal,
            String snapshots, int rules, String hitsAt, String actor) {
        for (String parameter : new String[]{request.jobId(), request.sourceId(), domain, status, signal, hitsAt, actor})
            PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(parameter));
        boolean live = tx.inTransaction(db -> !db.fetch("select job_id from jobs where job_id = {0} and lease_epoch = {1} "
            + "and state = 'EXECUTING' and lease_expires_at > now()", request.jobId(), request.epoch()).isEmpty());
        if (!live) return false;
        PolicyChunkStore.validateSnapshots(snapshots);
        var manifest = new PolicyChunkStore(tx).write(request.sourceId(), domain, "", "DOMAIN", snapshots, actor);
        return PolicyJsonWrite.guarded("PolicyCollectionRepository.saveDomain", "DOMAIN_UPSERT", PolicyJsonWrite.bytes(signal),
            () -> new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect_domain", db -> {
            if (db.fetch("select job_id from jobs where job_id = {0} and lease_epoch = {1} and state = 'EXECUTING' "
                    + "and lease_expires_at > now() and ui2_job_owner_valid(job_id,lease_epoch) for update", request.jobId(), request.epoch()).isEmpty()) return false;
            db.execute("insert into cp_policy_domain_run(job_id, source_id, domain_ref, status, complete, signal, snapshots, rules_count, hits_collected_at, chunk_generation, chunk_count) "
                + "values ({0},{1},{2},{3},{4},{5}::jsonb,'[]'::jsonb,{6},{7}::timestamptz,{8},{9}) "
                + "on conflict (job_id, domain_ref) do update set status = excluded.status, complete = excluded.complete, "
                + "signal = excluded.signal, snapshots = excluded.snapshots, rules_count = excluded.rules_count, hits_collected_at = excluded.hits_collected_at, "
                + "chunk_generation = excluded.chunk_generation, chunk_count = excluded.chunk_count",
                request.jobId(), request.sourceId(), domain, status, complete, signal, rules, hitsAt, manifest.generation(), manifest.count());
            return true;
        }));
    }

    public List<Map<String, Object>> domainProgress(String jobId) {
        return tx.inTransaction(db -> db.fetch("select domain_ref, status, complete, signal->>'publishTime' as publish_time, rules_count, hits_collected_at "
            + "from cp_policy_domain_run where job_id = {0} order by domain_ref", jobId).map(r -> {
                Map<String, Object> view = new LinkedHashMap<>();
                view.put("containerId", r.get("domain_ref", String.class));
                view.put("status", r.get("status", String.class));
                view.put("complete", Boolean.TRUE.equals(r.get("complete", Boolean.class)));
                view.put("rules", r.get("rules_count", Integer.class));
                String published = r.get("publish_time", String.class);
                if (published != null) view.put("publishTime", published);
                var at = r.get("hits_collected_at", java.time.OffsetDateTime.class);
                if (at != null) view.put("hitsCollectedAt", at.toInstant().toString());
                return view;
            }));
    }

    /** Reuse each domain/type inventory, including its explicit gaps, until the configured interval expires. */
    public boolean inventoryFresh(String source, String domain, String type, java.time.Instant cutoff) {
        return tx.inTransaction(db -> !db.fetch("select 1 from cp_policy_object_inventory where source_id = {0} "
            + "and domain_ref = {1} and object_type = {2} and collected_at > {3}::timestamptz "
            + "and snapshot->>'status' <> 'UNSUPPORTED'",
            source, domain, type, cutoff.toString()).isEmpty());
    }

    /**
     * One stored domain/type inventory: the published manifest's collection time and a reader over its full document.
     * The reader fetches one bounded chunk at a time and throws (POLICY_CHUNK_MISSING / POLICY_CHUNK_INVALID as an
     * IllegalStateException or IOException) when the chunk set is incomplete; callers must then discard what they read.
     */
    public record InventoryDocument(String objectType, java.time.Instant collectedAt, java.io.Reader document) {}

    /**
     * The newest published inventory of every object type of one domain (the manifest row only ever moves to a strictly
     * newer collected_at, and only after all its chunks are written). Each reader is closed after {@code consume} returns.
     */
    public void readInventories(String source, String domain, java.util.function.Consumer<InventoryDocument> consume) {
        var rows = tx.inTransaction(db -> db.fetch("select object_type, collected_at, snapshot::text as snapshot, chunk_generation, chunk_count "
            + "from cp_policy_object_inventory where source_id = {0} and domain_ref = {1} order by object_type", source, domain));
        for (var row : rows) consumeInventory(source, domain, row, consume);
    }

    /** A published RESOLVED inventory of one object type: where it lives and when it was collected. */
    public record InventoryRef(String sourceId, String domainRef, java.time.Instant collectedAt) {}

    /** Every RESOLVED inventory of {@code type} collected at or after {@code notBefore}; nothing else is read. */
    public List<InventoryRef> resolvedInventories(String type, java.time.Instant notBefore) {
        return tx.inTransaction(db -> db.fetch("select source_id, domain_ref, collected_at from cp_policy_object_inventory "
            + "where object_type = {0} and snapshot->>'status' = 'RESOLVED' and collected_at >= {1}::timestamptz "
            + "order by source_id, domain_ref", type, notBefore.toString()).stream()
            .map(r -> new InventoryRef(r.get("source_id", String.class), r.get("domain_ref", String.class),
                r.get("collected_at", java.time.OffsetDateTime.class).toInstant())).toList());
    }

    /** One object type of one domain, read like {@link #readInventories}; the consumer is not called when no row exists. */
    public void readInventory(String source, String domain, String type, java.util.function.Consumer<InventoryDocument> consume) {
        var rows = tx.inTransaction(db -> db.fetch("select object_type, collected_at, snapshot::text as snapshot, chunk_generation, chunk_count "
            + "from cp_policy_object_inventory where source_id = {0} and domain_ref = {1} and object_type = {2}", source, domain, type));
        for (var row : rows) consumeInventory(source, domain, row, consume);
    }

    private void consumeInventory(String source, String domain, org.jooq.Record row, java.util.function.Consumer<InventoryDocument> consume) {
        String type = row.get("object_type", String.class);
        String generation = row.get("chunk_generation", String.class);
        var at = row.get("collected_at", java.time.OffsetDateTime.class);
        try (var reader = generation == null ? new java.io.StringReader(row.get("snapshot", String.class))
                : new PolicyChunkStore(tx).reader(source, domain, type, "INVENTORY",
                    new PolicyChunkStore.Manifest(generation, row.get("chunk_count", Integer.class)))) {
            consume.accept(new InventoryDocument(type, at == null ? null : at.toInstant(), reader));
        } catch (java.io.IOException invalid) { throw new IllegalStateException("POLICY_CHUNK_INVALID"); }
    }

    /** Whether the stored list of this domain and type was read whole. */
    public boolean inventoryResolved(String source, String domain, String type) {
        return tx.inTransaction(db -> !db.fetch("select 1 from cp_policy_object_inventory where source_id = {0} "
            + "and domain_ref = {1} and object_type = {2} and snapshot->>'status' = 'RESOLVED'", source, domain, type).isEmpty());
    }

    /** Metadata is small; object arrays are streamed into immutable bounded chunks. */
    public void saveInventory(String source, String domain, String type, String at, String snapshot, String actor) {
        PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(at));
        String metadata = PolicyChunkStore.inventoryMetadata(snapshot);
        PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(metadata));
        var manifest = new PolicyChunkStore(tx).write(source, domain, type, "INVENTORY", snapshot, actor);
        PolicyJsonWrite.guarded("PolicyCollectionRepository.saveInventory", "INVENTORY_UPSERT", PolicyJsonWrite.bytes(metadata),
            () -> new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect_objects", db -> {
            db.execute("insert into cp_policy_object_inventory(source_id, domain_ref, object_type, collected_at, snapshot, chunk_generation, chunk_count) "
                + "values ({0},{1},{2},{3}::timestamptz,{4}::jsonb,{5},{6}) on conflict (source_id, domain_ref, object_type) "
                + "do update set collected_at = excluded.collected_at, snapshot = excluded.snapshot, "
                + "chunk_generation = excluded.chunk_generation, chunk_count = excluded.chunk_count "
                + "where cp_policy_object_inventory.collected_at < excluded.collected_at", source, domain, type, at, metadata, manifest.generation(), manifest.count());
            return null;
        }));
    }

    /** One Domain Management Server of a Check Point domain and the Multi-Domain Server that hosts it. */
    public record DomainServerPlacement(String domainUid, String domainName, String serverName, String multiDomainServer, boolean active) {}

    /** Replace the whole stored placement of one source with one observation time, in one transaction. */
    public void replaceDomainServerPlacement(String source, List<DomainServerPlacement> rows) {
        tx.inTransaction(db -> {
            db.execute("delete from cp_domain_server_placement where source_id = {0}", source);
            for (var row : rows)
                db.execute("insert into cp_domain_server_placement(source_id, domain_uid, domain_name, server_name, multi_domain_server, active, observed_at) "
                    + "values ({0},{1},{2},{3},{4},{5},now())", source, row.domainUid(), row.domainName(), row.serverName(),
                    row.multiDomainServer(), row.active());
            return null;
        });
    }

    /** Exact stored discovery-key relation, never a display-name or address heuristic. */
    public List<Target> targets(String runId, String domainName, String targetUid) {
        return tx.inTransaction(db -> db.fetch("select distinct d.device_id, c.display_name, d.virtual_system_ref from discovery_candidate c "
            + "join devices d on d.discovery_match_key = 'check_point|' || c.owning_domain || '|' || c.stable_identifier "
            + "where c.run_id = {0} and c.owning_domain = {1} and (c.stable_identifier = {2} or c.cluster_reference = {2})",
                runId, domainName, targetUid).map(r -> new Target(r.get("device_id", String.class),
                    Objects.requireNonNullElse(r.get("display_name", String.class), ""), Objects.requireNonNullElse(r.get("virtual_system_ref", String.class), ""), "UNKNOWN")));
    }

    /**
     * One {@code policy_target_binding} row (V185, path analysis A2 / G7): the Check Point package {@code policyId} names
     * the installation-target object {@code installOnRef} (= {@code PolicySnapshot.ref(policyId, "object", targetUid)}),
     * and that object denotes the enrolled device {@code deviceId} in {@code context} ('' = no virtual system).
     * {@code installOnRef == null} is UNKNOWN: it never proves that a rule installed elsewhere skips the device.
     */
    public record TargetBinding(String deviceId, String context, String policyId, String installOnRef) {
        public TargetBinding {
            Objects.requireNonNull(deviceId, "deviceId"); Objects.requireNonNull(policyId, "policyId");
            context = Objects.requireNonNullElse(context, "");
        }
    }

    /**
     * Makes the stored bindings of one package equal to {@code bindings} by difference: rows that are new are inserted,
     * rows that vanished are deleted, unchanged rows are not touched (a repeated collection with the same installation
     * targets therefore writes no audit row). A binding for another package is never touched. A device that is not
     * enrolled any more is skipped by the insert (its FK would fail); bindings for it are deleted with the device.
     */
    public void saveTargetBindings(String policyId, List<TargetBinding> bindings, String actor) {
        Objects.requireNonNull(policyId, "policyId");
        PolicyChunkStore.requireBounded(PolicyJsonWrite.bytes(policyId));
        Set<List<String>> wanted = new LinkedHashSet<>();
        for (TargetBinding binding : bindings) {
            if (!binding.policyId().equals(policyId)) throw new IllegalArgumentException("binding of another package");
            wanted.add(Arrays.asList(binding.deviceId(), binding.context(), binding.installOnRef()));
        }
        new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect_target_binding", db -> {
            Set<List<String>> stored = new LinkedHashSet<>();
            for (var row : db.fetch("select binding_id, device_id, context, install_on_ref from policy_target_binding "
                    + "where policy_id = {0} for update", policyId)) {
                var key = Arrays.asList(row.get("device_id", String.class), row.get("context", String.class), row.get("install_on_ref", String.class));
                if (!wanted.contains(key) || !stored.add(key))
                    db.execute("delete from policy_target_binding where binding_id = {0}", row.get("binding_id", Long.class));
            }
            for (var key : wanted) {
                if (stored.contains(key)) continue;
                db.execute("insert into policy_target_binding(device_id, context, policy_id, install_on_ref) "
                    + "select {0}, {1}, {2}, {3} where exists (select 1 from devices where device_id = {0}) on conflict do nothing",
                    key.get(0), key.get(1), policyId, key.get(2));
            }
            return null;
        });
    }

    /** Every stored binding of one package; the evaluator needs the bindings of all devices to prove a skip. */
    public List<TargetBinding> targetBindings(String policyId) {
        return tx.inTransaction(db -> db.fetch("select device_id, context, install_on_ref from policy_target_binding "
            + "where policy_id = {0} order by binding_id", policyId).map(r -> new TargetBinding(r.get("device_id", String.class),
                r.get("context", String.class), policyId, r.get("install_on_ref", String.class))));
    }

    /** Exact serial relation established by discovery; unmatched members remain scoped opaque references. */
    public List<Target> panTargets(String runId, String sourceId, String serial, String context, String syncStatus) {
        var matched = tx.inTransaction(db -> db.fetch("select distinct d.device_id, c.display_name from discovery_candidate c "
            + "join devices d on d.discovery_match_key = 'palo_alto|' || c.stable_identifier "
            + "where c.run_id = {0} and c.vendor = 'palo_alto' and c.stable_identifier = {1} and c.parent_candidate_id is null",
            runId, serial).map(r -> new Target(r.get("device_id", String.class),
                Objects.requireNonNullElse(r.get("display_name", String.class), ""), context, syncStatus)));
        if (matched.size() > 1) throw new IllegalStateException("POLICY_MEMBER_AMBIGUOUS");
        return matched.isEmpty() ? List.of(new Target(com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref(sourceId, "member", serial),
                "Unmatched firewall", context, syncStatus)) : matched;
    }

    /** Only an enrolled physical member's own endpoint and credential; never route through Panorama. */
    public Optional<FirewallEndpoint> panFirewall(String deviceId) {
        return tx.inTransaction(db -> db.fetch("select e.address_ref, d.credential_reference_id from devices d "
            + "join endpoints e on e.device_id = d.device_id where d.device_id = {0} and d.vendor_hint = 'palo_alto' "
            + "and d.role = 'gateway' and not d.disabled and d.enrollment_state in ('ENROLLED','DEGRADED') "
            + "order by e.created_at asc limit 1", deviceId).stream().findFirst().map(r ->
                new FirewallEndpoint(r.get("address_ref", String.class), r.get("credential_reference_id", String.class))));
    }

    /**
     * The source's newest read. A one-policy read and an object-list read show only while they run: neither ever becomes the
     * source's or a domain's last read.
     */
    public Optional<Map<String, Object>> latestStatus(String sourceId) {
        return tx.inTransaction(db -> db.fetch("select p.job_id from policy_collection_request p join jobs j on j.job_id = p.job_id "
            + "where p.source_id = {0} and ((p.policy_id = '' and p.mode <> 'OBJECTS') "
            + "or j.state in ('REQUESTED','CLAIMED','EXECUTING','RECONCILING')) "
            + "order by j.submitted_at desc limit 1", sourceId).stream().findFirst()
            .flatMap(r -> new PolicyCollectionRepository(scoped(db)).status(r.get("job_id", String.class))));
    }
    public Optional<Map<String, Object>> status(String jobId) {
        return tx.inTransaction(db -> db.fetch("select j.state, j.cancel_requested, coalesce(j.terminal_reason, '') as reason, p.mode, "
            + "coalesce(a.step_index, 0) as step, coalesce(substring(a.step_kind from 'POLICY_PROGRESS_([0-9]+)')::int, 0) as total, "
            + "coalesce(split_part(l.step_kind, '_', 3)::int, 0) as layer, "
            + "coalesce(split_part(l.step_kind, '_', 4)::int, 0) as layers, "
            + "coalesce(split_part(l.step_kind, '_', 5)::int, 0) as rules, "
            + "coalesce(nullif(split_part(l.step_kind, '_', 6), '')::int, 0) as packages_done, "
            + "nullif(split_part(l.step_kind, '_', 7), '')::int as packages_total, "
            + "coalesce(nullif(split_part(l.step_kind, '_', 8), '')::bigint, 0) as read_timeout_seconds, "
            + "to_timestamp(nullif(nullif(split_part(l.step_kind, '_', 9), ''), '0')::bigint / 1000.0) as last_activity_at, "
            + "coalesce(nullif(split_part(l.step_kind, '_', 10), '')::int, 0) as domains_done, "
            + "coalesce(nullif(split_part(l.step_kind, '_', 11), '')::int, 0) as domains_total, "
            + "(select min(created_at) from job_step_attempt where job_id = j.job_id "
            + "and step_kind in ('CP_POLICY_READ', 'PAN_POLICY_READ')) as started_at, "
            + "array_to_string(array(select substring(step_kind from 'POLICY_PROGRESS_GAP_(.*)') from job_step_attempt "
            + "where job_id = j.job_id and lease_epoch = j.lease_epoch and step_kind like 'POLICY_PROGRESS_GAP_%' "
            + "order by step_index desc), ',') as failure_codes "
            + "from jobs j join policy_collection_request p on p.job_id = j.job_id "
            + "left join lateral (select step_index, step_kind from job_step_attempt where job_id = j.job_id and lease_epoch = j.lease_epoch "
            + "and step_kind ~ '^POLICY_PROGRESS_[0-9]+$' order by step_index desc limit 1) a on true "
            + "left join lateral (select step_kind from job_step_attempt where job_id = j.job_id and lease_epoch = j.lease_epoch "
            + "and step_kind like 'POLICY_LAYER_%' order by step_index desc limit 1) l on true "
            + "where j.job_id = {0}", jobId).stream().findFirst().map(r -> {
                Map<String, Object> view = new LinkedHashMap<>(Map.of(
                    "jobId", jobId, "cancelRequested", Boolean.TRUE.equals(r.get("cancel_requested", Boolean.class)),
                    "state", r.get("state", String.class), "reason", r.get("reason", String.class),
                    "step", r.get("step", Integer.class), "total", r.get("total", Integer.class),
                    "layer", r.get("layer", Integer.class), "layers", r.get("layers", Integer.class), "rulesFetched", r.get("rules", Integer.class)));
                for (String field : List.of("packages_done", "packages_total", "domains_done", "domains_total")) {
                    String key = switch (field) {
                        case "packages_done" -> "packagesDone"; case "packages_total" -> "packagesTotal";
                        case "domains_done" -> "domainsDone"; default -> "domainsTotal";
                    };
                    Integer value = r.get(field, Integer.class);
                    if (value != null) view.put(key, value);
                }
                view.put("readTimeoutSeconds", Optional.ofNullable(r.get("read_timeout_seconds", Long.class)).orElse(0L));
                for (String field : List.of("started_at", "last_activity_at")) {
                    var at = r.get(field, java.time.OffsetDateTime.class);
                    if (at != null) view.put(field.equals("started_at") ? "startedAt" : "lastActivityAt", at.toInstant().toString());
                }
                String codes = r.get("failure_codes", String.class);
                List<String> failureCodes = codes == null || codes.isEmpty() ? List.of() : List.of(codes.split(","));
                view.put("unitFailureCodes", failureCodes);
                view.put("gapUnits", failureCodes.size());
                // Named only for the one kind that is not a policy read, so every other status keeps its shape.
                if (r.field("mode") != null && Mode.OBJECTS.name().equals(r.get("mode", String.class))) view.put("mode", Mode.OBJECTS.name());
                return view;
            }));
    }

    /** Lease validation ends before the independent snapshot write; checkpoints never lock jobs. */
    public boolean checkpoint(String jobId, long epoch, PolicySnapshotRepository.Stored snapshot, String actor) {
        boolean live = tx.inTransaction(db -> !db.fetch(
            "select job_id from jobs where job_id = {0} and lease_epoch = {1} and state = 'EXECUTING' "
                + "and lease_expires_at > now()", jobId, epoch).isEmpty());
        if (!live) return false;
        // A lease can change after this read. Only final publication may transition the job,
        // and it revalidates the epoch under FOR UPDATE in its own transaction.
        new PolicySnapshotRepository(tx).withCounterSamples(counterSamples).save(snapshot, actor, "policy_collect_checkpoint");
        return true;
    }

    /** The stored snapshot's rule count and completeness (see {@link PolicySnapshotRepository#ruleFacts}). */
    public Optional<PolicySnapshotRepository.RuleFacts> ruleFacts(String policyId) {
        return new PolicySnapshotRepository(tx).ruleFacts(policyId);
    }
    /** The stored snapshot JSON for one policy id, or empty when none is stored. */
    public Optional<String> storedSnapshot(String policyId) {
        return new PolicySnapshotRepository(tx).find(policyId);
    }
    /**
     * The change state this job recorded for one container (policy_revision: CHANGED, UNCHANGED or UNKNOWN against the
     * previous marker -- CP published session, PAN lineage content version); empty when none was recorded.
     */
    public Optional<String> revisionState(String jobId, String containerRef) {
        return tx.inTransaction(db -> db.fetch("select change_state from policy_revision where job_id = {0} and container_ref = {1}",
            jobId, containerRef).stream().findFirst().map(r -> r.get("change_state", String.class)));
    }

    /**
     * Ends a job that publishes no snapshot with a result text on either terminal state (the object-list read): the text is
     * the job's terminal reason, also when it completed.
     */
    public boolean finishWithResult(String jobId, long epoch, String actor, String result, boolean failed) {
        return publish(jobId, epoch, List.of(), actor, result, !failed);
    }

    /** Publication and the terminal transition share a row lock and transaction. */
    public boolean publish(String jobId, long epoch, List<PolicySnapshotRepository.Stored> snapshots, String actor) {
        return publish(jobId, epoch, snapshots, actor, "");
    }
    public boolean publish(String jobId, long epoch, List<PolicySnapshotRepository.Stored> snapshots, String actor, String failure) {
        return publish(jobId, epoch, snapshots, actor, failure, false);
    }
    public boolean publishWithWarnings(String jobId, long epoch, List<PolicySnapshotRepository.Stored> snapshots, String actor, String warning) {
        if (snapshots.isEmpty()) throw new IllegalArgumentException("POLICY_PARTIAL_SNAPSHOT_REQUIRED");
        return publish(jobId, epoch, snapshots, actor, warning, true);
    }
    private boolean publish(String jobId, long epoch, List<PolicySnapshotRepository.Stored> snapshots, String actor, String failure, boolean completedWithWarnings) {
        return new AuditedTransactionBoundary(tx).inTransaction(actor, "policy_collect_publish", db -> {
            if (db.fetch("select job_id from jobs where job_id = {0} and lease_epoch = {1} and state = 'EXECUTING' "
                    + "and lease_expires_at > now() and ui2_job_owner_valid(job_id,lease_epoch) for update", jobId, epoch).isEmpty()) return false;
            var repository = new PolicySnapshotRepository(scoped(db)).withCounterSamples(counterSamples);
            for (var snapshot : snapshots) repository.save(snapshot, actor, "policy_collect_publish");
            if (!new com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao(scoped(db)).transitionState(
                    jobId, epoch, "EXECUTING", failure.isEmpty() || completedWithWarnings ? "COMPLETED" : "FAILED", actor, "policy_collect_publish", failure.isEmpty() ? null : failure))
                throw new IllegalStateException("POLICY_LEASE_LOST");
            return true;
        });
    }
}
