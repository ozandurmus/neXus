package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;

/**
 * The stored side of "a received policy change event starts one policy read" (PO 2026-11-26 Q6): the due debounce scopes,
 * what the job tables say about a source's management server, the one job insert and the stored reason of a scope that was
 * not submitted. The same for the read a published change asks of one policy (PO 2026-12-28): the waiting publish results of
 * a source and the one job insert per policy. The decisions themselves are the caller's.
 *
 * <p><b>One transaction per scope.</b> {@link #inDueScope} takes a fleet-wide advisory lock without waiting (so one runner
 * acts at a time), locks the scope row and runs the caller's work: the scope change and the job insert commit together, so a
 * restart neither loses nor doubles a trigger. Every count the caps use is read from stored job rows.</p>
 */
public class PolicyEventTriggerRepository {

    private static final String RUNNER_LOCK = "policy-event-trigger";
    private static final String ACTIVE = "('REQUESTED','CLAIMED','EXECUTING','RECONCILING')";
    private static final String ACTION = "policy_collect";

    private final TransactionBoundary transactions;
    private final JobWindowPolicy windows;

    public PolicyEventTriggerRepository(TransactionBoundary transactions) {
        this(transactions, JobWindowPolicy.SYSTEM);
    }

    public PolicyEventTriggerRepository(TransactionBoundary transactions, JobWindowPolicy windows) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.windows = Objects.requireNonNull(windows, "windows");
    }

    /** The source ids of the dirty scopes whose due time has passed, oldest first event first. */
    public List<String> dueSources(Instant now, int limit) {
        return transactions.inTransaction(db -> db.fetch(
                "select scope_ref from event_trigger_scope where scope_kind = 'EVENT_SOURCE' and dirty "
                        + "and trigger_due_at <= {0}::timestamptz order by first_event_at, scope_ref limit {1}",
                utc(now), limit).map(r -> r.get("scope_ref", String.class)));
    }

    /**
     * Runs {@code work} on one scope that is still dirty and due, in one transaction. Empty (and nothing run) when another
     * runner holds the lock or the scope was taken in the meantime.
     */
    public <T> Optional<T> inDueScope(String sourceId, Instant now, Function<Scope, T> work) {
        return new AuditedTransactionBoundary(transactions).inTransaction(JooqJobRecordDao.EVENT_TRIGGER_ACTOR, ACTION, db -> {
            if (!Boolean.TRUE.equals(db.fetchOne("select pg_try_advisory_xact_lock(hashtextextended({0}, 0)) as got", RUNNER_LOCK)
                    .get("got", Boolean.class))) {
                return Optional.<T>empty();
            }
            Record row = db.fetchOne("select last_event_id, submit_reason from event_trigger_scope "
                    + "where scope_kind = 'EVENT_SOURCE' and scope_ref = {0} and dirty and trigger_due_at <= {1}::timestamptz "
                    + "for update", sourceId, utc(now));
            if (row == null) return Optional.<T>empty();
            UUID eventId = row.get("last_event_id", UUID.class);
            return Optional.of(work.apply(new Scope(db, sourceId, eventId == null ? null : eventId.toString(),
                    row.get("submit_reason", String.class))));
        });
    }

    /** The sources with a publish result waiting for its read, longest waiting first. */
    public List<String> publishPendingSources(int limit) {
        return transactions.inTransaction(db -> db.fetch("select event_source_id from policy_publish_trial "
                + "where read_state = 'PENDING' group by event_source_id order by min(judged_at), event_source_id limit {0}", limit)
                .map(r -> r.get("event_source_id", String.class)));
    }

    /**
     * Runs {@code work} for one source's waiting publish results in one transaction, under the lock the due scopes use, so the
     * caps are counted by one runner at a time. Empty (and nothing run) when another runner holds it.
     */
    public <T> Optional<T> inPublishSource(String sourceId, Function<Scope, T> work) {
        return new AuditedTransactionBoundary(transactions).inTransaction(JooqJobRecordDao.EVENT_TRIGGER_ACTOR, ACTION, db -> {
            if (!Boolean.TRUE.equals(db.fetchOne("select pg_try_advisory_xact_lock(hashtextextended({0}, 0)) as got", RUNNER_LOCK)
                    .get("got", Boolean.class))) {
                return Optional.<T>empty();
            }
            return Optional.ofNullable(work.apply(new Scope(db, sourceId, null, null)));
        });
    }

    /** One publish result waiting for its read: its binding, the policies still to read and the reads already started. */
    public record PendingPublish(UUID trialId, String managerDeviceId, String domainRef, Instant lastPublishedAt, Instant judgedAt,
            List<String> pending, List<String> jobs) {
        public PendingPublish {
            pending = List.copyOf(pending);
            jobs = List.copyOf(jobs);
        }
    }

    /** The enrolled source of a scope: its vendor word and its binding (manager and domain null when not bound). */
    public record Source(String vendor, String managerDeviceId, String domainRef) { }

    /** Triggered and other policy reads of one unit and of the fleet, counted from stored job rows. */
    public record Reads(long unitSinceCooldown, long unitTriggersLastHour, long fleetTriggersLastHour) { }

    /** One locked, due scope inside its transaction. */
    public final class Scope {
        private final DSLContext db;
        private final String sourceId;
        private final String eventId;
        private final String storedReason;

        private Scope(DSLContext db, String sourceId, String eventId, String storedReason) {
            this.db = db;
            this.sourceId = sourceId;
            this.eventId = eventId;
            this.storedReason = storedReason;
        }

        public String sourceId() { return sourceId; }

        /** The newest event of the scope; null only on a row written without one. */
        public String eventId() { return eventId; }

        /** The reason stored by an earlier pass, or null. */
        public String storedReason() { return storedReason; }

        /** The enrolled source, or empty when its enrollment was removed. */
        public Optional<Source> source() {
            return db.fetch("select vendor, manager_device_id, manager_domain_ref from event_intake_source where source_id = {0}",
                    sourceId).stream().findFirst().map(r -> new Source(r.get("vendor", String.class),
                            r.get("manager_device_id", String.class), r.get("manager_domain_ref", String.class)));
        }

        /** The manager as an enrolled policy source of {@code vendorHint} with a finished discovery run; empty otherwise. */
        public Optional<PolicyCollectionRepository.Source> manager(String managerDeviceId, String vendorHint) {
            return policies().sources().stream()
                    .filter(s -> s.sourceId().equals(managerDeviceId) && s.vendor().equals(vendorHint))
                    .findFirst();
        }

        public boolean readsPaused(String managerDeviceId) {
            return policies().readsPaused(managerDeviceId);
        }

        /** The same per-manager lock every policy job admission takes, so a scheduled run cannot slip in between. */
        public void lockManager(String managerDeviceId) {
            db.execute("select pg_advisory_xact_lock(hashtextextended({0}, 0))", "policy:" + managerDeviceId);
        }

        /** A backup or export job of the manager that is not finished. */
        public boolean backupActive(String managerDeviceId) {
            return !db.fetch("select 1 from jobs where target_device_id = {0} and state in ('REQUESTED','CLAIMED','EXECUTING') "
                    + "and (capability_id like '%backup%' or capability_id = 'cp_mds_export') limit 1", managerDeviceId).isEmpty();
        }

        /** An active policy job of the manager, or a scheduled run held behind one: the held run goes first. */
        public boolean sourceBusy(String managerDeviceId) {
            return !db.fetch("select 1 from jobs j join policy_collection_request p on p.job_id = j.job_id "
                    + "where p.source_id = {0} and j.state in " + ACTIVE + " limit 1", managerDeviceId).isEmpty()
                    || !db.fetch("select 1 from policy_scheduled_run_hold where source_id = {0}", managerDeviceId).isEmpty();
        }

        /**
         * The reads of a unit (manager, and domain or '' for all of it). A manager-wide read covers every domain, so it counts
         * for each of them and each of them counts for it.
         */
        public Reads reads(String managerDeviceId, String domainRef, Instant cooldownSince, Instant hourSince) {
            Record r = db.fetchOne("select "
                    + "(select count(*) from jobs j join policy_collection_request p on p.job_id = j.job_id "
                    + "  where p.source_id = {0} and (p.domain_ref = '' or {1} = '' or p.domain_ref = {1}) and p.mode <> 'OBJECTS' "
                    + "  and j.submitted_at > {2}::timestamptz) as cooling, "
                    + "(select count(*) from jobs j join policy_collection_request p on p.job_id = j.job_id "
                    + "  where p.source_id = {0} and (p.domain_ref = '' or {1} = '' or p.domain_ref = {1}) "
                    + "  and j.trigger_window_exemption is not null and j.submitted_at > {3}::timestamptz) as unit_hour, "
                    + "(select count(*) from jobs where trigger_window_exemption is not null "
                    + "  and submitted_at > {3}::timestamptz) as fleet_hour",
                    managerDeviceId, domainRef, utc(cooldownSince), utc(hourSince));
            return new Reads(r.get("cooling", Long.class), r.get("unit_hour", Long.class), r.get("fleet_hour", Long.class));
        }

        /** Whether a policy of the manager (of the domain, when one is named) is stored: a changed-only read needs one. */
        public boolean hasStoredPolicy(String managerDeviceId, String domainRef) {
            return !db.fetch("select 1 from policy_snapshot where metadata->>'sourceId' = {0} "
                    + "and ({1} = '' or metadata->>'containerId' = {1}) limit 1", managerDeviceId, domainRef).isEmpty();
        }

        /**
         * Makes exactly one changed-only read of the unit and closes the scope. The job is automatic, never scheduled, never a
         * full read, and writes no hold. Empty when a job for this event already exists (the scope is closed all the same).
         */
        public Optional<String> submit(PolicyCollectionRepository.Source manager, String domainRef, Instant now) {
            String jobId = UUID.randomUUID().toString();
            var created = new JooqJobRecordDao(scoped(db), windows).insertEventTriggeredPolicyRead(jobId,
                    "event-trigger:" + sourceId + ":" + eventId, manager.runId(), eventId, sourceId, now, ACTION);
            created.ifPresent(id -> db.execute("insert into policy_collection_request(job_id, source_id, domain_ref, automatic, mode) "
                    + "values ({0}, {1}, {2}, true, 'CHANGED_ONLY')", id, manager.sourceId(), domainRef));
            close(null);
            return created;
        }

        /** The source's waiting publish results, oldest first. */
        public List<PendingPublish> pendingPublishes() {
            return db.fetch("select trial_id, manager_device_id, domain_ref, last_published_at, judged_at, read_pending, read_jobs "
                    + "from policy_publish_trial where event_source_id = {0} and read_state = 'PENDING' "
                    + "order by judged_at, trial_id for update", sourceId)
                    .map(r -> new PendingPublish(r.get("trial_id", UUID.class), r.get("manager_device_id", String.class),
                            r.get("domain_ref", String.class), r.get("last_published_at", OffsetDateTime.class).toInstant(),
                            r.get("judged_at", OffsetDateTime.class).toInstant(), List.of(r.get("read_pending", String[].class)),
                            List.of(r.get("read_jobs", String[].class))));
        }

        /**
         * Whether a read submitted after {@code publishedAt} has completed for the policy: of it alone, or a complete run of its
         * domain that stored its copy after that time.
         */
        public boolean readAfter(String managerDeviceId, String domainRef, String policyId, Instant publishedAt) {
            return !db.fetch("select 1 from jobs j join policy_collection_request p on p.job_id = j.job_id "
                    + "join policy_snapshot s on s.policy_id = {2} and s.collected_at > {3}::timestamptz "
                    + "where p.source_id = {0} and j.state = 'COMPLETED' and j.submitted_at > {3}::timestamptz "
                    + "and p.mode not in ('CONFIG_LOG_BACKFILL', 'OBJECTS') and (p.policy_id = {2} "
                    + "or (p.policy_id = '' and p.domain_ref in ('', {1}))) limit 1",
                    managerDeviceId, domainRef, policyId, utc(publishedAt)).isEmpty();
        }

        /** Whether the policy is still a stored policy of the manager's domain. */
        public boolean storedPolicy(String managerDeviceId, String domainRef, String policyId) {
            return policies().storedPolicy(managerDeviceId, domainRef, policyId);
        }

        /**
         * Makes exactly one changed-only read (no hit counts) of one policy, the same collection the button asks for. The job
         * is automatic and carries the event exemption, so the kill switch also holds it at claim. Empty when the job for this
         * result and policy already exists.
         */
        public Optional<String> submitPolicy(PolicyCollectionRepository.Source manager, String domainRef, String policyId,
                UUID trialId, Instant now) {
            var created = new JooqJobRecordDao(scoped(db), windows).insertEventTriggeredPolicyRead(UUID.randomUUID().toString(),
                    "event-publish:" + trialId + ":" + policyId, manager.runId(), trialId.toString(), sourceId, now, ACTION);
            created.ifPresent(id -> db.execute("insert into policy_collection_request(job_id, source_id, domain_ref, automatic, "
                    + "mode, policy_id) values ({0}, {1}, {2}, true, 'CHANGED_ONLY', {3})", id, manager.sourceId(), domainRef,
                    policyId));
            return created;
        }

        /** Stores what became of one publish result's read. */
        public void savePublish(UUID trialId, String state, String reason, List<String> pending, List<String> jobs) {
            db.execute("update policy_publish_trial set read_state = {0}, read_reason = {1}, read_pending = {2}, read_jobs = {3} "
                    + "where trial_id = {4}", state, reason, pending.toArray(String[]::new), jobs.toArray(String[]::new), trialId);
        }

        /** Keeps the scope dirty and stores why nothing was submitted. */
        public void defer(String reason) {
            db.execute("update event_trigger_scope set submit_reason = {0} where scope_kind = 'EVENT_SOURCE' and scope_ref = {1} "
                    + "and submit_reason is distinct from {0}", reason, sourceId);
        }

        /** Ends the debounce without a job (or after it); {@code reason} null when a job was made. */
        public void close(String reason) {
            db.execute("update event_trigger_scope set dirty = false, first_event_at = null, trigger_due_at = null, "
                    + "max_due_at = null, defer_reason = null, submit_reason = {0} "
                    + "where scope_kind = 'EVENT_SOURCE' and scope_ref = {1}", reason, sourceId);
        }

        private PolicyCollectionRepository policies() {
            return new PolicyCollectionRepository(scoped(db), windows);
        }
    }

    private static TransactionBoundary scoped(DSLContext db) {
        return new TransactionBoundary() {
            @Override public <T> T inTransaction(Function<DSLContext, T> work) { return work.apply(db); }
        };
    }

    /** One event-triggered job no worker has claimed yet. */
    public record Queued(String jobId, String vendor, String eventSourceId) { }

    public List<Queued> queued() {
        return transactions.inTransaction(db -> db.fetch("select job_id, trigger_vendor, trigger_event_source_id from jobs "
                + "where state = 'REQUESTED' and trigger_window_exemption is not null order by submitted_at")
                .map(r -> new Queued(r.get("job_id", String.class), r.get("trigger_vendor", String.class),
                        r.get("trigger_event_source_id", String.class))));
    }

    /**
     * Cancels an event-triggered job that is still unclaimed: with its switch off no worker may claim it, and left queued it
     * would hold every later scheduled and manual read of its manager. A claimed job is never touched.
     */
    public boolean withdraw(String jobId) {
        return new AuditedTransactionBoundary(transactions).inTransaction(JooqJobRecordDao.EVENT_TRIGGER_ACTOR, "job_cancel",
                db -> db.execute("update jobs set cancel_requested = true, state = 'CANCELLED', outcome = 'CANCELLED', "
                        + "terminal_reason = 'EVENT_TRIGGER_SWITCHED_OFF', finished_at = now() "
                        + "where job_id = {0} and state = 'REQUESTED' and trigger_window_exemption is not null", jobId) == 1);
    }

    /** What the status screen shows of one source; every field null when there is none. */
    public record SubmitView(String reason, String jobId, String jobState, Instant jobSubmittedAt) { }

    /** Per source id: the stored reason of a still dirty scope and the newest job an event of the source started. */
    public Map<String, SubmitView> submitViews() {
        return transactions.inTransaction(db -> {
            Map<String, SubmitView> views = new LinkedHashMap<>();
            db.fetch("select scope_ref, submit_reason from event_trigger_scope where scope_kind = 'EVENT_SOURCE' "
                    + "and submit_reason is not null").forEach(r -> views.put(r.get("scope_ref", String.class),
                            new SubmitView(r.get("submit_reason", String.class), null, null, null)));
            db.fetch("select distinct on (trigger_event_source_id) trigger_event_source_id, job_id, state, submitted_at from jobs "
                    + "where trigger_window_exemption is not null order by trigger_event_source_id, submitted_at desc").forEach(r -> {
                        String source = r.get("trigger_event_source_id", String.class);
                        SubmitView stored = views.get(source);
                        OffsetDateTime at = r.get("submitted_at", OffsetDateTime.class);
                        views.put(source, new SubmitView(stored == null ? null : stored.reason(), r.get("job_id", String.class),
                                r.get("state", String.class), at == null ? null : at.toInstant()));
                    });
            return views;
        });
    }

    /** One stored Check Point domain of a manager: the opaque container reference and its name. */
    public record Domain(String domainRef, String name) { }

    /** One management server a source may be bound to, with the domains a policy is stored for. */
    public record Manager(String deviceId, List<Domain> domains) { }

    /** The enrolled Check Point managers of the policy sources. */
    public List<Manager> managers() {
        return transactions.inTransaction(db -> {
            Map<String, List<Domain>> domains = new LinkedHashMap<>();
            new PolicyCollectionRepository(scoped(db), windows).sources().stream()
                    .filter(s -> "check_point".equals(s.vendor()))
                    .forEach(s -> domains.put(s.sourceId(), new ArrayList<>()));
            db.fetch("select metadata->>'sourceId' as source_id, metadata->>'containerId' as domain_ref, "
                    + "max(metadata->>'containerName') as name from policy_snapshot where metadata->>'vendor' = 'CP' "
                    + "group by 1, 2 order by 3, 2").forEach(r -> {
                        var list = domains.get(r.get("source_id", String.class));
                        String ref = r.get("domain_ref", String.class);
                        if (list != null && ref != null && !ref.isEmpty()) list.add(new Domain(ref, r.get("name", String.class)));
                    });
            return domains.entrySet().stream().map(e -> new Manager(e.getKey(), List.copyOf(e.getValue()))).toList();
        });
    }

    private static OffsetDateTime utc(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }
}
