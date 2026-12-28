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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The stored side of the silent publish trial (PO 2026-12-28; {@code policy_publish_trial}). It reads published sessions, stored
 * policies and the job ledger and writes only the trial's own result rows and the judged mark of a session. It writes no job, no
 * trigger scope and no policy; the decisions are the caller's.
 *
 * <p>Every step is one transaction behind one fleet-wide advisory lock taken without waiting, so one runner acts at a time and a
 * restart neither loses nor repeats a result. Until its final writes the transaction holds no row lock.</p>
 */
public class PolicyPublishTrialRepository {
    private static final String LOCK = "policy-publish-trial";
    private static final ObjectMapper JSON = new ObjectMapper();
    /** The policy reads that can cover a domain: of the manager or of this domain, not of one policy and no log backfill. */
    private static final String DOMAIN_READS = "jobs j join policy_collection_request p on p.job_id = j.job_id "
            + "join cp_policy_domain_run d on d.job_id = j.job_id and d.source_id = p.source_id and d.domain_ref = {1} "
            + "where p.source_id = {0} and p.domain_ref in ('', {1}) and p.mode <> 'CONFIG_LOG_BACKFILL' ";

    private final TransactionBoundary transactions;

    public PolicyPublishTrialRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    /** The manager and the domain an enrolled source is bound to. */
    public record Binding(String managerDeviceId, String domainRef) {}
    /** One published, not yet judged session. */
    public record Session(String sessionUid, Instant publishedAt, Instant lastSeenAt, boolean tooMany) {}
    /** One stored change: the opaque uid and the two closed words. */
    public record StoredChange(String objectUid, String operation, String objectType) {}
    /** One stored policy of a domain that the manager still delivers. */
    public record StoredPolicy(String policyId, Instant collectedAt) {}

    /**
     * One result. {@code reason} null: the policies would have been read. {@code uidFound}/{@code uidNotFound} null: not counted.
     * {@code earlierDigests} null: no earlier copy is kept. {@code checkOutcome} null: not checked (yet).
     */
    public record Result(UUID trialId, String sourceId, Binding binding, List<String> sessionUids, Instant firstPublishedAt,
            Instant lastPublishedAt, Instant judgedAt, String reason, List<String> policyIds, Integer uidFound, Integer uidNotFound,
            Map<String, String> earlierDigests, String checkOutcome, String checkReason) {}

    /** A result that would have read, whose next completed read of the domain is there. */
    public record Waiting(UUID trialId, String sourceId, Binding binding, List<String> sessionUids, Instant firstPublishedAt,
            Instant lastPublishedAt, List<String> policyIds, Map<String, String> earlierDigests) {}
    /** The domain's row of one completed read; {@code status} is COLLECTING, COLLECTED or REUSED. */
    public record Read(Instant finishedAt, String status, boolean complete) {}

    /** Counts over the retained results; every number counts results, except the two uid sums. */
    public record Summary(long judged, long wouldRead, Map<String, Long> notDetermined, long waitingForRead, long match,
            long missed, long extra, Map<String, Long> notEvaluable, long uidFound, long uidNotFound) {}

    /** Sources with an unjudged published session that has been quiet since {@code quietSince}, oldest first. */
    public List<String> quietSources(Instant quietSince, int limit) {
        return transactions.inTransaction(db -> db.fetch("select event_source_id from policy_publish_session "
                + "where trial_id is null and published_at is not null group by event_source_id "
                + "having min(last_seen_at) <= {0}::timestamptz order by min(published_at), event_source_id limit {1}",
                utc(quietSince), limit).map(r -> r.get("event_source_id", String.class)));
    }

    /** Runs {@code work} in one transaction; empty (nothing run) when another runner holds the lock. */
    public <T> Optional<T> exclusive(Function<Step, T> work) {
        return transactions.inTransaction(db -> {
            if (!Boolean.TRUE.equals(db.fetchOne("select pg_try_advisory_xact_lock(hashtextextended({0}, 0)) as got", LOCK)
                    .get("got", Boolean.class))) {
                return Optional.<T>empty();
            }
            return Optional.ofNullable(work.apply(new Step(db)));
        });
    }

    /** One locked step inside its transaction. */
    public final class Step {
        private final DSLContext db;
        private final PolicySnapshotRepository snapshots;

        private Step(DSLContext db) {
            this.db = db;
            this.snapshots = new PolicySnapshotRepository(new TransactionBoundary() {
                @Override public <T> T inTransaction(Function<DSLContext, T> work) { return work.apply(db); }
            });
        }

        /** The unjudged published sessions of a source in publish order. */
        public List<Session> pending(String sourceId, int limit) {
            return db.fetch("select session_uid, published_at, last_seen_at, too_many from policy_publish_session "
                    + "where event_source_id = {0} and trial_id is null and published_at is not null "
                    + "order by published_at, session_uid limit {1}", sourceId, limit)
                    .map(r -> new Session(r.get("session_uid", String.class), instant(r, "published_at"),
                            instant(r, "last_seen_at"), Boolean.TRUE.equals(r.get("too_many", Boolean.class))));
        }

        /** Empty unless the source is enrolled and bound to a manager and a domain. */
        public Optional<Binding> binding(String sourceId) {
            return db.fetch("select manager_device_id, manager_domain_ref from event_intake_source where source_id = {0}", sourceId)
                    .stream().findFirst()
                    .map(r -> new Binding(r.get("manager_device_id", String.class), r.get("manager_domain_ref", String.class)))
                    .filter(b -> b.managerDeviceId() != null && b.domainRef() != null);
        }

        /** The sessions of the list that have at least one stored change, with those changes; at most {@code limit} changes. */
        public Map<String, List<StoredChange>> changes(String sourceId, List<String> sessionUids, int limit) {
            Map<String, List<StoredChange>> out = new LinkedHashMap<>();
            db.fetch("select session_uid, object_uid, operation, object_type from policy_publish_change "
                    + "where event_source_id = {0} and session_uid = any({1}) limit {2}",
                    sourceId, sessionUids.toArray(String[]::new), limit).forEach(r -> out
                            .computeIfAbsent(r.get("session_uid", String.class), key -> new ArrayList<>())
                            .add(new StoredChange(r.get("object_uid", String.class), r.get("operation", String.class),
                                    r.get("object_type", String.class))));
            return out;
        }

        /** Ids and collection times only; documents are read one at a time with {@link #document}. */
        public List<StoredPolicy> policies(Binding binding) {
            var delivery = snapshots.delivery();
            return db.fetch("select policy_id, collected_at from policy_snapshot where metadata->>'sourceId' = {0} "
                    + "and metadata->>'containerId' = {1} and metadata->>'vendor' = 'CP' order by policy_id",
                    binding.managerDeviceId(), binding.domainRef()).stream()
                    .filter(r -> {
                        var state = delivery.get(r.get("policy_id", String.class));
                        return state == null || !state.notDelivered();
                    })
                    .map(r -> new StoredPolicy(r.get("policy_id", String.class), instant(r, "collected_at"))).toList();
        }

        public Optional<String> document(String policyId) {
            return snapshots.find(policyId);
        }

        /** A read of the domain that was already submitted at {@code publishedAt} and had not finished by then. */
        public boolean readOverlapped(Binding binding, Instant publishedAt) {
            return exists("select 1 from " + DOMAIN_READS + "and j.submitted_at <= {2}::timestamptz "
                    + "and (j.finished_at is null or j.finished_at >= {2}::timestamptz) limit 1",
                    binding.managerDeviceId(), binding.domainRef(), utc(publishedAt));
        }

        /** A read of the domain submitted after {@code publishedAt} that has already started on it. */
        public boolean readSince(Binding binding, Instant publishedAt) {
            return exists("select 1 from " + DOMAIN_READS + "and j.submitted_at > {2}::timestamptz limit 1",
                    binding.managerDeviceId(), binding.domainRef(), utc(publishedAt));
        }

        /** When the newest complete read of the whole domain before {@code publishedAt} was submitted. */
        public Optional<Instant> lastCompleteReadBefore(Binding binding, Instant publishedAt) {
            Record r = db.fetchOne("select max(j.submitted_at) as at from " + DOMAIN_READS + "and p.policy_id = '' "
                    + "and d.complete and j.submitted_at <= {2}::timestamptz",
                    binding.managerDeviceId(), binding.domainRef(), utc(publishedAt));
            return Optional.ofNullable(instant(r, "at"));
        }

        /**
         * A publish of the same domain received inside {@code (after, upTo]} that is none of {@code own}: by any source bound to
         * this manager and this domain or the whole manager.
         */
        public boolean otherPublish(Binding binding, Instant after, Instant upTo, List<String> own) {
            return exists("select 1 from policy_publish_session s join event_intake_source e on e.source_id = s.event_source_id "
                    + "where e.manager_device_id = {0} and (e.manager_domain_ref is null or e.manager_domain_ref = {1}) "
                    + "and s.published_at > {2}::timestamptz and s.published_at <= {3}::timestamptz "
                    + "and s.session_uid <> all({4}) limit 1",
                    binding.managerDeviceId(), binding.domainRef(), utc(after), utc(upTo), own.toArray(String[]::new));
        }

        /** Stores a result and marks its sessions judged; a session already judged rolls the whole step back. */
        public void save(Result result) {
            db.execute("insert into policy_publish_trial (trial_id, event_source_id, manager_device_id, domain_ref, session_uids, "
                    + "first_published_at, last_published_at, judged_at, reason, would_read, uid_found, uid_not_found, "
                    + "earlier_digests, check_outcome, check_reason, checked_at) values ({0}, {1}, {2}, {3}, {4}, "
                    + "{5}::timestamptz, {6}::timestamptz, {7}::timestamptz, {8}, {9}, {10}::integer, {11}::integer, {12}::jsonb, "
                    + "{13}, {14}, {15}::timestamptz)",
                    result.trialId(), result.sourceId(),
                    result.binding() == null ? null : result.binding().managerDeviceId(),
                    result.binding() == null ? null : result.binding().domainRef(),
                    result.sessionUids().toArray(String[]::new), utc(result.firstPublishedAt()), utc(result.lastPublishedAt()),
                    utc(result.judgedAt()), result.reason(), result.policyIds().toArray(String[]::new), result.uidFound(),
                    result.uidNotFound(), json(result.earlierDigests()), result.checkOutcome(), result.checkReason(),
                    result.checkOutcome() == null ? null : utc(result.judgedAt()));
            int marked = db.execute("update policy_publish_session set trial_id = {0} where event_source_id = {1} "
                    + "and session_uid = any({2}) and trial_id is null",
                    result.trialId(), result.sourceId(), result.sessionUids().toArray(String[]::new));
            if (marked != result.sessionUids().size()) throw new IllegalStateException("POLICY_PUBLISH_TRIAL_SESSION_TAKEN");
        }

        /** The unchecked results whose next completed read of the domain (submitted after the publish) is there, oldest first. */
        public List<Waiting> readable(int limit) {
            return db.fetch("select t.trial_id, t.event_source_id, t.manager_device_id, t.domain_ref, t.session_uids, "
                    + "t.first_published_at, t.last_published_at, t.would_read, t.earlier_digests::text as earlier "
                    + "from policy_publish_trial t where t.reason is null and t.check_outcome is null and exists ("
                    + "select 1 from jobs j join policy_collection_request p on p.job_id = j.job_id "
                    + "join cp_policy_domain_run d on d.job_id = j.job_id and d.source_id = p.source_id and d.domain_ref = t.domain_ref "
                    + "where p.source_id = t.manager_device_id and p.domain_ref in ('', t.domain_ref) and p.policy_id = '' "
                    + "and p.mode <> 'CONFIG_LOG_BACKFILL' and j.state = 'COMPLETED' and j.submitted_at > t.last_published_at) "
                    + "order by t.judged_at, t.trial_id limit {0}", limit)
                    .map(r -> new Waiting(r.get("trial_id", UUID.class), r.get("event_source_id", String.class),
                            new Binding(r.get("manager_device_id", String.class), r.get("domain_ref", String.class)),
                            List.of(r.get("session_uids", String[].class)), instant(r, "first_published_at"),
                            instant(r, "last_published_at"), List.of(r.get("would_read", String[].class)),
                            digests(r.get("earlier", String.class))));
        }

        /** The first completed read of the whole domain submitted after {@code publishedAt}. */
        public Optional<Read> nextRead(Binding binding, Instant publishedAt) {
            return db.fetch("select j.finished_at, d.status, d.complete from " + DOMAIN_READS + "and p.policy_id = '' "
                    + "and j.state = 'COMPLETED' and j.submitted_at > {2}::timestamptz order by j.submitted_at, j.job_id limit 1",
                    binding.managerDeviceId(), binding.domainRef(), utc(publishedAt)).stream().findFirst()
                    .map(r -> new Read(instant(r, "finished_at"), r.get("status", String.class),
                            Boolean.TRUE.equals(r.get("complete", Boolean.class))));
        }

        /** Records the check of one result and drops its earlier digests. */
        public void checked(UUID trialId, String outcome, String reason, Integer missed, Integer extra, Instant at) {
            db.execute("update policy_publish_trial set check_outcome = {0}, check_reason = {1}, missed_count = {2}::integer, "
                    + "extra_count = {3}::integer, checked_at = {4}::timestamptz, earlier_digests = null "
                    + "where trial_id = {5} and check_outcome is null", outcome, reason, missed, extra, utc(at), trialId);
        }

        private boolean exists(String sql, Object... bindings) {
            return !db.fetch(sql, bindings).isEmpty();
        }
    }

    public Summary summary() {
        return transactions.inTransaction(db -> {
            Map<String, Long> notDetermined = new LinkedHashMap<>();
            db.fetch("select reason, count(*) as n from policy_publish_trial where reason is not null group by reason order by reason")
                    .forEach(r -> notDetermined.put(r.get("reason", String.class), r.get("n", Long.class)));
            Map<String, Long> notEvaluable = new LinkedHashMap<>();
            db.fetch("select check_reason, count(*) as n from policy_publish_trial where check_outcome = 'NOT_EVALUABLE' "
                    + "group by check_reason order by check_reason")
                    .forEach(r -> notEvaluable.put(r.get("check_reason", String.class), r.get("n", Long.class)));
            Record r = db.fetchOne("select count(*) as judged, count(*) filter (where reason is null) as would_read, "
                    + "count(*) filter (where reason is null and check_outcome is null) as waiting, "
                    + "count(*) filter (where check_outcome = 'MATCH') as matched, "
                    + "count(*) filter (where check_outcome = 'MISSED') as missed, "
                    + "count(*) filter (where check_outcome = 'EXTRA') as extra, "
                    + "coalesce(sum(uid_found), 0)::bigint as uid_found, coalesce(sum(uid_not_found), 0)::bigint as uid_not_found "
                    + "from policy_publish_trial");
            return new Summary(r.get("judged", Long.class), r.get("would_read", Long.class), notDetermined,
                    r.get("waiting", Long.class), r.get("matched", Long.class), r.get("missed", Long.class),
                    r.get("extra", Long.class), notEvaluable, r.get("uid_found", Long.class), r.get("uid_not_found", Long.class));
        });
    }

    private static String json(Map<String, String> digests) {
        if (digests == null) return null;
        try {
            return JSON.writeValueAsString(digests);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static Map<String, String> digests(String json) {
        if (json == null) return null;
        try {
            return JSON.readValue(json, new TypeReference<Map<String, String>>() {});
        } catch (JsonProcessingException invalid) {
            throw new IllegalStateException("POLICY_PUBLISH_TRIAL_DIGESTS_INVALID", invalid);
        }
    }

    private static Instant instant(Record row, String column) {
        OffsetDateTime value = row.get(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private static OffsetDateTime utc(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }
}
