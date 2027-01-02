package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The stored side of the publish trial (PO 2026-12-28; {@code policy_publish_trial}). It reads published sessions, stored
 * policies and the job ledger and writes only the trial's own result rows and the judged mark of a session. It writes no job, no
 * trigger scope and no policy; the decisions are the caller's. A result with a policy list is saved as waiting for its read,
 * which {@link PolicyEventTriggerRepository} starts or closes.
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
     * {@code knownUids}: per stored policy, changed uids it held when the result was judged: of a listed policy its rules, of a
     * policy outside the list the changed objects (or NAT rules) it stores.
     */
    public record Result(UUID trialId, String sourceId, Binding binding, List<String> sessionUids, Instant firstPublishedAt,
            Instant lastPublishedAt, Instant judgedAt, String reason, List<String> policyIds, Integer uidFound, Integer uidNotFound,
            Map<String, List<String>> knownUids) {}

    /** A result with a policy list, each of whose policies has a completed read submitted after its last publish. */
    public record Waiting(UUID trialId, String sourceId, Binding binding, List<String> sessionUids, Instant firstPublishedAt,
            Instant lastPublishedAt, List<String> policyIds, Map<String, List<String>> knownUids) {}

    /**
     * What the newest publish did. {@code state}: JUDGING (not judged yet), PENDING (a read is waiting to start), STARTED,
     * NOT_STARTED, or NOT_RECORDED (a result from before reads at publish). {@code reason} is a closed word or null,
     * {@code policies} the size of its policy list and {@code started} the reads started for it. {@code objectElsewhere}: a
     * policy outside that list stores a changed object, so it may be stale until the scheduled read.
     */
    public record LastPublish(Instant publishedAt, String state, String reason, int policies, int started,
            boolean objectElsewhere) {}

    /** Counts over the retained results; every number counts results, except the two uid sums. {@code lastPublish} null: none. */
    public record Summary(long judged, long wouldRead, Map<String, Long> notDetermined, long waitingForRead, long match,
            long missed, long extra, Map<String, Long> notEvaluable, long uidFound, long uidNotFound, LastPublish lastPublish) {}

    /**
     * Sources with an unjudged published session that has been quiet since {@code quietSince}, or whose first one was published
     * at or before {@code waitedSince}; oldest first.
     */
    public List<String> quietSources(Instant quietSince, Instant waitedSince, int limit) {
        return transactions.inTransaction(db -> db.fetch("select event_source_id from policy_publish_session "
                + "where trial_id is null and published_at is not null group by event_source_id "
                + "having min(last_seen_at) <= {0}::timestamptz or min(published_at) <= {1}::timestamptz "
                + "order by min(published_at), event_source_id limit {2}",
                utc(quietSince), utc(waitedSince), limit).map(r -> r.get("event_source_id", String.class)));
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

        /** Stores a result and marks its sessions judged; a session already judged rolls the whole step back. */
        public void save(Result result) {
            boolean determined = result.reason() == null;
            db.execute("insert into policy_publish_trial (trial_id, event_source_id, manager_device_id, domain_ref, session_uids, "
                    + "first_published_at, last_published_at, judged_at, reason, would_read, uid_found, uid_not_found, "
                    + "known_uids, read_state, read_reason, read_pending, read_jobs) values ({0}, {1}, {2}, {3}, {4}, "
                    + "{5}::timestamptz, {6}::timestamptz, {7}::timestamptz, {8}, {9}, {10}::integer, {11}::integer, {12}::jsonb, "
                    + "{13}, {14}, {15}, '{}'::text[])",
                    result.trialId(), result.sourceId(),
                    result.binding() == null ? null : result.binding().managerDeviceId(),
                    result.binding() == null ? null : result.binding().domainRef(),
                    result.sessionUids().toArray(String[]::new), utc(result.firstPublishedAt()), utc(result.lastPublishedAt()),
                    utc(result.judgedAt()), result.reason(), result.policyIds().toArray(String[]::new), result.uidFound(),
                    result.uidNotFound(), json(result.knownUids()), determined ? "PENDING" : "NOT_STARTED", result.reason(),
                    result.policyIds().toArray(String[]::new));
            int marked = db.execute("update policy_publish_session set trial_id = {0} where event_source_id = {1} "
                    + "and session_uid = any({2}) and trial_id is null",
                    result.trialId(), result.sourceId(), result.sessionUids().toArray(String[]::new));
            if (marked != result.sessionUids().size()) throw new IllegalStateException("POLICY_PUBLISH_TRIAL_SESSION_TAKEN");
        }

        /**
         * The unchecked results each of whose listed policies has a completed read submitted after the last publish (a read of
         * the policy alone, or one of its domain), oldest first.
         */
        public List<Waiting> readable(int limit) {
            return db.fetch("select t.trial_id, t.event_source_id, t.manager_device_id, t.domain_ref, t.session_uids, "
                    + "t.first_published_at, t.last_published_at, t.would_read, t.known_uids::text as known "
                    + "from policy_publish_trial t where t.reason is null and t.check_outcome is null and not exists ("
                    + "select 1 from unnest(t.would_read) as listed(policy_id) where not exists ("
                    + "select 1 from jobs j join policy_collection_request p on p.job_id = j.job_id "
                    + "where p.source_id = t.manager_device_id and j.state = 'COMPLETED' and j.submitted_at > t.last_published_at "
                    + "and p.mode not in ('CONFIG_LOG_BACKFILL', 'OBJECTS') and (p.policy_id = listed.policy_id "
                    + "or (p.policy_id = '' and p.domain_ref in ('', t.domain_ref) and exists (select 1 from cp_policy_domain_run d "
                    + "where d.job_id = j.job_id and d.source_id = p.source_id and d.domain_ref = t.domain_ref))))) "
                    + "order by t.judged_at, t.trial_id limit {0}", limit)
                    .map(r -> new Waiting(r.get("trial_id", UUID.class), r.get("event_source_id", String.class),
                            new Binding(r.get("manager_device_id", String.class), r.get("domain_ref", String.class)),
                            List.of(r.get("session_uids", String[].class)), instant(r, "first_published_at"),
                            instant(r, "last_published_at"), List.of(r.get("would_read", String[].class)),
                            known(r.get("known", String.class))));
        }

        /** Whether a completed read of the domain submitted after {@code publishedAt} kept the earlier copy (REUSED). */
        public boolean reusedSince(Binding binding, Instant publishedAt) {
            return exists("select 1 from " + DOMAIN_READS + "and p.policy_id = '' and j.state = 'COMPLETED' "
                    + "and d.status = 'REUSED' and j.submitted_at > {2}::timestamptz limit 1",
                    binding.managerDeviceId(), binding.domainRef(), utc(publishedAt));
        }

        /** The newest publish of this domain received before {@code publishedAt} that is none of {@code own}. */
        public Optional<Instant> publishBefore(Binding binding, Instant publishedAt, List<String> own) {
            Record r = db.fetchOne("select max(s.published_at) as at from policy_publish_session s "
                    + "join event_intake_source e on e.source_id = s.event_source_id "
                    + "where e.manager_device_id = {0} and (e.manager_domain_ref is null or e.manager_domain_ref = {1}) "
                    + "and s.published_at < {2}::timestamptz and s.session_uid <> all({3})",
                    binding.managerDeviceId(), binding.domainRef(), utc(publishedAt), own.toArray(String[]::new));
            return Optional.ofNullable(instant(r, "at"));
        }

        /**
         * The changed uids of published sessions of this domain that are none of {@code own}, received after {@code since}: a
         * rule one of them names was changed by another publish.
         */
        public Set<String> changedElsewhere(Binding binding, List<String> own, Instant since) {
            return new HashSet<>(db.fetch("select distinct c.object_uid from policy_publish_change c "
                    + "join event_intake_source e on e.source_id = c.event_source_id "
                    + "where e.manager_device_id = {0} and (e.manager_domain_ref is null or e.manager_domain_ref = {1}) "
                    + "and c.session_uid <> all({2}) and c.received_at > {3}::timestamptz limit 100000",
                    binding.managerDeviceId(), binding.domainRef(), own.toArray(String[]::new), utc(since))
                    .map(r -> r.get("object_uid", String.class)));
        }

        /** Records the check of one result. */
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
                    r.get("extra", Long.class), notEvaluable, r.get("uid_found", Long.class), r.get("uid_not_found", Long.class),
                    lastPublish(db));
        });
    }

    /** A published session nobody judged yet, when newer than every result; else the newest result. */
    private static LastPublish lastPublish(DSLContext db) {
        Instant unjudged = instant(db.fetchOne("select max(published_at) as at from policy_publish_session "
                + "where trial_id is null and published_at is not null"), "at");
        Record r = db.fetch("select last_published_at, read_state, read_reason, cardinality(would_read) as policies, "
                + "coalesce(cardinality(read_jobs), 0) as started, exists (select 1 from jsonb_object_keys(known_uids) as held(id) "
                + "where held.id <> all(would_read)) as elsewhere from policy_publish_trial "
                + "order by last_published_at desc, judged_at desc limit 1").stream().findFirst().orElse(null);
        if (unjudged != null && (r == null || unjudged.isAfter(instant(r, "last_published_at")))) {
            return new LastPublish(unjudged, "JUDGING", null, 0, 0, false);
        }
        if (r == null) return null;
        String state = r.get("read_state", String.class);
        return new LastPublish(instant(r, "last_published_at"), state == null ? "NOT_RECORDED" : state,
                r.get("read_reason", String.class), r.get("policies", Integer.class), r.get("started", Integer.class),
                Boolean.TRUE.equals(r.get("elsewhere", Boolean.class)));
    }

    private static String json(Map<String, List<String>> known) {
        if (known == null) return null;
        try {
            return JSON.writeValueAsString(known);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Empty for a result judged before the known uids were kept. */
    private static Map<String, List<String>> known(String json) {
        if (json == null) return Map.of();
        try {
            return JSON.readValue(json, new TypeReference<Map<String, List<String>>>() {});
        } catch (JsonProcessingException invalid) {
            throw new IllegalStateException("POLICY_PUBLISH_TRIAL_KNOWN_INVALID", invalid);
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
