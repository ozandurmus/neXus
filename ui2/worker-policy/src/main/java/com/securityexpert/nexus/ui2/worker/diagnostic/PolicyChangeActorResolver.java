package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Commit;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Edit;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Pending;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.RuleIdentity;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;

/**
 * Joins the policy-history rows of one Panorama to the config-log evidence the reader stored, so the policy-changes screen
 * can name the administrator of a Palo Alto rule change (PO decision record 2026-11-12; design
 * {@code PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md} section 4.2). No device is called: it reads stored rows
 * only, in the policy job after the config-log reader finished.
 *
 * <p><b>Why commits anchor the window.</b> The collector reads the running configuration, so a rule changes in a snapshot at
 * the <i>commit</i>; the administrator's edit entry was written earlier, against the candidate configuration. For a history
 * row with collection time C and previous collection P the resolver takes the successful commits in (P, C], the commit
 * before them (B) and the last of them (E), and the candidates are the change entries that name the same rule in (B, E].</p>
 *
 * <p><b>Outcomes, never a guess.</b> No candidate: UNKNOWN. All candidates by one administrator: MATCHED. Two or more
 * different administrators: AMBIGUOUS. A window that cannot be shown to be covered by stored evidence (no commit seen, no
 * earlier commit, longer than {@value #LOOKBACK_DAYS} days, no previous collection, a rule that cannot be referenced):
 * UNKNOWN with a fixed reason code. Every UNKNOWN of the design's section 8 (path form, commit {@code cmd}, device clock) can
 * only produce an UNKNOWN here, because the evidence rows it reads exist only when those shapes matched.</p>
 *
 * <p><b>Stored evidence answers again (design section 15).</b> Entries stored before the rule reference could be derived carry
 * only the keyed hash of their path and of their administrator. An entry is still a candidate when its path hash equals the
 * hash of one of the rule's own entry path texts ({@link PanRuleRef#entryPaths}; equal keyed hashes mean the same text), and
 * its administrator is named when any stored entry with the same keyed administrator reference carries the name. A candidate
 * whose administrator cannot be named makes the row {@code UNKNOWN / ADMIN_NAME_UNAVAILABLE}, never a match for another
 * administrator. Each run re-evaluates the {@code UNKNOWN} links such evidence can answer ({@link #RELINK_MAX_PAGES} pages at
 * most), from stored rows only.</p>
 */
public final class PolicyChangeActorResolver {
    /** The device clock is read in the product's display zone, as the change feed does (PanConfigEvents.ORDERING_ZONE). */
    static final ZoneId DEVICE_ZONE = ZoneId.of("Europe/Istanbul");
    static final int LOOKBACK_DAYS = 30;
    static final Duration MARGIN = Duration.ofMinutes(5);
    /** History rows older than this are no longer resolved; they stay UNKNOWN as before. */
    static final Duration PENDING_AGE = Duration.ofDays(14);
    static final int BATCH = 2000;
    /** Pages of {@value #BATCH} re-evaluable UNKNOWN links one run looks at again (stored rows only; the rest wait for the next run). */
    static final int RELINK_MAX_PAGES = 4;
    private static final DateTimeFormatter LOG_TIME = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss");
    private static final DateTimeFormatter SQL_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Comparator<String> SEQNO_ORDER = (a, b) -> {
        try { return new BigInteger(a).compareTo(new BigInteger(b)); }
        catch (RuntimeException nonNumeric) { return String.valueOf(a).compareTo(String.valueOf(b)); }
    };

    /**
     * One commit job after pairing a {@code Submitted} entry with its later {@code Succeeded} or {@code Failed} completion
     * entry (by job reference when both carry one, else by the same administrator in log order). An existing
     * {@code Succeeded}-only entry without a preceding {@code Submitted} entry is already complete.
     */
    record CommitJob(String submittedTime, String completedTime, String adminRef, String outcome) {
        boolean succeeded() { return "Succeeded".equals(outcome); }
        boolean failed() { return "Failed".equals(outcome); }
        boolean inWindow(String from, String to) {
            return (submittedTime.compareTo(from) > 0 && submittedTime.compareTo(to) <= 0)
                    || (completedTime.compareTo(from) > 0 && completedTime.compareTo(to) <= 0);
        }
    }

    /** The documented commands that can produce each change type (design section 4.2 step 3). */
    private static final Map<String, Set<String>> COMPATIBLE = Map.of(
            "added", Set.of("set", "add", "clone", "edit"),
            "removed", Set.of("delete"),
            "modified", Set.of("edit", "set", "move", "rename"));

    /**
     * Reasons that describe missing <i>evidence</i>, not the row: the log has not (yet) been read far enough, or the commit
     * that would anchor the window is not in it. Such a row is never given a link, so it stays pending and the next run tries
     * again, until it is older than {@link #PENDING_AGE}. A link is the final answer for a row (measured 2026-11-13: 2000
     * rows were linked UNKNOWN for a commit anchor that did not match this Panorama's commit entries).
     */
    static final Set<String> EVIDENCE_GAP_REASONS = Set.of("NO_COMMIT_SEEN", "WINDOW_NOT_COVERED", "PREVIOUS_COLLECTION_UNKNOWN");

    /** Counts only (safe telemetry); reasons are fixed codes. {@code deferred} rows were left pending, {@code reasons} counts both kinds. */
    public record Result(int examined, int matched, int ambiguous, int unknown, int deferred, Map<String, Integer> reasons, int namesCleared,
            int relinkExamined) {
        public Result(int examined, int matched, int ambiguous, int unknown, int deferred, Map<String, Integer> reasons, int namesCleared) {
            this(examined, matched, ambiguous, unknown, deferred, reasons, namesCleared, 0);
        }
        public String note() {
            return "PAN_ACTOR_LINK examined=" + examined + " matched=" + matched + " ambiguous=" + ambiguous + " unknown=" + unknown
                    + " deferred=" + deferred + (reasons.isEmpty() ? "" : " reasons=" + reasons)
                    + (relinkExamined == 0 ? "" : " relinkExamined=" + relinkExamined);
        }
    }

    private final PolicyChangeActorRepository repository;
    private final HostnameFingerprint fingerprint;

    public PolicyChangeActorResolver(PolicyChangeActorRepository repository, HostnameFingerprint fingerprint) {
        this.repository = repository; this.fingerprint = fingerprint;
    }

    /** The per-run caches and tallies; one instance per resolve or backfill run. */
    private static final class Run {
        final Map<String, Map<String, RuleIdentity>> identities = new HashMap<>();
        final Map<String, Optional<Instant>> previous = new HashMap<>();
        final Map<String, List<String>> commitCache = new HashMap<>();
        final Map<String, Optional<String>> beforeCache = new HashMap<>();
        final Map<String, List<Edit>> editCache = new HashMap<>();
        @SuppressWarnings("unchecked") final List<CommitJob>[] resolvedCommits = new List[] {null};
        final Map<String, Integer> reasons = new LinkedHashMap<>();
        /** Stored administrator names by keyed reference; read once, when a candidate entry carries no name of its own. */
        Map<String, String> names;
        int examined, matched, ambiguous, unknown, deferred, relinkExamined;
    }

    /** Resolves the pending history rows of one source. Idempotent: a final linked row is never looked at again. */
    public Result resolve(String sourceId, String jobId, Instant now) {
        Run run = new Run();
        resolveBatch(sourceId, jobId, repository.pending(sourceId, now.minus(PENDING_AGE), BATCH), run, false);
        relink(sourceId, jobId, run);
        return finish(sourceId, now, run);
    }

    /**
     * Design section 15: the UNKNOWN links ({@code NO_ENTRY}, {@code ADMIN_NAME_UNAVAILABLE}) written before the newest stored
     * entry that carries an administrator name are evaluated again against the stored evidence; no device is read. A link that
     * still finds no answer keeps it and is marked as looked at, so it waits for the next named entry.
     */
    private void relink(String sourceId, String jobId, Run run) {
        if (fingerprint == null) return;
        Set<Long> seen = new HashSet<>();
        for (int page = 0; page < RELINK_MAX_PAGES; page++) {
            List<Pending> batch = repository.relinkCandidates(sourceId, BATCH);
            if (batch == null || batch.isEmpty()) break;
            List<Pending> fresh = batch.stream().filter(row -> seen.add(row.revisionId())).toList();
            if (fresh.isEmpty()) break;
            run.relinkExamined += fresh.size();
            resolveBatch(sourceId, jobId, fresh, run, true);
            if (batch.size() < BATCH) break;
        }
    }

    /**
     * The one-time backfill's join (PO 2026-12-16): after the config log was read again, every non-initial history row collected
     * since {@code since} whose link is absent, pending an outcome, or {@code UNKNOWN / NO_ENTRY} is looked at again. A
     * {@code MATCHED} or {@code AMBIGUOUS} link stays as it is; an entry Panorama no longer holds leaves the row {@code UNKNOWN}.
     * Rows are read in pages of {@value #BATCH}, newest first, each at most once.
     */
    public Result backfill(String sourceId, String jobId, Instant now, Instant since) {
        Run run = new Run();
        long before = Long.MAX_VALUE;
        while (true) {
            List<Pending> batch = repository.pending(sourceId, since, BATCH, true, before);
            if (batch.isEmpty()) break;
            resolveBatch(sourceId, jobId, batch, run, false);
            before = batch.stream().mapToLong(Pending::revisionId).min().orElseThrow();
            if (batch.size() < BATCH) break;
        }
        return finish(sourceId, now, run);
    }

    /**
     * @param rowsFrom collection time of the first history row still without a final answer
     * @param logFrom device-local {@code yyyy/MM/dd HH:mm:ss}: where the config log is read again from, {@value #LOOKBACK_DAYS}
     *        days before {@code rowsFrom} because a row's edit may precede its commit by up to the join's lookback
     */
    public record BackfillStart(Instant rowsFrom, String logFrom) {}

    /** Where the one-time backfill starts for this source, or empty when no history row is waiting. */
    public Optional<BackfillStart> backfillStart(String sourceId) {
        return repository.firstUnresolved(sourceId).map(first -> new BackfillStart(first,
                LocalDateTime.ofInstant(first, DEVICE_ZONE).minusDays(LOOKBACK_DAYS).format(LOG_TIME)));
    }

    private Result finish(String sourceId, Instant now, Run run) {
        int cleared = repository.clearExpiredNames(sourceId, LocalDateTime.ofInstant(now, DEVICE_ZONE).minusDays(LOOKBACK_DAYS).format(SQL_TIME));
        return new Result(run.examined, run.matched, run.ambiguous, run.unknown, run.deferred, run.reasons, cleared, run.relinkExamined);
    }

    /** @param relink the rows already carry a re-evaluable UNKNOWN link: an evidence gap keeps that link (it is only touched) */
    private void resolveBatch(String sourceId, String jobId, List<Pending> pending, Run run, boolean relink) {
        Map<String, List<String>> keysByPolicy = new LinkedHashMap<>();
        for (Pending row : pending)
            if (!"removed".equals(row.changeType())) keysByPolicy.computeIfAbsent(row.policyId(), p -> new ArrayList<>()).add(row.ruleKey());
        keysByPolicy.forEach((policy, keys) -> run.identities.put(policy, new HashMap<>(repository.identities(policy, keys))));
        List<Link> links = new ArrayList<>();
        List<Long> deferredIds = new ArrayList<>();
        for (Pending row : pending) {
            Link link = link(sourceId, row, run);
            switch (link.state()) {
                case PolicyChangeActorRepository.MATCHED -> { run.matched++; links.add(link); }
                case PolicyChangeActorRepository.AMBIGUOUS -> { run.ambiguous++; links.add(link); }
                default -> {
                    run.reasons.merge(link.reason(), 1, Integer::sum);
                    if (EVIDENCE_GAP_REASONS.contains(link.reason())) { run.deferred++; deferredIds.add(row.revisionId()); }
                    else { run.unknown++; links.add(link); }
                }
            }
        }
        run.examined += pending.size();
        repository.saveLinks(jobId, links);
        if (relink) { if (!deferredIds.isEmpty()) repository.touchLinks(jobId, deferredIds); }
        else if (!deferredIds.isEmpty() && run.resolvedCommits[0] != null && !run.resolvedCommits[0].isEmpty())
            repository.deletePendingOutcomeLinks(deferredIds);
    }

    private Link link(String sourceId, Pending row, Run run) {
        Map<String, Optional<Instant>> previous = run.previous;
        List<CommitJob>[] resolvedCommits = run.resolvedCommits;
        Map<String, List<String>> commitCache = run.commitCache;
        Map<String, Optional<String>> beforeCache = run.beforeCache;
        Map<String, List<Edit>> editCache = run.editCache;
        Optional<RuleKeys> ref = ruleKeys(row, run.identities);
        if (ref.isEmpty()) return unknown(row, "RULE_REF_UNAVAILABLE");
        if (!COMPATIBLE.containsKey(row.changeType())) return unknown(row, "CHANGE_TYPE_UNKNOWN");
        if (row.containerRef() == null) return unknown(row, "PREVIOUS_COLLECTION_UNKNOWN");
        Optional<Instant> prior = previous.computeIfAbsent(row.containerRef() + "|" + row.collectedAt(),
                k -> repository.previousObservation(sourceId, row.containerRef(), row.collectedAt()));
        if (prior.isEmpty()) return unknown(row, "PREVIOUS_COLLECTION_UNKNOWN");
        String from = device(prior.get().minus(MARGIN));
        String to = device(row.collectedAt().plus(MARGIN));
        if (resolvedCommits[0] == null) resolvedCommits[0] = resolveCommits(repository.commits(sourceId));
        String first;
        String last;
        Optional<String> boundary;
        List<CommitJob> windowJobs = List.of();
        if (!resolvedCommits[0].isEmpty()) {
            List<CommitJob> active = resolvedCommits[0].stream().filter(j -> !j.failed()).toList();
            windowJobs = active.stream().filter(j -> j.inWindow(from, to)).toList();
            if (windowJobs.isEmpty()) return unknown(row, "NO_COMMIT_SEEN");
            first = windowJobs.get(0).submittedTime();
            last = windowJobs.stream().map(CommitJob::completedTime).max(String::compareTo)
                    .orElse(windowJobs.get(windowJobs.size() - 1).completedTime());
            final String firstSubmitted = first;
            boundary = active.stream().filter(j -> j.submittedTime().compareTo(firstSubmitted) < 0)
                    .map(j -> j.completedTime().compareTo(firstSubmitted) < 0 ? j.completedTime() : j.submittedTime())
                    .max(String::compareTo);
            if (boundary.isEmpty()) boundary = beforeCache.computeIfAbsent(first, k -> repository.commitBefore(sourceId, k));
        } else {
            List<String> commits = commitCache.computeIfAbsent(from + "|" + to, k -> repository.commitTimes(sourceId, from, to));
            if (commits.isEmpty()) return unknown(row, "NO_COMMIT_SEEN");
            first = commits.get(0);
            last = commits.get(commits.size() - 1);
            boundary = beforeCache.computeIfAbsent(first, k -> repository.commitBefore(sourceId, k));
        }
        if (boundary.isEmpty()) return unknown(row, "WINDOW_NOT_COVERED");
        String windowStart = boundary.get();
        String windowEnd = last;
        LocalDateTime start = LocalDateTime.parse(windowStart, SQL_TIME);
        if (Duration.between(start, LocalDateTime.parse(windowEnd, SQL_TIME)).compareTo(Duration.ofDays(LOOKBACK_DAYS)) > 0)
            return unknown(row, "WINDOW_NOT_COVERED");
        List<Edit> edits = editCache.computeIfAbsent(windowStart + "|" + windowEnd, k -> repository.edits(sourceId, windowStart, windowEnd));
        Set<String> compatible = COMPATIBLE.get(row.changeType());
        Map<String, String> byAdmin = new LinkedHashMap<>();
        Set<String> unnamed = new LinkedHashSet<>();
        String latestEditTime = windowStart;
        for (Edit e : edits) {
            if (!ref.get().names(e) || !compatible.contains(e.commandClass())) continue;
            String name = e.adminName() != null && !e.adminName().isBlank() ? e.adminName() : storedName(sourceId, e.adminRef(), run);
            if (name == null) { unnamed.add(String.valueOf(e.adminRef())); continue; }
            byAdmin.putIfAbsent(e.adminRef(), name);
            if (e.time() != null && e.time().compareTo(latestEditTime) > 0) latestEditTime = e.time();
        }
        unnamed.removeAll(byAdmin.keySet());
        if (byAdmin.isEmpty() && unnamed.isEmpty()) return unknown(row, PolicyChangeActorRepository.NO_ENTRY);
        // A candidate whose administrator cannot be named: neither a match for the others nor an AMBIGUOUS list without it.
        if (!unnamed.isEmpty()) return unknown(row, PolicyChangeActorRepository.ADMIN_NAME_UNAVAILABLE);
        // Two administrators whose names collide (same text, different keyed reference) are still two administrators: the
        // count is the number of references and every name is listed.
        if (byAdmin.size() > 1) return new Link(row.revisionId(), PolicyChangeActorRepository.AMBIGUOUS, null, new ArrayList<>(byAdmin.values()));
        String admin = byAdmin.values().iterator().next();
        final String editTime = latestEditTime;
        boolean outcomeKnown = windowJobs.isEmpty() || windowJobs.stream().anyMatch(j -> j.succeeded() && j.completedTime().compareTo(editTime) >= 0);
        return new Link(row.revisionId(), PolicyChangeActorRepository.MATCHED, null,
                List.of(outcomeKnown ? admin : PolicyChangeActorRepository.pendingOutcomeActor(admin)));
    }

    static List<CommitJob> resolveCommits(List<Commit> entries) {
        if (entries == null || entries.isEmpty()) return List.of();
        List<Commit> sorted = new ArrayList<>(entries);
        sorted.sort(Comparator.comparing(Commit::time).thenComparing(Commit::entryRef, SEQNO_ORDER));
        boolean[] consumed = new boolean[sorted.size()];
        List<CommitJob> out = new ArrayList<>();
        for (int i = 0; i < sorted.size(); i++) {
            if (consumed[i]) continue;
            Commit current = sorted.get(i);
            if ("Submitted".equals(current.resultClass())) {
                int match = -1;
                for (int j = i + 1; j < sorted.size(); j++) {
                    if (consumed[j]) continue;
                    Commit later = sorted.get(j);
                    if ("Submitted".equals(later.resultClass())) {
                        if (current.jobRef() == null && later.jobRef() == null && sameAdmin(current, later)) break;
                        if (current.jobRef() != null && current.jobRef().equals(later.jobRef())) break;
                        continue;
                    }
                    if (("Succeeded".equals(later.resultClass()) || "Failed".equals(later.resultClass()))
                            && sameCommitJob(current, later)) {
                        match = j;
                        break;
                    }
                }
                if (match >= 0) {
                    consumed[match] = true;
                    Commit completion = sorted.get(match);
                    out.add(new CommitJob(current.time(), completion.time(), current.adminRef(), completion.resultClass()));
                } else {
                    out.add(new CommitJob(current.time(), current.time(), current.adminRef(), "Pending"));
                }
            } else if ("Succeeded".equals(current.resultClass())) {
                out.add(new CommitJob(current.time(), current.time(), current.adminRef(), "Succeeded"));
            } else if ("Failed".equals(current.resultClass())) {
                out.add(new CommitJob(current.time(), current.time(), current.adminRef(), "Failed"));
            }
        }
        return out;
    }

    private static boolean sameCommitJob(Commit submitted, Commit completion) {
        if (submitted.jobRef() != null && completion.jobRef() != null) return submitted.jobRef().equals(completion.jobRef());
        return sameAdmin(submitted, completion);
    }

    private static boolean sameAdmin(Commit a, Commit b) {
        return a.adminRef() != null && !a.adminRef().isEmpty() && !"UNKNOWN".equals(a.adminRef()) && a.adminRef().equals(b.adminRef());
    }

    /**
     * The rule a history row names, as the evidence can carry it: the keyed rule reference, and the keyed hashes of the rule's
     * own entry path texts (for an entry stored before the reference could be derived; design section 15).
     */
    private record RuleKeys(String ruleRef, Set<String> pathRefs) {
        /** An entry with a rule reference is compared by it; one without (stored before the fix) by its path hash. */
        boolean names(Edit e) {
            if (e.ruleRefHmac() != null) return ruleRef.equals(e.ruleRefHmac());
            return e.pathHmac() != null && pathRefs.contains(e.pathHmac());
        }
    }

    private Optional<RuleKeys> ruleKeys(Pending row, Map<String, Map<String, RuleIdentity>> identities) {
        if (fingerprint == null) return Optional.empty();
        RuleIdentity identity = identities.getOrDefault(row.policyId(), Map.of()).get(row.ruleKey());
        if (identity == null && "removed".equals(row.changeType())) identity = fromRemovedChanges(row.removedChangesJson());
        if (identity == null) return Optional.empty();
        return PanRuleRef.fromSnapshot(identity.scope(), identity.section(), identity.name())
                .map(parts -> new RuleKeys(PanRuleRef.hmac(fingerprint, parts), pathRefs(parts)));
    }

    /** The keyed path hashes ({@code path_hmac}) the reader would have stored for the rule's own entry path texts. */
    private Set<String> pathRefs(PanRuleRef.Parts parts) {
        Set<String> out = new HashSet<>();
        for (String text : PanRuleRef.entryPaths(parts)) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            out.add(fingerprint.ofContent(PanoramaConfigLogReader.DOMAIN_PATH, bytes, 0, bytes.length));
        }
        return out;
    }

    /** The name stored for a keyed administrator reference on any entry of the source, or null; read once per run. */
    private String storedName(String sourceId, String adminRef, Run run) {
        if (adminRef == null) return null;
        if (run.names == null) {
            Map<String, String> stored = repository.adminNames(sourceId);
            run.names = stored == null ? Map.of() : stored;
        }
        String name = run.names.get(adminRef);
        return name == null || name.isBlank() ? null : name;
    }

    /** A removed rule is gone from the current snapshot; its scope, section and name are the {@code before} values of its diff. */
    static RuleIdentity fromRemovedChanges(String changesJson) {
        if (changesJson == null) return null;
        try {
            Map<String, String> values = new HashMap<>();
            JsonNode changes = JSON.readTree(changesJson);
            if (changes == null || !changes.isArray()) return null;
            for (JsonNode change : changes) {
                String field = change.path("field").asText("");
                if (field.equals("container") || field.equals("section") || field.equals("name")) {
                    JsonNode before = change.path("before");
                    if (before.isTextual()) values.put(field, before.asText());
                }
            }
            return values.size() == 3 ? new RuleIdentity(values.get("container"), values.get("section"), values.get("name")) : null;
        } catch (java.io.IOException unreadable) {
            return null;
        }
    }

    private static Link unknown(Pending row, String reason) {
        return new Link(row.revisionId(), PolicyChangeActorRepository.UNKNOWN, reason, List.of());
    }

    private static String device(Instant instant) { return LocalDateTime.ofInstant(instant, DEVICE_ZONE).format(SQL_TIME); }
}
