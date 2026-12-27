package com.securityexpert.nexus.ui2.worker.policy;

import java.time.*;
import java.util.*;
import com.fasterxml.jackson.databind.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.WorkerActor;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** Parsed domain evidence only; a pending or gapped latest attempt always prevents reuse. */
final class CpDomainReuse {
    record Signal(String uid, long posix, String iso8601, String publishTime) {}
    private static final ObjectMapper JSON = new ObjectMapper();
    private final PolicyCollectionRepository repository;
    private final PolicyCollectionRepository.Request request;
    private java.util.function.Consumer<PolicySnapshot.CollectionFailure> databaseGap = gap -> {};
    CpDomainReuse onDatabaseGap(java.util.function.Consumer<PolicySnapshot.CollectionFailure> callback) { databaseGap = callback; return this; }
    private final Map<String, Domain> domains = new LinkedHashMap<>();
    /** This run's layer settings per container (layer uid to accept|drop); a container without an entry has none. */
    private final Map<String, Map<String, String>> layerEnds = new HashMap<>();
    private final Set<String> layerEndsUnread = new LinkedHashSet<>();
    void layerEnds(String container, Map<String, String> byLayerUid) { layerEnds.put(container, byLayerUid); }
    void layerEndsNotRead(String container) { layerEndsUnread.add(container); }
    /**
     * A stored snapshot takes this run's layer settings, never its own older ones. The store replaces a row only with a
     * strictly newer time, so a changed value moves the time by one microsecond: the age of the evidence stays.
     */
    private PolicySnapshot withCurrentLayerEnds(PolicySnapshot stored) {
        PolicySnapshot current = stored.withLayerEndActions(layerEnds.getOrDefault(stored.metadata().containerId(), Map.of()));
        if (current == stored) return stored;
        String later;
        try { later = Instant.parse(stored.metadata().collectedAt()).plusNanos(1_000).toString(); }
        catch (RuntimeException unparseable) { return current; }
        return new PolicySnapshot(current.metadata().withCollectedAt(later), current.sections(), current.objects(), current.failures());
    }
    /** A snapshot stored before layers were recorded cannot take the settings: read its domain once more. */
    private boolean lacksLayers(String container, PolicySnapshot snapshot) {
        return !layerEnds.getOrDefault(container, Map.of()).isEmpty() && snapshot.metadata().layerEnds().isEmpty()
            && snapshot.sections().stream().anyMatch(s -> "CP access layer".equals(s.source()));
    }
    private record PriorHits(Map<String, PolicySnapshot.HitCounts> byRuleId, Map<String, PolicySnapshot.HitCounts> byUuid) {
        static final PriorHits EMPTY = new PriorHits(Map.of(), Map.of());
    }
    private static final class Domain {
        PolicyCollectionRepository.DomainRun previous, priorRun;
        Signal signal;
        boolean reused, gap, databaseFailed, sameRequest, priorParsed;
        String name;
        int expected = -1;
        /** Why the domain was reused or read; fixed vocabulary, recorded per run for the changed-only trial. */
        String decision = "READ";
        final Map<String, PolicySnapshot> snapshots = new LinkedHashMap<>();
        final Map<String, PolicySnapshot> priorByPolicy = new LinkedHashMap<>();
        final Map<String, PriorHits> priorHits = new HashMap<>();
        /** Packages an earlier attempt of this same job stored completely, taken over and not read again. */
        final Set<String> takenOver = new HashSet<>();
    }
    /** One-policy read: domains whose published session differs from the one their newest domain run saw. */
    private final Set<String> publishedSinceDomainRead = new LinkedHashSet<>();
    private final Map<String, PriorHits> aloneHits = new HashMap<>();
    private final CpChangedOnlyDomains changedOnly;
    private final java.util.function.LongSupplier clock;
    CpDomainReuse(PolicyCollectionRepository repository, PolicyCollectionRepository.Request request) {
        this(repository, request, CpChangedOnlyDomains.configured(), System::currentTimeMillis);
    }
    CpDomainReuse(PolicyCollectionRepository repository, PolicyCollectionRepository.Request request,
            CpChangedOnlyDomains changedOnly, java.util.function.LongSupplier clockMillis) {
        this.repository = repository; this.request = request; this.changedOnly = changedOnly; this.clock = clockMillis;
    }
    /**
     * Changed-only applies to manual and other automatic CHANGED_ONLY requests as before; a scheduled run (00/06/12/18
     * refresh) uses it only for the domains in the changed-only setting and reads every other domain fully.
     */
    boolean changedOnly(String container) {
        return request.mode() == PolicyCollectionRepository.Mode.CHANGED_ONLY && (!request.scheduled() || changedOnly.includes(container));
    }
    void begin(String container) { begin(container, null); }
    /** The domain name is kept in memory only, for the optional change reader (C-1 needs it as the -d argument). */
    void begin(String container, String domainName) {
        // A one-policy read keeps no domain state: nothing is reused, checkpointed or written for the domain.
        if (request.onePolicy()) return;
        Domain domain = new Domain();
        domain.name = domainName;
        // Read before recording the current pending attempt, including empty complete domains.
        var current = repository.domainForRequest(request, container);
        domain.sameRequest = current.isPresent();
        domain.previous = current.orElseGet(() -> repository.previousDomain(request.sourceId(), container).orElse(null));
        domain.priorRun = domain.previous;
        domains.put(container, domain);
        if (!domain.sameRequest) save(container, domain, "COLLECTING", false);
    }
    static Signal signal(JsonNode root) {
        try {
            var uid = root.path("uid");
            var time = root.path("publish-time");
            var posix = time.path("posix");
            var iso = time.path("iso-8601");
            if (!uid.isTextual() || uid.textValue().isBlank() || !posix.isIntegralNumber()
                    || !posix.canConvertToLong() || posix.longValue() <= 0 || !iso.isTextual()) return null;
            // CP ISO dates may use an offset without a colon and minute precision.
            OffsetDateTime.parse(iso.textValue().replaceFirst("([+-][0-9]{2})([0-9]{2})$", "$1:$2"));
            return new Signal(uid.textValue(), posix.longValue(), iso.textValue(), Instant.ofEpochMilli(posix.longValue()).toString());
        } catch (RuntimeException invalid) { return null; }
    }
    List<PolicySnapshot> decide(String container, JsonNode root) {
        if (request.onePolicy()) {
            notePublication(container, root == null ? null : signal(root));
            return null;
        }
        Domain domain = domains.get(container);
        domain.signal = root == null ? null : signal(root);
        boolean recollect = false;
        // Finished (snapshots stored) and partial (COLLECTING, "[]") resumed domains alike: a changed signal means a re-read.
        if (domain.sameRequest && domain.previous != null && domain.previous.signalJson() != null) {
            Signal previous;
            try { previous = JSON.readValue(domain.previous.signalJson(), Signal.class); }
            catch (java.io.IOException | RuntimeException invalid) { previous = null; }
            // Deploy-freeze Phase 1: the domain published a change (or its version is unprovable) between a drain yield and
            // this resume. Its checkpointed evidence belongs to the old version, so it is discarded -- the domain row is
            // rewritten below as COLLECTING with the current signal and no snapshots, and package checkpoints are keyed by
            // the old signal so resumedPackage never returns them (saveUnit overwrites them) -- and the domain is read
            // again in full, instead of failing the whole run with CHECKPOINT_SOURCE_VERSION_NOT_EVALUABLE.
            if (previous == null || domain.signal == null || !domain.signal.equals(previous)) {
                recollect = true;
                domain.sameRequest = false;
                domain.previous = null;
            }
        }
        boolean changedOnly = changedOnly(container);
        domain.decision = domain.sameRequest ? "RESUMED" : request.mode() == PolicyCollectionRepository.Mode.FULL ? "READ_FULL_MODE"
            : !changedOnly ? "READ_NOT_IN_CHANGED_ONLY_SET" : domain.databaseFailed ? "READ_DATABASE_GAP"
            : domain.signal == null ? "READ_NO_SIGNAL"
            : domain.previous == null || !domain.previous.complete() || domain.previous.signalJson() == null ? "READ_NO_COMPLETE_PREVIOUS"
            : "READ_SIGNAL_CHANGED";
        if (!domain.databaseFailed && (changedOnly || domain.sameRequest) && domain.signal != null
                && domain.previous != null && (domain.previous.complete() || domain.sameRequest) && domain.previous.signalJson() != null) {
            try {
                Signal previous = JSON.readValue(domain.previous.signalJson(), Signal.class);
                List<PolicySnapshot> snapshots = JSON.readValue(domain.previous.snapshotsJson(),
                    JSON.getTypeFactory().constructCollectionType(List.class, PolicySnapshot.class));
                boolean identity = snapshots.stream().allMatch(snapshot -> snapshot.metadata().sourceId().equals(request.sourceId())
                    && snapshot.metadata().containerId().equals(container));
                if (identity && domain.signal.equals(previous)
                        && (domain.sameRequest || snapshots.stream().noneMatch(s -> lacksLayers(container, s)))) {
                    snapshots.stream().filter(CpDomainReuse::ruleComplete)
                        .filter(snapshot -> !domain.sameRequest || !PolicyCollectionJobExecutor.heldByDropGuard(repository, snapshot))
                        .forEach(snapshot -> domain.snapshots.put(snapshot.metadata().id(), snapshot));
                    domain.reused = domain.previous.complete() && domain.snapshots.size() == snapshots.size();
                    if (!domain.reused && !domain.sameRequest) domain.decision = "READ_PREVIOUS_NOT_REUSABLE";
                    // A scheduled run never republishes evidence (and its hit counts) older than the configured age.
                    if (domain.reused && request.scheduled() && !domain.sameRequest && !fresh(snapshots)) {
                        domain.reused = false; domain.decision = "READ_EVIDENCE_TOO_OLD";
                    }
                } else if (!domain.sameRequest) domain.decision = identity && !domain.signal.equals(previous)
                    ? "READ_SIGNAL_CHANGED" : "READ_PREVIOUS_NOT_REUSABLE";
            } catch (java.io.IOException | RuntimeException invalid) {
                /* Unproven stored evidence requires a full collection. */
                if (!domain.sameRequest) domain.decision = "READ_PREVIOUS_NOT_REUSABLE";
            }
            // Only a resumed request may keep partial previous evidence (e.g. a complete run with UNKNOWN parts).
            if (!domain.reused && !domain.sameRequest) domain.snapshots.clear();
        }
        if (recollect) domain.decision = "RESUMED_SIGNAL_CHANGED_RECOLLECT";
        if (domain.reused) domain.decision = "REUSED";
        domain.snapshots.replaceAll((id, stored) -> withCurrentLayerEnds(stored));
        if (domain.reused) {
            save(container, domain, "REUSED", true);
            PolicyCollectionTrace.packages(domain.snapshots.size());
            domain.snapshots.values().forEach(s -> PolicyCollectionTrace.done(s.metadata().id()));
            return List.copyOf(domain.snapshots.values());
        }
        save(container, domain, "COLLECTING", false);
        return null;
    }
    /** Proven only by two readable, different signals; anything else stays unproven and the rule-drop guard holds. */
    private void notePublication(String container, Signal current) {
        if (current == null) return;
        try {
            var last = repository.lastDomainSignal(request.sourceId(), container);
            if (last != null && last.isPresent() && !current.equals(JSON.readValue(last.get(), Signal.class)))
                publishedSinceDomainRead.add(container);
        } catch (java.io.IOException unreadable) {
            /* Unreadable earlier signal: no proof of a publication. */
        }
    }
    /** Every reused snapshot was read within the max age; an unparseable time is not fresh. A domain without packages has nothing to age. */
    private boolean fresh(List<PolicySnapshot> snapshots) {
        long cutoff = clock.getAsLong() - changedOnly.maxAge().toMillis();
        for (PolicySnapshot snapshot : snapshots) {
            try { if (Instant.parse(snapshot.metadata().collectedAt()).toEpochMilli() < cutoff) return false; }
            catch (RuntimeException invalid) { return false; }
        }
        return true;
    }
    PolicySnapshot resumedPackage(String container, String policy) {
        Domain domain = domains.get(container);
        if (domain == null || !domain.sameRequest || domain.databaseFailed) return null;
        PolicySnapshot stored = domain.snapshots.get(policy);
        if (stored != null) { domain.takenOver.add(policy); return stored; }
        if (domain.signal == null) return null;
        try {
            var checkpoint = repository.resumedUnit(request, policy, JSON.writeValueAsString(domain.signal));
            if (checkpoint.isEmpty()) return null;
            stored = JSON.readValue(checkpoint.get(), PolicySnapshot.class);
            if (!stored.metadata().sourceId().equals(request.sourceId()) || !stored.metadata().containerId().equals(container)
                    || !stored.metadata().id().equals(policy) || !ruleComplete(stored))
                throw PolicyCollectionTrace.failure("CHECKPOINT_IDENTITY_MISMATCH");
            if (PolicyCollectionJobExecutor.heldByDropGuard(repository, stored)) return null;
            stored = withCurrentLayerEnds(stored);
            domain.snapshots.put(policy, stored);
            domain.takenOver.add(policy);
            return stored;
        } catch (java.io.IOException invalid) { throw PolicyCollectionTrace.failure("CHECKPOINT_SOURCE_VERSION_NOT_EVALUABLE"); }
    }
    /**
     * Daytime Mode.CHANGED_ONLY runs skip show-hits true (gate 1), so an existing access rule carries forward its last
     * collected HitCounts with its original collectedAt timestamp unchanged; newly added rules stay null until Mode.FULL.
     */
    PolicySnapshot retainPreviousHitCounts(PolicySnapshot built) {
        if (built == null) return null;
        // Every freshly mapped snapshot passes here, so this is also where it takes the run's layer settings.
        PolicySnapshot snapshot = built.withLayerEndActions(layerEnds.getOrDefault(built.metadata().containerId(), Map.of()));
        if (request.mode() == PolicyCollectionRepository.Mode.FULL) return snapshot;
        boolean needsCarry = snapshot.sections().stream()
            .filter(s -> !"CP NAT rulebase".equals(s.source()))
            .flatMap(s -> s.rules().stream())
            .anyMatch(r -> r.hitCounts() == null);
        if (!needsCarry) return snapshot;
        PriorHits prior = priorHitsFor(snapshot.metadata().containerId(), snapshot.metadata().id());
        if (prior.byRuleId().isEmpty() && prior.byUuid().isEmpty()) return snapshot;
        Map<String, Integer> uuidOccurrences = new HashMap<>();
        for (var section : snapshot.sections()) {
            if ("CP NAT rulebase".equals(section.source())) continue;
            for (var rule : section.rules()) {
                if (rule.uuid() != null && !rule.uuid().isEmpty())
                    uuidOccurrences.merge(rule.uuid(), 1, Integer::sum);
            }
        }
        boolean changed = false;
        List<PolicySnapshot.Section> updated = new ArrayList<>(snapshot.sections().size());
        for (var section : snapshot.sections()) {
            if ("CP NAT rulebase".equals(section.source())) {
                updated.add(section);
                continue;
            }
            boolean sectionChanged = false;
            List<PolicySnapshot.Rule> rules = new ArrayList<>(section.rules().size());
            for (var rule : section.rules()) {
                if (rule.hitCounts() != null) {
                    rules.add(rule);
                    continue;
                }
                PolicySnapshot.HitCounts counts = prior.byRuleId().get(rule.id());
                if (counts == null && rule.uuid() != null && !rule.uuid().isEmpty()
                        && uuidOccurrences.getOrDefault(rule.uuid(), 0) == 1) {
                    counts = prior.byUuid().get(rule.uuid());
                }
                if (counts != null && counts.collectedAt() != null) {
                    rules.add(rule.withHitCounts(counts));
                    sectionChanged = true;
                } else {
                    rules.add(rule);
                }
            }
            if (sectionChanged) {
                updated.add(new PolicySnapshot.Section(section.id(), section.name(), section.source(), section.parentRuleId(), rules));
                changed = true;
            } else {
                updated.add(section);
            }
        }
        return changed ? new PolicySnapshot(snapshot.metadata(), updated, snapshot.objects(), snapshot.failures()) : snapshot;
    }
    private PriorHits priorHitsFor(String container, String policyId) {
        Domain domain = domains.get(container);
        if (domain != null && domain.priorHits.containsKey(policyId)) return domain.priorHits.get(policyId);
        // Read once, before this run's own checkpoints replace the stored snapshot.
        if (request.onePolicy() && aloneHits.containsKey(policyId)) return aloneHits.get(policyId);
        PolicySnapshot previous = null;
        if (domain != null) {
            if (!domain.priorParsed) {
                domain.priorParsed = true;
                if (domain.priorRun != null && domain.priorRun.snapshotsJson() != null) {
                    try {
                        List<PolicySnapshot> list = JSON.readValue(domain.priorRun.snapshotsJson(),
                            JSON.getTypeFactory().constructCollectionType(List.class, PolicySnapshot.class));
                        for (PolicySnapshot item : list) {
                            if (matchesIdentity(item, container, item == null || item.metadata() == null ? null : item.metadata().id()))
                                domain.priorByPolicy.put(item.metadata().id(), item);
                        }
                    } catch (java.io.IOException | RuntimeException ignored) {
                        /* Unreadable prior domain run falls back to stored policy_snapshot or missing counters. */
                    }
                }
            }
            previous = domain.priorByPolicy.get(policyId);
        }
        PriorHits built;
        if (previous == null) built = extractPriorHits(storedPrevious(container, policyId));
        else {
            built = extractPriorHits(previous);
            // A later read of this policy alone may have counted hits the domain run never saw.
            if (repository.readAloneWithHits(request.sourceId(), policyId))
                built = newest(built, extractPriorHits(storedPrevious(container, policyId)));
        }
        if (domain != null) domain.priorHits.put(policyId, built);
        else if (request.onePolicy()) aloneHits.put(policyId, built);
        return built;
    }
    private PolicySnapshot storedPrevious(String container, String policyId) {
        try {
            var stored = Objects.requireNonNullElse(repository.storedSnapshot(policyId), Optional.<String>empty());
            if (stored.isPresent()) {
                PolicySnapshot candidate = JSON.readValue(stored.get(), PolicySnapshot.class);
                if (matchesIdentity(candidate, container, policyId)) return candidate;
            }
        } catch (java.io.IOException | RuntimeException ignored) {
            /* Fail closed: never invent or fail collection on unreadable prior snapshot JSON. */
        }
        return null;
    }
    /** Per rule, the counts that were collected later. */
    private static PriorHits newest(PriorHits first, PriorHits second) {
        return new PriorHits(newest(first.byRuleId(), second.byRuleId()), newest(first.byUuid(), second.byUuid()));
    }
    private static Map<String, PolicySnapshot.HitCounts> newest(Map<String, PolicySnapshot.HitCounts> first,
            Map<String, PolicySnapshot.HitCounts> second) {
        var merged = new HashMap<>(first);
        second.forEach((key, counts) -> merged.merge(key, counts, (a, b) -> later(b, a) ? b : a));
        return merged;
    }
    private static boolean later(PolicySnapshot.HitCounts counts, PolicySnapshot.HitCounts than) {
        try { return Instant.parse(counts.collectedAt()).isAfter(Instant.parse(than.collectedAt())); }
        catch (RuntimeException unparseable) { return false; }
    }
    private boolean matchesIdentity(PolicySnapshot candidate, String container, String policyId) {
        return candidate != null && candidate.metadata() != null && policyId != null
            && request.sourceId().equals(candidate.metadata().sourceId())
            && container.equals(candidate.metadata().containerId())
            && policyId.equals(candidate.metadata().id());
    }
    private static PriorHits extractPriorHits(PolicySnapshot previous) {
        if (previous == null) return PriorHits.EMPTY;
        Map<String, PolicySnapshot.HitCounts> byId = new HashMap<>();
        Set<String> seenIds = new HashSet<>(), ambiguousIds = new HashSet<>();
        Map<String, PolicySnapshot.HitCounts> byUuid = new HashMap<>();
        Set<String> seenUuids = new HashSet<>(), ambiguousUuids = new HashSet<>();
        for (var section : previous.sections()) {
            if ("CP NAT rulebase".equals(section.source())) continue;
            for (var rule : section.rules()) {
                var counts = rule.hitCounts();
                var valid = counts != null && counts.collectedAt() != null ? counts : null;
                if (rule.id() != null && !rule.id().isEmpty()) {
                    if (!seenIds.add(rule.id())) {
                        if (!Objects.equals(byId.get(rule.id()), valid)) ambiguousIds.add(rule.id());
                    } else if (valid != null) byId.put(rule.id(), valid);
                }
                if (rule.uuid() != null && !rule.uuid().isEmpty()) {
                    if (!seenUuids.add(rule.uuid())) {
                        if (!Objects.equals(byUuid.get(rule.uuid()), valid)) ambiguousUuids.add(rule.uuid());
                    } else if (valid != null) byUuid.put(rule.uuid(), valid);
                }
            }
        }
        ambiguousIds.forEach(byId::remove);
        ambiguousUuids.forEach(byUuid::remove);
        return byId.isEmpty() && byUuid.isEmpty() ? PriorHits.EMPTY : new PriorHits(Map.copyOf(byId), Map.copyOf(byUuid));
    }
    private void checkpoint(PolicySnapshot snapshot, Domain domain) {
        if (request.jobId().isEmpty() || domain.databaseFailed || domain.signal == null || !ruleComplete(snapshot)) return;
        try {
            if (!repository.saveUnit(request, snapshot.metadata().id(), JSON.writeValueAsString(domain.signal), JSON.writeValueAsString(snapshot)))
                throw PolicyCollectionTrace.failure("LEASE_LOST");
        } catch (com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure unavailable) {
            domain.databaseFailed = true; domain.gap = true;
            databaseGap.accept(new PolicySnapshot.CollectionFailure(snapshot.metadata().containerId(), "POLICY_DB_UNIT_WRITE_FAILED"));
        } catch (java.io.IOException invalid) { throw PolicyCollectionTrace.failure("INVALID_OR_INCOMPLETE_RESPONSE"); }
    }
    void snapshot(PolicySnapshot snapshot) {
        Domain domain = domains.get(snapshot.metadata().containerId());
        if (domain == null || domain.reused) return;
        checkpoint(snapshot, domain);
        domain.snapshots.put(snapshot.metadata().id(), snapshot);
        update(snapshot.metadata().containerId(), domain);
    }
    void planned(String container, int packages) {
        Domain domain = domains.get(container);
        if (domain == null) return;
        domain.expected = packages; update(container, domain);
    }
    // Only proven non-rule gaps are advisory. Unknown reasons remain fail-closed.
    private static boolean ruleComplete(PolicySnapshot snapshot) {
        return snapshot.failures().stream().allMatch(f -> Set.of(
            "POLICY_HITS_UNAVAILABLE", "POLICY_DB_INVENTORY_WRITE_FAILED").contains(f.reason()));
    }
    /**
     * Complete for what can be read: explicit UNKNOWN parts (fixed reason list) do not make a domain run incomplete,
     * but such snapshots are never reused or resumed, so the UNKNOWN part is re-read on the next run.
     */
    static boolean completeWithUnknownParts(PolicySnapshot snapshot) {
        return snapshot.failures().stream().allMatch(f -> PolicySnapshot.unknownPart(f) || Set.of(
            "POLICY_HITS_UNAVAILABLE", "POLICY_DB_INVENTORY_WRITE_FAILED").contains(f.reason()));
    }
    private void update(String container, Domain domain) {
        // Publish each terminal domain before inventory collection or a later drain can stop the run.
        boolean terminal = domain.expected >= 0 && domain.snapshots.size() == domain.expected
            && domain.snapshots.values().stream().flatMap(s -> s.failures().stream())
                .noneMatch(f -> f.reason().equals("COLLECTION_PENDING"));
        boolean complete = terminal && !domain.gap
            && domain.snapshots.values().stream().allMatch(CpDomainReuse::completeWithUnknownParts);
        save(container, domain, terminal ? "COLLECTED" : "COLLECTING", complete);
    }
    void gap(String container) {
        if (domains.containsKey(container)) { Domain domain = domains.get(container); domain.gap = true; save(container, domain, "COLLECTED", false); }
    }
    void finish() {
        domains.forEach((container, domain) -> {
            save(container, domain, domain.reused ? "REUSED" : "COLLECTED", !domain.gap
                && (domain.reused || domain.expected >= 0 && domain.snapshots.size() == domain.expected)
                && domain.snapshots.values().stream().allMatch(CpDomainReuse::completeWithUnknownParts));
        });
    }
    /**
     * Per-domain decision for the run record; the collectors call this on every exit, including a stopped run. A resumed
     * domain counts the packages it took over as reused, so the record shows that the job continued.
     */
    void record() {
        domains.forEach((container, domain) -> {
            int reused = domain.reused ? domain.snapshots.size() : domain.takenOver.size();
            PolicyCollectionTrace.domainDecision(container, domain.decision, reused,
                domain.reused ? 0 : Math.max(domain.expected - reused, 0));
        });
    }
    /**
     * Hands one observation per domain to the completeness coordinator: the published-session marker, the collector's own
     * earlier marker (only for a fresh request, never for a resumed one that compares against itself), and whether the run
     * was complete. Observation never changes what is collected, stored or reused.
     */
    void observe(PolicyObservations sink) {
        layerEndsUnread.forEach(sink::layerSettingsNotRead);
        publishedSinceDomainRead.forEach(sink::publishedSinceDomainRead);
        domains.forEach((container, domain) -> {
            boolean complete = !domain.gap && (domain.reused || domain.expected >= 0 && domain.snapshots.size() == domain.expected)
                && domain.snapshots.values().stream().allMatch(CpDomainReuse::completeWithUnknownParts);
            int rules = domain.snapshots.values().stream().flatMap(s -> s.sections().stream()).mapToInt(s -> s.rules().size()).sum();
            String previous = null;
            if (!domain.sameRequest && domain.previous != null && domain.previous.signalJson() != null) {
                try { previous = marker(JSON.readValue(domain.previous.signalJson(), Signal.class)); }
                catch (java.io.IOException | RuntimeException unreadable) { previous = null; }
            }
            sink.add(new PolicyObservations.Cp(container, domain.name, marker(domain.signal), previous, domain.reused, complete, rules));
        });
    }
    /** The opaque revision marker of a published session: its uid and publish time, as the vendor printed them. */
    static String marker(Signal signal) {
        if (signal == null) return null;
        try {
            var node = JSON.createObjectNode();
            node.put("uid", signal.uid()); node.put("publish_time", signal.iso8601()); node.put("posix", signal.posix());
            return JSON.writeValueAsString(node);
        } catch (com.fasterxml.jackson.core.JsonProcessingException impossible) { return null; }
    }
    private void save(String container, Domain domain, String status, boolean complete) {
        // Direct offline collector tests have no ledger job. Production requests always carry a lease.
        if (request.jobId().isEmpty() || domain.databaseFailed) return;
        try {
            int rules = domain.snapshots.values().stream().flatMap(s -> s.sections().stream()).mapToInt(s -> s.rules().size()).sum();
            String hits = domain.snapshots.values().stream().flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream())
                .map(PolicySnapshot.Rule::hitCounts).filter(Objects::nonNull).map(PolicySnapshot.HitCounts::collectedAt)
                .filter(Objects::nonNull).min(String::compareTo).orElse(null);
            if (!repository.saveDomain(request, container, status, complete,
                    domain.signal != null ? JSON.writeValueAsString(domain.signal) : null,
                    JSON.writeValueAsString(status.equals("COLLECTING") || domain.reused && !complete ? List.of() : domain.snapshots.values()), rules, hits, WorkerActor.RESERVED_ACTOR_FINGERPRINT))
                throw PolicyCollectionTrace.failure("LEASE_LOST");
        } catch (com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure unavailable) {
            domain.databaseFailed = true; domain.gap = true;
            databaseGap.accept(new PolicySnapshot.CollectionFailure(container, "POLICY_DB_DOMAIN_WRITE_FAILED"));
        } catch (com.fasterxml.jackson.core.JsonProcessingException invalid) {
            throw PolicyCollectionTrace.failure("INVALID_OR_INCOMPLETE_RESPONSE");
        }
    }
}
