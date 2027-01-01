package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleCleanupRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleCleanupRepository.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Entry;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Kind;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Period;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;

/** "Rule cleanup": disabled, deleted and enabled-again rules of a period. Read-only, stored evidence only. */
@Service
public final class PolicyRuleCleanupService {
    static final int PAGE = 100;
    /** Names of one cell the screen gets; the rest is a count. The Excel file holds them all. */
    static final int NAMES = 10;
    /** A read this old at the end of a period that ends now counts as "not read since". */
    private static final Duration STALE = Duration.ofHours(24);

    /** @throws NoSuchElementException from {@link #load} when a chosen policy is not stored */
    record Policy(PolicyInfo info, PolicySnapshot.Metadata metadata, Integer rulesAtStart, List<Entry> entries, String reason) {
        String name() { return metadata.name() == null ? "UNKNOWN" : metadata.name(); }
        long count(Kind kind) { return entries.stream().filter(e -> e.kind() == kind).count(); }
        long inShare(Kind kind) { return entries.stream().filter(e -> e.kind() == kind && e.inShare()).count(); }
    }
    record Report(Period period, List<Policy> policies) {}
    /** A listed rule with what is shown about it. */
    record Detail(Policy policy, Entry entry, Integer number, String name, String section, String comment, String by,
                  Instant previousReadAt, Instant disabledSince, Cell source, Cell destination, Cell service) {}
    record Cell(List<String> names, boolean negated) {
        static final Cell EMPTY = new Cell(List.of(), false);
    }

    private final PolicyRuleCleanupRepository repository;
    private final PolicySnapshotRepository snapshots;
    private final PolicyChangesService changes;
    private final ObjectMapper mapper;

    public PolicyRuleCleanupService(TransactionBoundary transactions, PolicyChangesService changes, ObjectMapper mapper) {
        this.repository = new PolicyRuleCleanupRepository(transactions);
        this.snapshots = new PolicySnapshotRepository(transactions);
        this.changes = changes;
        this.mapper = mapper;
    }

    /**
     * @param ids the chosen policies, empty for all
     * @param now the time of the request, given by the caller: this package does not read the clock
     */
    Report load(Period period, List<String> ids, Instant now) {
        var infos = repository.policies(ids);
        if (!ids.isEmpty() && infos.size() < new HashSet<>(ids).size()) throw new NoSuchElementException("unknown policy");
        var today = new HashMap<String, Integer>();
        for (var entry : snapshots.catalogEntries()) {
            if (entry.counts() != null) today.put(String.valueOf(read(entry.metadataJson()).id()), entry.counts().access());
        }
        var events = new HashMap<String, List<Event>>();
        for (Event event : repository.events(period.from(), ids)) events.computeIfAbsent(event.policyId(), k -> new ArrayList<>()).add(event);
        Instant end = period.to().isBefore(now.minus(STALE)) ? period.to() : now.minus(STALE);
        var out = new ArrayList<Policy>();
        for (PolicyInfo info : infos) {
            var metadata = read(info.metadata());
            var security = events.getOrDefault(info.policyId(), List.of()).stream().filter(e -> PolicyRuleCleanup.security(metadata, e)).toList();
            boolean startsLater = info.historyFrom() == null || info.historyFrom().isAfter(period.from());
            Integer atStart = startsLater || info.incomplete() ? null : PolicyRuleCleanup.rulesAtStart(today.get(info.policyId()), security);
            String reason = startsLater ? "HISTORY_STARTS_LATER" : info.incomplete() ? "INCOMPLETE_READ"
                : info.lastReadAt().isBefore(end) ? "NOT_READ_SINCE" : atStart == null ? "COUNT_NOT_KNOWN" : null;
            out.add(new Policy(info, metadata, atStart, PolicyRuleCleanup.classify(security, period), reason));
        }
        out.sort(Comparator.comparing((Policy p) -> p.name().toLowerCase(Locale.ROOT)).thenComparing(p -> p.info().policyId()));
        return new Report(period, out);
    }

    Map<String, Object> summary(Report report) {
        long disabled = 0, deleted = 0, again = 0, knownDisabled = 0, knownDeleted = 0, atStart = 0;
        int withChanges = 0, notKnown = 0;
        var different = new HashSet<String>();
        var rows = new ArrayList<Map<String, Object>>();
        for (Policy policy : report.policies()) {
            long d = policy.count(Kind.DISABLED), x = policy.count(Kind.DELETED), a = policy.count(Kind.ENABLED_AGAIN);
            disabled += d; deleted += x; again += a;
            if (d + x + a > 0) withChanges++;
            if (policy.rulesAtStart() == null) notKnown++;
            else {
                atStart += policy.rulesAtStart();
                knownDisabled += policy.inShare(Kind.DISABLED);
                knownDeleted += policy.inShare(Kind.DELETED);
            }
            policy.entries().stream().filter(e -> e.kind() != Kind.ENABLED_AGAIN).forEach(e -> different.add(e.event().ruleKey()));
            var row = new LinkedHashMap<String, Object>();
            row.put("policyId", policy.info().policyId());
            row.put("name", policy.name());
            row.put("vendor", policy.metadata().vendor());
            row.put("containerName", policy.metadata().containerName());
            row.put("disabled", d); row.put("deleted", x); row.put("enabledAgain", a);
            row.put("rulesAtStart", policy.rulesAtStart());
            putShares(row, policy.inShare(Kind.DISABLED), policy.inShare(Kind.DELETED), policy.rulesAtStart());
            row.put("lastReadAt", text(policy.info().lastReadAt()));
            row.put("reason", policy.reason());
            row.put("historyFrom", text(policy.info().historyFrom()));
            rows.add(row);
        }
        Integer total = notKnown == report.policies().size() ? null : Math.toIntExact(atStart);
        var totals = new LinkedHashMap<String, Object>();
        totals.put("disabled", disabled); totals.put("deleted", deleted); totals.put("enabledAgain", again);
        totals.put("rulesAtStart", total);
        putShares(totals, knownDisabled, knownDeleted, total);
        totals.put("differentRules", different.size());
        totals.put("policies", report.policies().size());
        totals.put("policiesWithChanges", withChanges);
        totals.put("policiesNotKnown", notKnown);
        var body = new LinkedHashMap<String, Object>();
        body.put("cleanupView", "policies");
        body.put("from", report.period().from().toString());
        body.put("to", report.period().to().toString());
        body.put("totals", totals);
        body.put("policies", rows);
        return body;
    }

    private static void putShares(Map<String, Object> out, long disabled, long deleted, Integer total) {
        out.put("share", PolicyRuleCleanup.share(disabled + deleted, total));
        out.put("disabledShare", PolicyRuleCleanup.share(disabled, total));
        out.put("deletedShare", PolicyRuleCleanup.share(deleted, total));
    }

    /** The listed rules of one kind (null = all) in the stable order: policy, newest first, rule number. */
    static List<Map.Entry<Policy, Entry>> listed(Report report, Kind kind) {
        var out = new ArrayList<Map.Entry<Policy, Entry>>();
        for (Policy policy : report.policies()) out.addAll(listed(policy, kind));
        return out;
    }

    static List<Map.Entry<Policy, Entry>> listed(Policy policy, Kind kind) {
        return policy.entries().stream().filter(e -> kind == null || e.kind() == kind)
            .sorted(Comparator.comparing((Entry e) -> e.event().time()).reversed()
                .thenComparing(e -> e.event().number(), Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparing(e -> e.event().ruleKey()))
            .map(e -> Map.entry(policy, e)).toList();
    }

    Map<String, Object> rules(Report report, Kind kind, int page) {
        var all = listed(report, kind);
        int start = (int) Math.min((long) page * PAGE, all.size());
        var counts = new LinkedHashMap<String, Object>();
        for (Kind each : Kind.values()) counts.put(each.name(), report.policies().stream().mapToLong(p -> p.count(each)).sum());
        var body = new LinkedHashMap<String, Object>();
        body.put("cleanupView", "rules");
        body.put("from", report.period().from().toString());
        body.put("to", report.period().to().toString());
        body.put("total", all.size());
        body.put("counts", counts);
        body.put("page", page);
        body.put("pageSize", PAGE);
        body.put("rows", details(all.subList(start, Math.min(start + PAGE, all.size()))).stream().map(PolicyRuleCleanupService::row).toList());
        return body;
    }

    /** What is shown about these rules, with a fixed number of statements however many they are. */
    List<Detail> details(List<Map.Entry<Policy, Entry>> listed) {
        var deleted = new ArrayList<Long>();
        var present = new ArrayList<RuleRef>();
        var sinceWanted = new ArrayList<RuleRef>();
        var observed = new ArrayList<Event>();
        var actorless = new ArrayList<PolicyChangeRepository.Row>();
        for (var item : listed) {
            Entry entry = item.getValue();
            Event event = entry.event();
            var ref = new RuleRef(event.policyId(), event.ruleKey(), event.revision());
            if (entry.kind() == Kind.DELETED) {
                deleted.add(event.revision());
                if (entry.disabledBefore() && entry.disabledSince() == null) sinceWanted.add(ref);
            } else present.add(ref);
            if (event.observed()) observed.add(event);
            actorless.add(new PolicyChangeRepository.Row(event.revision(), event.policyId(), event.ruleId(), event.ruleKey(),
                event.changeType(), event.time().toString(), event.observed(), event.actor(), "[]", item.getKey().info().metadata(), null, null,
                false, event.collectedAt().toString(), false, null, 0));
        }
        var removed = repository.changes(deleted);
        var current = repository.currentRules(present);
        var gone = repository.removedAfter(present.stream().filter(r -> !current.containsKey(PolicyRuleCleanupRepository.ruleKey(r.policyId(), r.ruleKey()))).toList());
        var since = repository.disabledSince(sinceWanted);
        var previous = repository.previousReads(observed);
        var actors = new HashMap<Long, String>();
        changes.enrich(actorless).forEach(r -> actors.put(r.revision(), r.actor()));
        var out = new ArrayList<Detail>(listed.size());
        for (var item : listed) {
            Entry entry = item.getValue();
            Event event = entry.event();
            String key = PolicyRuleCleanupRepository.ruleKey(event.policyId(), event.ruleKey());
            CurrentRule rule = entry.kind() == Kind.DELETED ? before(removed.get(event.revision()))
                : current.containsKey(key) ? current.get(key) : before(gone.containsKey(key) ? gone.get(key).changes() : null);
            String by = actors.get(event.revision());
            out.add(new Detail(item.getKey(), entry, rule.number() != null ? rule.number() : event.number(), rule.name(),
                rule.section() != null ? rule.section() : event.section(), rule.comment(),
                by == null || by.isBlank() ? PolicyChangesService.UNKNOWN_ACTOR : by,
                event.observed() ? previous.get(PolicyRuleCleanupRepository.readKey(event.policyId(), event.collectedAt())) : null,
                entry.disabledSince() != null ? entry.disabledSince() : since.get(key),
                new Cell(rule.source(), rule.sourceNegated()), new Cell(rule.destination(), rule.destinationNegated()),
                new Cell(rule.service(), rule.serviceNegated())));
        }
        return out;
    }

    /** The "before" values of a removed row; empty when there is none. */
    private CurrentRule before(String changesJson) {
        var values = new HashMap<String, Object>();
        if (changesJson != null) {
            try {
                for (var change : mapper.readValue(changesJson, new TypeReference<List<Map<String, Object>>>() {}))
                    values.put(String.valueOf(change.get("field")), change.get("before"));
            } catch (IOException invalid) { throw new IllegalStateException("Stored policy history is invalid"); }
        }
        Cell source = cell(values.get("source")), destination = cell(values.get("destination")), service = cell(values.get("service"));
        return new CurrentRule(values.get("number") instanceof Number n ? n.intValue() : null, string(values.get("name")),
            string(values.get("section")), string(values.get("comment")), source.names(), source.negated(),
            destination.names(), destination.negated(), service.names(), service.negated());
    }

    private static Cell cell(Object value) {
        if (!(value instanceof Map<?, ?> map) || !(map.get("refs") instanceof List<?> refs)) return Cell.EMPTY;
        return new Cell(refs.stream().map(r -> r instanceof Map<?, ?> ref ? String.valueOf(ref.get("name")) : "Unresolved object").toList(),
            Boolean.TRUE.equals(map.get("negated")));
    }

    static Map<String, Object> row(Detail detail) {
        Entry entry = detail.entry();
        Event event = entry.event();
        var out = new LinkedHashMap<String, Object>();
        out.put("policyId", event.policyId());
        out.put("policyName", detail.policy().name());
        out.put("ruleId", event.ruleId());
        out.put("uid", event.ruleKey().startsWith("uuid:") ? event.ruleKey().substring(5) : "");
        out.put("number", detail.number());
        out.put("name", detail.name() == null ? "UNKNOWN" : detail.name());
        out.put("section", detail.section() == null ? "" : detail.section());
        out.put("kind", entry.kind().name());
        out.put("at", event.time().toString());
        out.put("atSource", event.observed() ? "READ" : "CHANGE");
        out.put("previousReadAt", text(detail.previousReadAt()));
        out.put("by", detail.by());
        out.put("comment", detail.comment() == null ? "" : detail.comment());
        out.put("source", cut(detail.source()));
        out.put("destination", cut(detail.destination()));
        out.put("service", cut(detail.service()));
        out.put("disabledBefore", entry.disabledBefore());
        out.put("disabledSince", entry.kind() == Kind.DELETED ? text(detail.disabledSince()) : null);
        out.put("createdInPeriod", entry.createdInPeriod());
        return out;
    }

    private static Map<String, Object> cut(Cell cell) {
        var out = new LinkedHashMap<String, Object>();
        out.put("names", cell.names().stream().limit(NAMES).toList());
        out.put("more", Math.max(0, cell.names().size() - NAMES));
        out.put("negated", cell.negated());
        return out;
    }

    private PolicySnapshot.Metadata read(String json) {
        try { return mapper.readValue(json, PolicySnapshot.Metadata.class); }
        catch (IOException invalid) { throw new IllegalStateException("Stored policy is invalid"); }
    }
    private static String string(Object value) { return value instanceof String text ? text : null; }
    static String text(Instant value) { return value == null ? null : value.toString(); }
}
