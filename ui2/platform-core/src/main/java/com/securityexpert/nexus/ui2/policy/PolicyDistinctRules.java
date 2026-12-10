package com.securityexpert.nexus.ui2.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.RulebaseKind;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Distinct rules per management server and rulebase kind (PO amendment 2026-12-09, section 9 item 4; findings record section 8).
 *
 * <p>The per-package rule counts add a rule once per package: a Check Point layer shared by several packages is stored once per
 * package, a Palo Alto rule inherited from Shared or a parent device group is stored in every descendant group. This counts the
 * rules themselves, so an operator can set the number against another policy tool's.
 *
 * <p>Identity: "the same rule" means exact string equality of the rule's own stored uid ({@link PolicySnapshot.Rule#uuid()}: the
 * Check Point rule {@code uid}, the Palo Alto {@code uuid} attribute; both are copied by the mappers, never derived), inside one
 * management server ({@code Metadata.sourceId}) and vendor and one rulebase kind. No trimming, no case folding, no numeric
 * normalisation (AGENTS.md identity law). A rule without a stored uid is its own bucket, {@code withoutRuleId}: never merged with
 * another rule and never dropped. Rules are counted per source only for the two management vendors (CP, PAN); a local firewall
 * snapshot has no management server to be shared through, so it is not summarised.
 *
 * <p>Counts only; no rule, no name and no uid leave this class. The counting takes its time from the caller.
 */
public final class PolicyDistinctRules {
    private PolicyDistinctRules() {}

    /** The vendors whose snapshots are shared through a management server, and so are counted here. */
    public static final Set<String> VENDORS = Set.of("CP", "PAN");

    /** Closed reason words. */
    public static final String COUNT_FAILED = "COUNT_FAILED", INCONSISTENT = "INCONSISTENT";

    public enum State { COUNTED, NOT_COUNTED_YET, UNKNOWN }

    /**
     * One management server's rules of one rulebase kind. {@code distinct}: distinct stored rule ids; {@code withoutRuleId}: rules
     * with no stored id (each its own); {@code stored}: the per-package sum the two are compared with.
     */
    public record Entry(String sourceId, String vendor, RulebaseKind rulebase, int distinct, int stored, int withoutRuleId) {
        /** Distinct rules plus rules without an id can never exceed the stored rules; if they do the count is not believed. */
        public boolean consistent() { return distinct >= 0 && withoutRuleId >= 0 && stored >= 0 && (long) distinct + withoutRuleId <= stored; }
    }

    /** The result of one counting pass: the entries and when the pass ran (the age of the evidence). */
    public record Summary(Instant countedAt, List<Entry> entries) {
        public Summary { entries = List.copyOf(entries); }
    }

    /**
     * What a catalog request is told. {@code summary} is null while nothing has been counted; {@code stale} says the counted
     * snapshots are not the current ones (a recount is wanted or failed); {@code lastPassFailed} that the latest pass failed.
     */
    public record Answer(State state, String reason, Summary summary, boolean stale, boolean lastPassFailed) {
        public static final Answer NOT_COUNTED_YET = new Answer(State.NOT_COUNTED_YET, null, null, false, false);
        public static Answer unknown(String reason) { return new Answer(State.UNKNOWN, reason, null, false, true); }
    }

    /** Accumulates the rules of one counting pass; not thread safe. Transient: its sets are dropped with the pass. */
    public static final class Counter {
        private record Key(String sourceId, String vendor, RulebaseKind kind) {}
        private static final class Bucket { final Set<String> ids = new HashSet<>(); long stored, withoutRuleId; }
        private final Map<Key, Bucket> buckets = new HashMap<>();

        /**
         * Adds {@code count} rules of one section, all with the same stored id. {@code ruleId} null or empty is "no stored rule id";
         * any other text is the id exactly as stored. Vendors other than {@link #VENDORS} and a null or empty source are ignored:
         * they have no management server to share a rule through.
         */
        public void add(String sourceId, String vendor, String sectionName, String sectionSource, String ruleId, int count) {
            if (count <= 0 || sourceId == null || sourceId.isEmpty() || vendor == null || !VENDORS.contains(vendor)) return;
            var bucket = buckets.computeIfAbsent(new Key(sourceId, vendor, PolicySnapshot.rulebaseKind(vendor, sectionName, sectionSource)), k -> new Bucket());
            bucket.stored += count;
            if (ruleId == null || ruleId.isEmpty()) bucket.withoutRuleId += count;
            else bucket.ids.add(ruleId);
        }

        /** The entries, in a fixed order, and the time the caller gives; reads no clock. */
        public Summary finish(Instant countedAt) {
            var entries = new ArrayList<Entry>();
            buckets.forEach((key, bucket) -> entries.add(new Entry(key.sourceId(), key.vendor(), key.kind(),
                bucket.ids.size(), clamp(bucket.stored), clamp(bucket.withoutRuleId))));
            entries.sort(Comparator.comparing(Entry::sourceId).thenComparing(Entry::vendor).thenComparing(Entry::rulebase));
            return new Summary(countedAt, entries);
        }
        private static int clamp(long value) { return (int) Math.min(Integer.MAX_VALUE, value); }
    }

    /**
     * The catalog answer's {@code distinctRules} object: closed words, counts and an ISO time, no name. Per entry the state is
     * COUNTED, or UNKNOWN with reason INCONSISTENT when the distinct count is not below or equal to the stored count; such an
     * entry carries no count (never a number believed wrong).
     */
    public static Map<String, Object> view(Answer answer) {
        var view = new LinkedHashMap<String, Object>();
        view.put("state", answer.state().name());
        view.put("reason", answer.reason());
        view.put("countedAt", answer.summary() == null || answer.summary().countedAt() == null ? null : answer.summary().countedAt().toString());
        view.put("stale", answer.stale());
        view.put("lastPassFailed", answer.lastPassFailed());
        var sources = new ArrayList<Map<String, Object>>();
        if (answer.summary() != null) for (Entry entry : answer.summary().entries()) {
            var row = new LinkedHashMap<String, Object>();
            row.put("sourceId", entry.sourceId());
            row.put("vendor", entry.vendor());
            row.put("rulebase", entry.rulebase().name());
            boolean consistent = entry.consistent();
            row.put("state", consistent ? State.COUNTED.name() : State.UNKNOWN.name());
            row.put("reason", consistent ? null : INCONSISTENT);
            row.put("distinct", consistent ? entry.distinct() : null);
            row.put("stored", consistent ? entry.stored() : null);
            row.put("withoutRuleId", consistent ? entry.withoutRuleId() : null);
            sources.add(row);
        }
        view.put("sources", sources);
        return view;
    }
}
