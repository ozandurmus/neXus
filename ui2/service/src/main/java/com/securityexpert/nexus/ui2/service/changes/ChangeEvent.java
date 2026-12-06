package com.securityexpert.nexus.ui2.service.changes;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One line of the change feed (Operations > Change feed, mockup screen 3 of 2026-10-17): who, on which device, did
 * what, when. The feed orders and shows; it never interprets causality.
 *
 * <ul>
 *   <li>{@code time} orders the feed. {@code timeBasis} says what it is: {@code UTC} for a neXus-recorded instant,
 *       {@code DEVICE_LOCAL} for a wall-clock text a device wrote without a zone; then {@code deviceTime} carries the
 *       verbatim text and {@code time} is that text read as Europe/Istanbul <em>for ordering only</em> (the product's
 *       display zone; the device's zone is not printed anywhere, so this is an ordering assumption, stated in the
 *       feed's coverage notes, never a claim about the device clock).</li>
 *   <li>{@code key} is unique across sources and stable between requests; the cursor names the keys already shown
 *       at its boundary instant.</li>
 *   <li>{@code diff} is the compact before/after block where the source stores one: {@code -} removed, {@code +}
 *       added, {@code  } context; an empty list when the source stores no field detail.</li>
 * </ul>
 */
public record ChangeEvent(String key, Kind kind, String source, Instant time, String timeBasis, String deviceTime,
        String vendor, String deviceId, String deviceName, String actor, String what, String detail, Tone tone,
        List<DiffLine> diff, Links links, Attribution attribution) {

    /** The pre-attribution shape: no actor reason, time split or batch (every non-policy source). */
    public ChangeEvent(String key, Kind kind, String source, Instant time, String timeBasis, String deviceTime,
            String vendor, String deviceId, String deviceName, String actor, String what, String detail, Tone tone,
            List<DiffLine> diff, Links links) {
        this(key, kind, source, time, timeBasis, deviceTime, vendor, deviceId, deviceName, actor, what, detail, tone, diff, links, null);
    }

    /**
     * Additive provenance of a stored rule revision (design 2026-12-02): who (closed {@code state} and {@code reason}) and
     * when ({@code changedAt} the vendor stamp, null when only the collection time is known, versus {@code observedAt})
     * kept apart, the collection batch the revision belongs to, and the targets as a list instead of a joined string.
     */
    public record Attribution(String state, String reason, String changedAt, String changedAtBasis, String observedAt,
            Batch batch, List<String> targets) {
        public Attribution {
            targets = targets == null ? List.of() : List.copyOf(targets);
        }
    }

    /** One collection batch of one policy: revisions seen in the same collection fold under this key. */
    public record Batch(String key, String kind, String policyId, String observedAt) {
    }

    /** The three kinds the mockup filters by. */
    public enum Kind { USER, NEXUS_JOB, DEVICE_EVENT }

    /** The state colour of the line's pill, from the product's role table; never a judgement about causality. */
    public enum Tone { OK, WARN, BAD, NEUTRAL, UNKNOWN }

    public record DiffLine(String op, String text) {
    }

    /** Deep links: the device page (Logs tab), the policy whose history holds the rule, the job or the job list. */
    public record Links(String device, String policyId, String ruleId, String jobId, String jobType) {
        public static final Links NONE = new Links(null, null, null, null, null);
    }

    public ChangeEvent {
        diff = diff == null ? List.of() : List.copyOf(diff);
        links = links == null ? Links.NONE : links;
        timeBasis = timeBasis == null ? "UTC" : timeBasis;
        tone = tone == null ? Tone.NEUTRAL : tone;
    }

    /**
     * True when no actor could be named: the actor is missing or blank, or its text starts with the word {@code UNKNOWN}
     * (case-insensitive, then a word boundary). The same rule as {@code actorUnknown} in the frontend's {@code attentionRules.ts}; keep the two
     * in step. Used only by the feed's actor filter, never to rewrite an event.
     */
    public boolean actorUnknown() {
        return actorUnknown(actor);
    }

    /** The rule of {@link #actorUnknown()} for a bare actor text. */
    public static boolean actorUnknown(String actor) {
        return actor == null || actor.isBlank() || UNKNOWN_PREFIX.matcher(actor).find();
    }

    private static final java.util.regex.Pattern UNKNOWN_PREFIX = java.util.regex.Pattern.compile("^\\s*UNKNOWN\\b",
            java.util.regex.Pattern.CASE_INSENSITIVE);

    /** The JSON shape of one event (snake_case, like the other v2 routes). */
    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("key", key);
        m.put("kind", kind.name());
        m.put("source", source);
        m.put("time", time.toString());
        m.put("time_basis", timeBasis);
        m.put("device_time", deviceTime);
        m.put("vendor", vendor);
        m.put("device_id", deviceId);
        m.put("device_name", deviceName);
        m.put("actor", actor);
        m.put("what", what);
        m.put("detail", detail);
        m.put("tone", tone.name());
        m.put("diff", diff.stream().map(line -> Map.of("op", line.op(), "text", line.text())).toList());
        Map<String, Object> l = new LinkedHashMap<>();
        l.put("device", links.device());
        l.put("policy_id", links.policyId());
        l.put("rule_id", links.ruleId());
        l.put("job_id", links.jobId());
        l.put("job_type", links.jobType());
        m.put("links", l);
        if (attribution != null) {
            m.put("actor_state", attribution.state());
            m.put("actor_reason", attribution.reason());
            m.put("changed_at", attribution.changedAt());
            m.put("changed_at_basis", attribution.changedAtBasis());
            m.put("observed_at", attribution.observedAt());
            m.put("targets", attribution.targets());
            if (attribution.batch() != null) {
                Map<String, Object> b = new LinkedHashMap<>();
                b.put("key", attribution.batch().key());
                b.put("kind", attribution.batch().kind());
                b.put("policy_id", attribution.batch().policyId());
                b.put("observed_at", attribution.batch().observedAt());
                m.put("batch", b);
            }
        }
        return m;
    }
}
