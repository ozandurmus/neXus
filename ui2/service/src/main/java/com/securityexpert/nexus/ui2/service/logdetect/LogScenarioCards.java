package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;

/**
 * Layer C, the first two scenario cards (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 5): {@code card.memory.dimm}
 * and {@code card.disk}, derived at read time from the stored layer A finding rows of a device. Nothing is stored and no
 * line is read: a card never sees a line the stored findings did not count, and removing a card removes no finding.
 *
 * <p><b>Severity (design 5 and 7.1).</b> A card holds one provenance constant ({@link #DIMM_PROVENANCE},
 * {@link #DISK_PROVENANCE}). While it is {@link LogProvenance#PROVISIONAL} (no measurement record or vendor citation
 * exists for the card) the effective severity is {@code min(rule result, ATTENTION)}: the card carries the label
 * {@code PROVISIONAL_CAP} and {@code severity_rule} names the rule that wanted CRITICAL. A later lane that records a
 * citation changes the one constant.</p>
 *
 * <p><b>Coverage (design 7).</b> A row whose coverage state is not evaluated gives no card, only a
 * {@code NOT_EVALUATED} entry that says why; it is never read as "no problem". A SUPPRESSED or ACKNOWLEDGED underlying
 * finding keeps its review state on the card ({@code review_state} of the worst underlying finding): a card is never
 * hidden because a finding is suppressed.</p>
 *
 * <p><b>Card suppression (design 7.3, 2026-12-13 note).</b> A suppression whose rule key is a card id ({@link #derivedCardIds})
 * is applied by {@link LogCardSuppressions} after derivation: the card is still derived and counted, reads {@code SUPPRESSED}
 * and carries the suppression; a card raised by a severity-weight-1.0 finding never reads {@code SUPPRESSED} by it.</p>
 */
public final class LogScenarioCards {
    public static final String CARD_DIMM = "card.memory.dimm";
    public static final String CARD_DISK = "card.disk";
    /** The ids of the cards {@link #derive} produces today, in card order: the closed list a card suppression may name. */
    private static final List<String> DERIVED_CARD_IDS = List.of(CARD_DIMM, CARD_DISK);
    /** The reboot card is not derived yet (its corroboration line says so); its id is part of the closed notification list. */
    public static final String CARD_REBOOT_UNEXPECTED_ID = "card.reboot.unexpected";
    static final String DIMM_NAME = "DIMM memory errors";
    static final String DISK_NAME = "Disk I/O errors or read-only filesystem";
    static final String M_EDAC_CE = "hw.edac.ce";
    static final String M_EDAC_UE = "hw.edac.ue";
    static final String M_MCE = "hw.mce";
    static final String M_OOM = "kern.oom";
    static final String M_FS_READONLY = "fs.readonly";
    static final String M_IO_ERROR = "io.error";
    /** The layer A markers {@code card.memory.dimm} reads (CE and UE trigger it; MCE and OOM are context lines). */
    static final List<String> DIMM_MARKERS = List.of(M_EDAC_CE, M_EDAC_UE, M_MCE, M_OOM);
    /** The layer A markers {@code card.disk} reads. */
    static final List<String> DISK_MARKERS = List.of(M_FS_READONLY, M_IO_ERROR);
    /** The layer A markers the derivation of the cards above reads (the input of {@link #derive}). */
    public static final List<String> INPUT_MARKERS = java.util.stream.Stream.concat(DIMM_MARKERS.stream(), DISK_MARKERS.stream()).toList();
    /** No measurement record or vendor citation exists for the card (design 5): PROVISIONAL until a lane records one. */
    static final LogProvenance DIMM_PROVENANCE = LogProvenance.PROVISIONAL;
    static final LogProvenance DISK_PROVENANCE = LogProvenance.PROVISIONAL;

    public static final String RAISED = "RAISED";
    public static final String NOT_EVALUATED = "NOT_EVALUATED";
    public static final String CAP_LABEL = "PROVISIONAL_CAP";
    /** A card derived at a threshold that is not the design default carries this label, so it is never mistaken for the default. */
    public static final String THRESHOLD_CHANGED_LABEL = "THRESHOLD_CHANGED";
    public static final String RULE_UE = "ANY_UE";
    /** The rule word of the design default threshold of 10 (stored and shown words keep it; the number is in the word). */
    public static final String RULE_CE = "CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H";
    /** The rule word of a card derived at an operator threshold (V384): the number is on the evidence line, not in the word. */
    public static final String RULE_CE_THRESHOLD = "CE_AT_LEAST_THRESHOLD_ON_ONE_SLOT_IN_24H";
    public static final String RULE_FS_READONLY = "FS_READONLY";
    public static final String RULE_IO_ERROR = "IO_ERROR_AT_LEAST_3_IN_1H";
    public static final String RULE_IO_ERROR_THRESHOLD = "IO_ERROR_AT_LEAST_THRESHOLD_IN_1H";
    /** Every severity rule word of the two cards, old and new: each reader accepts all of them. */
    public static final List<String> RULE_WORDS = List.of(RULE_UE, RULE_CE, RULE_CE_THRESHOLD, RULE_FS_READONLY, RULE_IO_ERROR,
            RULE_IO_ERROR_THRESHOLD);

    /**
     * The two counting thresholds of the cards (design 5, V384 operator settings): CE lines of one slot-label token on the
     * device-local day (a calendar day lies inside 24 h) and io.error lines in one stored bucket, which is one device-local
     * hour (LogEvidenceExtractor, design 3.4 rule 1). Any UE and any fs.readonly line are not counts and raise at any value.
     */
    public record Thresholds(long ceAtLeast, int ioErrorAtLeast) {
        public static final Thresholds DEFAULTS = new Thresholds(10, 3);

        /** The thresholds of one tuning read (the stored numbers, or the design defaults when the settings could not be read). */
        public static Thresholds of(com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning tuning) {
            return tuning == null ? DEFAULTS : new Thresholds(tuning.cardCeThreshold(), tuning.cardIoErrorThreshold());
        }

        public boolean ceChanged() {
            return ceAtLeast != DEFAULTS.ceAtLeast;
        }

        public boolean ioChanged() {
            return ioErrorAtLeast != DEFAULTS.ioErrorAtLeast;
        }
    }
    static final int MAX_TOKEN_LINES = 10;
    public static final String DIMM_ACTION = "Corrected memory errors are concentrated on one memory slot. Open a hardware case with the vendor; "
            + "plan a controlled failover and replacement; check whether the peer member shows the same.";
    public static final String DISK_ACTION = "Disk I/O errors or a read-only filesystem. Check the disk health and the hardware status; plan replacement.";
    static final String NO_SLOT = "(no slot label)";

    /** The reboot count of a device-day from the stored {@code kern.boot} anchors; {@code atLeast} when the read was capped. */
    public record Reboots(int count, boolean atLeast) {
    }

    /** Reads the reboot count of one device-day; may throw (a failed read is "not read", never 0). */
    @FunctionalInterface
    public interface RebootLookup {
        Optional<Reboots> of(String deviceId, LocalDate day);
    }

    /** The peer member's answer (the {@code peer} object of the finding detail); empty = the device is no cluster member. */
    @FunctionalInterface
    public interface PeerLookup {
        Optional<Map<String, Object>> of(FindingRow row);
    }

    /** What the read route can add: both null on the list route (one query), set on the detail route. */
    public record Lookups(RebootLookup reboots, PeerLookup peers) {
        public static final Lookups NONE = new Lookups(null, null);
    }

    /** One evidence line of a card: a label that says what is counted, and its value. */
    public record Line(String label, String value) {
    }

    /**
     * One card of one device-day. {@code severity} and {@code severityRule} are null for a NOT_EVALUATED card.
     * {@code triggerIds} are the stored findings the raise rests on (a subset of {@code findingIds}; empty for a card built
     * without them, which a reader then treats as all of {@code findingIds}). {@code suppression} names the card suppression
     * that holds the card (null: none); {@code suppressionNotApplied} is true when a suppression names the card but a
     * severity-weight-1.0 finding raised it, so the card keeps the review state of its findings.
     */
    public record Card(String cardId, String name, String deviceId, LocalDate windowDay, String severity, String severityRule,
            String provenance, List<String> labels, List<Line> evidence, String actionText, List<String> findingIds, String state,
            String reason, String reviewState, List<String> triggerIds, Map<String, Object> suppression, boolean suppressionNotApplied) {
        public Card {
            labels = List.copyOf(labels);
            evidence = List.copyOf(evidence);
            findingIds = List.copyOf(findingIds);
            triggerIds = List.copyOf(triggerIds);
            suppression = suppression == null ? null : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(suppression));
        }

        /** A card with no suppression reading. */
        public Card(String cardId, String name, String deviceId, LocalDate windowDay, String severity, String severityRule,
                String provenance, List<String> labels, List<Line> evidence, String actionText, List<String> findingIds, String state,
                String reason, String reviewState) {
            this(cardId, name, deviceId, windowDay, severity, severityRule, provenance, labels, evidence, actionText, findingIds,
                    state, reason, reviewState, List.of(), null, false);
        }

        /** The findings the raise rests on; all the findings read when the card was built without trigger ids. */
        public List<String> raisedBy() {
            return triggerIds.isEmpty() ? findingIds : triggerIds;
        }

        /** The same card read as held by {@code held}: {@code review_state} SUPPRESSED, the suppression named. */
        public Card suppressedBy(Map<String, Object> held) {
            return new Card(cardId, name, deviceId, windowDay, severity, severityRule, provenance, labels, evidence, actionText,
                    findingIds, state, reason, "SUPPRESSED", triggerIds, held, false);
        }

        /** The same card with the flag that a suppression names it but a weight-1.0 finding raised it; the review state is unchanged. */
        public Card withSuppressionNotApplied() {
            return new Card(cardId, name, deviceId, windowDay, severity, severityRule, provenance, labels, evidence, actionText,
                    findingIds, state, reason, reviewState, triggerIds, null, true);
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("card_id", cardId);
            m.put("name", name);
            m.put("device_id", deviceId);
            m.put("window_day", windowDay.toString());
            m.put("state", state);
            m.put("severity", severity);
            m.put("severity_rule", severityRule);
            m.put("provenance", provenance);
            m.put("labels", labels);
            List<Map<String, Object>> lines = new ArrayList<>();
            for (Line l : evidence) {
                Map<String, Object> lm = new LinkedHashMap<>();
                lm.put("label", l.label());
                lm.put("value", l.value());
                lines.add(lm);
            }
            m.put("evidence", lines);
            m.put("action_text", actionText);
            m.put("finding_ids", findingIds);
            m.put("review_state", reviewState);
            m.put("reason", reason);
            m.put("suppression", suppression);
            m.put("suppression_not_applied", suppressionNotApplied);
            m.put("suppression_note", suppressionNotApplied ? LogCardSuppressions.NOT_APPLIED_NOTE : null);
            return m;
        }
    }

    private LogScenarioCards() {
    }

    /**
     * The ids of the derived cards whose derivation reads {@code markerId}, in card order (dimm, then disk); empty for a null,
     * blank or unread marker. {@code card.reboot.unexpected} is never listed while it is not derived. Built from the same
     * marker constants {@link #derive} reads, so a later card cannot drift from the template catalog.
     */
    public static List<String> cardsForMarker(String markerId) {
        if (markerId == null) return List.of();
        List<String> out = new ArrayList<>();
        if (DIMM_MARKERS.contains(markerId)) out.add(CARD_DIMM);
        if (DISK_MARKERS.contains(markerId)) out.add(CARD_DISK);
        return List.copyOf(out);
    }

    /** The ids of the derived cards (the closed list of {@code card.} ids a suppression may name). */
    public static List<String> derivedCardIds() {
        return DERIVED_CARD_IDS;
    }

    /** The display name of a derived card id, or null when the id is not a derived card. */
    public static String cardName(String cardId) {
        if (CARD_DIMM.equals(cardId)) return DIMM_NAME;
        if (CARD_DISK.equals(cardId)) return DISK_NAME;
        return null;
    }

    /** The cards of {@code rows} (any number of devices and days, any order) with the stored provenance constants. */
    public static List<Card> derive(List<FindingRow> rows, Lookups lookups) {
        return derive(rows, lookups, Thresholds.DEFAULTS);
    }

    /** The cards of {@code rows} at the live operator thresholds (a null threshold set is the design defaults). */
    public static List<Card> derive(List<FindingRow> rows, Lookups lookups, Thresholds thresholds) {
        return derive(rows, lookups, thresholds, DIMM_PROVENANCE, DISK_PROVENANCE);
    }

    static List<Card> derive(List<FindingRow> rows, Lookups lookups, LogProvenance dimm, LogProvenance disk) {
        return derive(rows, lookups, Thresholds.DEFAULTS, dimm, disk);
    }

    static List<Card> derive(List<FindingRow> rows, Lookups lookups, Thresholds thresholdsOrNull, LogProvenance dimm, LogProvenance disk) {
        Thresholds thresholds = thresholdsOrNull == null ? Thresholds.DEFAULTS : thresholdsOrNull;
        Map<String, Map<LocalDate, List<FindingRow>>> byDeviceDay = new TreeMap<>();
        for (FindingRow r : rows) {
            if (r.layerB() != null || r.markerId() == null) continue; // layer A rows only
            byDeviceDay.computeIfAbsent(r.deviceId(), k -> new TreeMap<>(Comparator.reverseOrder()))
                    .computeIfAbsent(r.windowDay(), k -> new ArrayList<>()).add(r);
        }
        List<Card> out = new ArrayList<>();
        for (var device : byDeviceDay.entrySet()) {
            for (var day : device.getValue().entrySet()) {
                List<FindingRow> dayRows = new ArrayList<>(day.getValue());
                dayRows.sort(Comparator.comparing(FindingRow::findingId));
                memoryDimm(device.getKey(), day.getKey(), dayRows, lookups == null ? Lookups.NONE : lookups, dimm, thresholds).ifPresent(out::add);
                disk(device.getKey(), day.getKey(), dayRows, disk, thresholds).ifPresent(out::add);
            }
        }
        return out;
    }

    // ------------------------------------------------------------ card.memory.dimm

    private static Optional<Card> memoryDimm(String device, LocalDate day, List<FindingRow> dayRows, Lookups lookups, LogProvenance provenance,
            Thresholds thresholds) {
        List<FindingRow> ce = marker(dayRows, M_EDAC_CE);
        List<FindingRow> ue = marker(dayRows, M_EDAC_UE);
        if (ce.isEmpty() && ue.isEmpty()) return Optional.empty();
        List<FindingRow> mce = marker(dayRows, M_MCE);
        List<FindingRow> oom = marker(dayRows, M_OOM);
        List<FindingRow> read = concat(ce, ue, mce, oom);
        Optional<String> unevaluated = unevaluatedCoverage(concat(ce, ue));
        if (unevaluated.isPresent()) return Optional.of(notEvaluated(CARD_DIMM, DIMM_NAME, device, day, provenance, read, unevaluated.get()));

        Map<String, Long> cePerToken = new TreeMap<>();
        for (FindingRow r : ce) cePerToken.merge(slotOrNone(r.keyToken()), r.eventCount(), Long::sum);
        long ueLines = ue.stream().mapToLong(FindingRow::eventCount).sum();
        boolean ceTrigger = cePerToken.values().stream().anyMatch(n -> n >= thresholds.ceAtLeast());
        boolean ueTrigger = !ue.isEmpty();
        if (!ceTrigger && !ueTrigger) return Optional.empty();

        String wantedRule = ueTrigger ? RULE_UE : (thresholds.ceChanged() ? RULE_CE_THRESHOLD : RULE_CE);
        String wanted = ueTrigger ? LogSeverity.FINDING_CRITICAL : LogSeverity.FINDING_ATTENTION;
        Capped capped = cap(wanted, wantedRule, provenance, thresholds.ceChanged());

        List<Line> ev = new ArrayList<>();
        int shown = 0;
        for (var e : cePerToken.entrySet()) {
            if (shown++ == MAX_TOKEN_LINES) {
                ev.add(new Line("more slot tokens with CE lines", "+" + (cePerToken.size() - MAX_TOKEN_LINES) + " more"));
                break;
            }
            ev.add(new Line("CE lines (hw.edac.ce) on slot " + e.getKey(), Long.toString(e.getValue())));
        }
        ev.add(new Line("Threshold: CE lines on one slot-label token in one device-local day that raise the card", "threshold " + thresholds.ceAtLeast()));
        if (ce.isEmpty()) ev.add(new Line("CE lines (hw.edac.ce)", "0"));
        times(ce.isEmpty() ? ue : ce, "CE", ev);
        shown = 0;
        for (var e : cePerToken.entrySet()) {
            if (shown++ == MAX_TOKEN_LINES) break;
            ev.add(new Line("CE per hour on slot " + e.getKey() + " (lines / hours of the row window)", perHour(ce, e.getKey())));
        }
        ev.add(new Line("UE lines (hw.edac.ue)", Long.toString(ueLines)));
        ev.add(new Line("Machine check lines (hw.mce), same device-day, context only", Long.toString(count(mce))));
        ev.add(new Line("OOM-kill lines (kern.oom), same device-day, context only", Long.toString(count(oom))));
        ev.add(new Line("Reboots (kern.boot anchors), same device-day, context only", rebootText(lookups, device, day)));
        ev.add(new Line("Peer member", peerText(lookups, ce.stream().max(Comparator.comparingLong(FindingRow::eventCount)
                .thenComparing(FindingRow::findingId)).orElse(null))));
        ev.add(new Line(CARD_REBOOT_UNEXPECTED, "reboot corroboration not evaluated"));

        List<FindingRow> triggers = new ArrayList<>(ue);
        for (FindingRow r : ce) if (r.eventCount() >= thresholds.ceAtLeast()) triggers.add(r);
        return Optional.of(raised(CARD_DIMM, DIMM_NAME, device, day, capped, provenance, ev, DIMM_ACTION, read, triggers));
    }

    private static final String CARD_REBOOT_UNEXPECTED = "card.reboot.unexpected";

    // ------------------------------------------------------------ card.disk

    private static Optional<Card> disk(String device, LocalDate day, List<FindingRow> dayRows, LogProvenance provenance,
            Thresholds thresholds) {
        List<FindingRow> ro = marker(dayRows, M_FS_READONLY);
        List<FindingRow> io = marker(dayRows, M_IO_ERROR);
        List<FindingRow> ioTriggers = io.stream().filter(r -> r.peakBucketCount() >= thresholds.ioErrorAtLeast()).toList();
        if (ro.isEmpty() && ioTriggers.isEmpty() && !hasUnevaluated(io)) return Optional.empty();
        List<FindingRow> read = concat(ro, io);
        Optional<String> unevaluated = unevaluatedCoverage(read);
        if (unevaluated.isPresent()) {
            return Optional.of(notEvaluated(CARD_DISK, DISK_NAME, device, day, provenance, read, unevaluated.get()));
        }
        if (ro.isEmpty() && ioTriggers.isEmpty()) return Optional.empty();

        boolean readonly = !ro.isEmpty();
        Capped capped = readonly ? cap(LogSeverity.FINDING_CRITICAL, RULE_FS_READONLY, provenance, thresholds.ioChanged())
                : cap(LogSeverity.FINDING_ATTENTION, thresholds.ioChanged() ? RULE_IO_ERROR_THRESHOLD : RULE_IO_ERROR, provenance,
                        thresholds.ioChanged());
        List<Line> ev = new ArrayList<>();
        ev.add(new Line("Read-only filesystem lines (fs.readonly)", Long.toString(count(ro))));
        ev.add(new Line("Disk I/O error lines (io.error)", Long.toString(count(io))));
        ev.add(new Line("Threshold: io.error lines in one device-local hour that raise the card", "threshold " + thresholds.ioErrorAtLeast()));
        for (FindingRow r : sortedByToken(ro)) ev.add(new Line("fs.readonly lines, device token " + slotOrNone(r.keyToken()), Long.toString(r.eventCount())));
        for (FindingRow r : sortedByToken(io)) {
            ev.add(new Line("io.error lines, device token " + slotOrNone(r.keyToken()),
                    r.eventCount() + " (most in one device-local hour: " + r.peakBucketCount() + ")"));
        }
        times(read, "disk", ev);
        ev.add(new Line("Disk context", "disk context not read"));
        List<FindingRow> triggers = new ArrayList<>(ro);
        triggers.addAll(ioTriggers);
        return Optional.of(raised(CARD_DISK, DISK_NAME, device, day, capped, provenance, ev, DISK_ACTION, read, triggers));
    }

    // ------------------------------------------------------------ shared

    private record Capped(String severity, String rule, List<String> labels) {
    }

    /** design 5 + 7.1: a PROVISIONAL card never exceeds ATTENTION; the rule that wanted CRITICAL stays named. */
    private static Capped cap(String wanted, String rule, LogProvenance provenance, boolean thresholdChanged) {
        List<String> labels = new ArrayList<>();
        String severity = wanted;
        if (LogSeverity.FINDING_CRITICAL.equals(wanted) && !provenance.supportsCritical()) {
            severity = LogSeverity.FINDING_ATTENTION;
            labels.add(CAP_LABEL);
        }
        if (thresholdChanged) labels.add(THRESHOLD_CHANGED_LABEL);
        return new Capped(severity, rule, List.copyOf(labels));
    }

    private static Card raised(String id, String name, String device, LocalDate day, Capped capped, LogProvenance provenance,
            List<Line> evidence, String action, List<FindingRow> read, List<FindingRow> triggers) {
        return new Card(id, name, device, day, capped.severity(), capped.rule(), provenance.name(), capped.labels(), evidence, action,
                ids(read), RAISED, null, worstReviewState(triggers), ids(triggers), null, false);
    }

    private static Card notEvaluated(String id, String name, String device, LocalDate day, LogProvenance provenance,
            List<FindingRow> read, String coverageWord) {
        return new Card(id, name, device, day, null, null, provenance.name(), List.of(),
                List.of(new Line("card not evaluated", "card not evaluated: " + coverageWord)), null, ids(read), NOT_EVALUATED,
                "COVERAGE_" + coverageWord, worstReviewState(read));
    }

    /** The first (alphabetical, so deterministic) coverage word of a row that was not evaluated; a missing state is UNKNOWN. */
    private static Optional<String> unevaluatedCoverage(List<FindingRow> rows) {
        TreeSet<String> words = new TreeSet<>();
        for (FindingRow r : rows) {
            String s = r.coverageState();
            if (s == null || !LogCoverage.evaluated(s)) words.add(s == null ? "UNKNOWN" : s);
        }
        return words.isEmpty() ? Optional.empty() : Optional.of(words.first());
    }

    private static boolean hasUnevaluated(List<FindingRow> rows) {
        return unevaluatedCoverage(rows).isPresent();
    }

    /** The review state of the worst underlying finding: highest severity, then most lines, then the id. */
    private static String worstReviewState(List<FindingRow> rows) {
        return rows.stream().max(Comparator.comparingInt((FindingRow r) -> LogSeverity.rank(r.severity()))
                .thenComparingLong(FindingRow::eventCount).thenComparing(FindingRow::findingId, Comparator.reverseOrder()))
                .map(FindingRow::reviewState).orElse("OPEN");
    }

    private static void times(List<FindingRow> rows, String what, List<Line> ev) {
        LocalDateTime first = rows.stream().map(FindingRow::windowStart).min(Comparator.naturalOrder()).orElse(null);
        LocalDateTime last = rows.stream().map(FindingRow::windowEnd).max(Comparator.naturalOrder()).orElse(null);
        ev.add(new Line("First " + what + " time (start of the row window, device-local)", first == null ? "not recorded" : first.toString()));
        ev.add(new Line("Last " + what + " time (end of the row window, device-local)", last == null ? "not recorded" : last.toString()));
    }

    private static String perHour(List<FindingRow> ce, String token) {
        long lines = 0;
        long seconds = 0;
        for (FindingRow r : ce) {
            if (!slotOrNone(r.keyToken()).equals(token)) continue;
            lines += r.eventCount();
            seconds += Math.max(0, Duration.between(r.windowStart(), r.windowEnd()).getSeconds());
        }
        if (seconds <= 0) return "not computed (the row window is 0 seconds long)";
        return String.format(Locale.ROOT, "%.2f", lines * 3600.0 / seconds);
    }

    private static String rebootText(Lookups lookups, String device, LocalDate day) {
        if (lookups.reboots() == null) return "not read";
        try {
            Optional<Reboots> r = lookups.reboots().of(device, day);
            if (r.isEmpty()) return "not read";
            return r.get().atLeast() ? r.get().count() + " or more (the anchor read reached its cap)" : Integer.toString(r.get().count());
        } catch (RuntimeException e) {
            return "not read";
        }
    }

    private static String peerText(Lookups lookups, FindingRow ceRow) {
        if (lookups.peers() == null) return "peer: see the finding detail";
        if (ceRow == null) return "peer: not evaluated (no CE row of this device-day to compare)";
        Optional<Map<String, Object>> p;
        try {
            p = lookups.peers().of(ceRow);
        } catch (RuntimeException e) {
            return "peer: UNKNOWN (" + LogFindingPeer.PEER_READ_FAILED + ")";
        }
        if (p.isEmpty()) return "peer: the device is not a cluster member";
        Map<String, Object> m = p.get();
        if (LogFindingPeer.COUNT.equals(m.get("state"))) {
            return "peer member's hw.edac.ce lines the same day (all slot tokens): " + m.get("lines") + "; its own count, not corroboration";
        }
        return "peer: UNKNOWN (" + m.get("reason") + ")";
    }

    private static List<FindingRow> marker(List<FindingRow> rows, String marker) {
        return rows.stream().filter(r -> marker.equals(r.markerId())).toList();
    }

    private static long count(List<FindingRow> rows) {
        return rows.stream().mapToLong(FindingRow::eventCount).sum();
    }

    @SafeVarargs
    private static List<FindingRow> concat(List<FindingRow>... lists) {
        List<FindingRow> out = new ArrayList<>();
        for (List<FindingRow> l : lists) out.addAll(l);
        return out;
    }

    private static List<String> ids(List<FindingRow> rows) {
        return rows.stream().map(FindingRow::findingId).sorted().distinct().toList();
    }

    private static List<FindingRow> sortedByToken(List<FindingRow> rows) {
        return rows.stream().sorted(Comparator.comparing(FindingRow::keyToken).thenComparing(FindingRow::findingId)).toList();
    }

    private static String slotOrNone(String token) {
        return token == null || token.isEmpty() ? NO_SLOT : token;
    }
}
