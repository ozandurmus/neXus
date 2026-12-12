package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.UnaryOperator;

/**
 * Maps a kill-switch {@link SettingsSnapshot} to the read-only shape the operator screen reads
 * ({@code eventTriggerModel.ts} {@code EventTriggerKillSwitchSummary}; PO record 2026-11-26 Q6 safeguard 4).
 *
 * <p>A {@code null} snapshot or one with an unreadable map is never "enabled": it gives
 * {@code failClosedUnknown = true} and {@code globalEnabled = false}. A vendor or source whose switch is anything
 * but an explicit {@code true} is listed as halted, matching {@link EventTriggerKillSwitch#evaluate}. Halted lists
 * are capped; the number left out is carried in {@code haltedVendorsMore} / {@code haltedSourcesMore}. When the enrolled source ids are given, only
 * those sources are listed or counted as halted sources (a removed source's OFF row is not a halted source).</p>
 */
public final class EventTriggerKillSwitchSummarizer {

    /** Most halted vendors or sources listed by name; the rest is a count. */
    public static final int MAX_LISTED = 20;

    private EventTriggerKillSwitchSummarizer() {
    }

    /** The operator-facing summary; field names match the frontend type. */
    public record Summary(
            boolean globalEnabled,
            List<String> haltedVendors,
            int haltedVendorsMore,
            List<String> haltedSources,
            int haltedSourcesMore,
            boolean failClosedUnknown) {

        public Summary {
            haltedVendors = haltedVendors == null ? List.of() : List.copyOf(haltedVendors);
            haltedSources = haltedSources == null ? List.of() : List.copyOf(haltedSources);
        }
    }

    /** The summary of an unreadable snapshot: not enabled, fail-closed. */
    public static Summary unreadable() {
        return new Summary(false, List.of(), 0, List.of(), 0, true);
    }

    public static Summary summarize(SettingsSnapshot snapshot) {
        return summarize(snapshot, UnaryOperator.identity());
    }

    /**
     * @param sourceLabel how an event-source id is written in the list (identity for an operator, a keyed token for
     *                    the masked persona); applied before sorting so the order is stable per view
     */
    public static Summary summarize(SettingsSnapshot snapshot, UnaryOperator<String> sourceLabel) {
        return summarize(snapshot, sourceLabel, null);
    }

    /**
     * @param sourceLabel    how an event-source id is written in the list (see above)
     * @param enrolledSources the ids of the sources that are enrolled now; a source switch row whose id is not in it (a removed
     *                       source) is neither listed nor counted. {@code null} = the enrolled list could not be read: every
     *                       halted source row is listed, so an unreadable list never hides a row (fail closed)
     */
    public static Summary summarize(SettingsSnapshot snapshot, UnaryOperator<String> sourceLabel, Set<String> enrolledSources) {
        if (snapshot == null || !snapshot.isReadable()) {
            return unreadable();
        }
        TreeSet<String> vendors = halted(snapshot.vendorEnabled(), UnaryOperator.identity());
        Map<String, Boolean> sourceSwitches = enrolledSources == null
                ? snapshot.eventSourceEnabled()
                : onlyEnrolled(snapshot.eventSourceEnabled(), enrolledSources);
        TreeSet<String> sources = halted(sourceSwitches, sourceLabel);
        return new Summary(
                snapshot.globalEnabled(),
                capped(vendors), Math.max(0, vendors.size() - MAX_LISTED),
                capped(sources), Math.max(0, sources.size() - MAX_LISTED),
                false);
    }

    private static Map<String, Boolean> onlyEnrolled(Map<String, Boolean> switches, Set<String> enrolled) {
        Map<String, Boolean> out = new HashMap<>();
        for (Map.Entry<String, Boolean> entry : switches.entrySet()) {
            if (enrolled.contains(entry.getKey())) {
                out.put(entry.getKey(), entry.getValue());
            }
        }
        return out;
    }

    private static TreeSet<String> halted(Map<String, Boolean> switches, UnaryOperator<String> label) {
        TreeSet<String> out = new TreeSet<>();
        for (Map.Entry<String, Boolean> entry : switches.entrySet()) {
            if (!Boolean.TRUE.equals(entry.getValue())) {
                out.add(label.apply(entry.getKey()));
            }
        }
        return out;
    }

    private static List<String> capped(TreeSet<String> sorted) {
        List<String> out = new ArrayList<>(Math.min(sorted.size(), MAX_LISTED));
        for (String item : sorted) {
            if (out.size() == MAX_LISTED) {
                break;
            }
            out.add(item);
        }
        return out;
    }
}
