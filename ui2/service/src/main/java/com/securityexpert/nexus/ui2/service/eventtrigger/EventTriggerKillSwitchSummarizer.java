package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.UnaryOperator;

/**
 * Maps a kill-switch {@link SettingsSnapshot} to the read-only shape the operator screen reads
 * ({@code eventTriggerModel.ts} {@code EventTriggerKillSwitchSummary}; PO record 2026-11-26 Q6 safeguard 4).
 *
 * <p>A {@code null} snapshot or one with an unreadable map is never "enabled": it gives
 * {@code failClosedUnknown = true} and {@code globalEnabled = false}. A vendor or source whose switch is anything
 * but an explicit {@code true} is listed as halted, matching {@link EventTriggerKillSwitch#evaluate}. Halted lists
 * are capped; the number left out is carried in {@code haltedVendorsMore} / {@code haltedSourcesMore}.</p>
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
        if (snapshot == null || !snapshot.isReadable()) {
            return unreadable();
        }
        TreeSet<String> vendors = halted(snapshot.vendorEnabled(), UnaryOperator.identity());
        TreeSet<String> sources = halted(snapshot.eventSourceEnabled(), sourceLabel);
        return new Summary(
                snapshot.globalEnabled(),
                capped(vendors), Math.max(0, vendors.size() - MAX_LISTED),
                capped(sources), Math.max(0, sources.size() - MAX_LISTED),
                false);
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
