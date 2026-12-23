package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;

/**
 * What an enrolled direct-syslog source is, and which parsed frames may come from it
 * ({@code PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md}). A manager (Panorama, FortiManager) is enrolled
 * separately from a firewall (Palo Alto, FortiGate): a frame of another vendor or of the other role is a
 * {@code VENDOR_MISMATCH}. The words are stored ({@code event_intake_source.vendor}, {@code policy_change_event.vendor}).
 */
public enum SourceVendor {
    /** Check Point management server or Domain Log Exporter. */
    CHECK_POINT(Vendor.CHECK_POINT),
    /** Palo Alto firewall: its own {@code commit} only, never a Panorama push. */
    PALO_ALTO(Vendor.PALO_ALTO),
    /** Panorama: its own {@code commit} and a push ({@code commit-all}). */
    PANORAMA(Vendor.PALO_ALTO),
    FORTIGATE(Vendor.FORTIGATE),
    FORTIMANAGER(Vendor.FORTIMANAGER),
    CISCO_ASA(Vendor.CISCO_ASA);

    private final Vendor parsedVendor;

    SourceVendor(Vendor parsedVendor) {
        this.parsedVendor = parsedVendor;
    }

    /** Whether a frame the parser read as {@code parsed} / {@code eventClass} may come from a source of this kind. */
    public boolean accepts(Vendor parsed, EventClass eventClass) {
        if (parsed != parsedVendor) {
            return false;
        }
        return this != PALO_ALTO || eventClass == EventClass.CONFIG_COMMITTED;
    }

    /** Only Check Point events may move a trigger scope: no trigger exists for the other vendors (PO 2026-12-23). */
    public boolean mayMoveTriggerScope() {
        return this == CHECK_POINT;
    }

    /** The word of {@code text} (exact, upper case), or {@code null}. */
    public static SourceVendor fromWord(String text) {
        for (SourceVendor vendor : values()) {
            if (vendor.name().equals(text)) {
                return vendor;
            }
        }
        return null;
    }
}
