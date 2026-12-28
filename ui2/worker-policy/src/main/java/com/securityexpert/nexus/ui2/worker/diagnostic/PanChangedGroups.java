package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Which Panorama device groups the changes of one config-log read touched (contract draft
 * {@code POLICY_READ_ONLY_WHAT_CHANGED_CONTRACT_DRAFT_2026_12_28.md}, lane 6). Either a set of opaque group references or
 * NOT_DETERMINED with a fixed reason. <b>Not wired to any read</b>: nothing decides what to read from it yet.
 *
 * <p>Limits a later reader of this type must keep: the set covers only the entries of this one read (since the stored
 * cursor), not since the last policy read; it names the group a change was made in, not the groups below it; after a
 * rename it holds the old name's reference, so a reference that matches no listed group must count as doubt.</p>
 *
 * @param groupRefs the device-group references, as the policy collection computes them; empty when NOT_DETERMINED, and
 *        empty when determined and the read held no change
 * @param reason null when determined
 */
public record PanChangedGroups(Set<String> groupRefs, Reason reason) {
    /**
     * NOT_READ: the log was off or the read failed. FIRST_READ: no stored cursor, so only the newest entries were seen.
     * LOG_UNFINISHED: more entries remain than were read. The others: at least one change named no single device group.
     */
    public enum Reason { NOT_READ, FIRST_READ, LOG_UNFINISHED, NO_PATH, OTHER_FORM, SHARED, TEMPLATE }

    /** The two commands that change no configuration (commit and push). */
    private static final Set<String> NOT_A_CHANGE = Set.of("commit", "commit-all");

    public PanChangedGroups {
        groupRefs = reason == null ? Set.copyOf(groupRefs) : Set.of();
    }

    /** True when every change of the read named its device group. */
    public boolean determined() { return reason == null; }

    static PanChangedGroups notDetermined(Reason reason) { return new PanChangedGroups(Set.of(), reason); }

    /** The groups of a complete read. One change that names no single device group makes the whole answer NOT_DETERMINED. */
    static PanChangedGroups of(String sourceId, List<PanLogPage.Entry> entries) {
        Set<String> refs = new HashSet<>();
        PanRuleRef.Unnamed first = null;
        for (PanLogPage.Entry entry : entries) {
            Optional<PanRuleRef.DeviceGroup> change = change(PanLogRedactor.redact("pan_config", entry.fields()).fields());
            if (change.isEmpty()) continue;
            PanRuleRef.Unnamed unnamed = change.get().unnamed();
            if (unnamed == null) refs.add(PolicySnapshot.ref(sourceId, "device-group", change.get().name()));
            else if (first == null || unnamed.compareTo(first) < 0) first = unnamed;
        }
        return first == null ? new PanChangedGroups(refs, null) : notDetermined(Reason.valueOf(first.name()));
    }

    /**
     * The device group of one entry (redacted fields), or empty for a commit or push. A command that is not one of the
     * documented change commands (for example a multi-clone, which may write into another group than its path names) is
     * not proven to stay where its path points, so it is {@code OTHER_FORM}.
     */
    static Optional<PanRuleRef.DeviceGroup> change(Map<String, String> fields) {
        String command = fields.getOrDefault("cmd", "").strip().toLowerCase(java.util.Locale.ROOT);
        if (NOT_A_CHANGE.contains(command)) return Optional.empty();
        if (!PanoramaConfigLogReader.CHANGE_COMMANDS.contains(command))
            return Optional.of(PanRuleRef.DeviceGroup.unnamed(PanRuleRef.Unnamed.OTHER_FORM));
        return Optional.of(PanRuleRef.deviceGroup(PanoramaConfigLogReader.fullPath(fields)));
    }
}
