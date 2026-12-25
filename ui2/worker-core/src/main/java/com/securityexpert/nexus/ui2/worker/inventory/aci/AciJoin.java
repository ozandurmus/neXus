package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.worker.inventory.aci.AciObjects.FilterEntry;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciObjects.Identified;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciValue.Unknown;

/**
 * Joins between reads, in memory, by {@code dn} only: a relation {@code tDn} equals the target's {@code dn}, or one object's
 * {@code dn} contains the other's (the model containment). Never by name or address. A target read that is not usable gives
 * {@code TARGET_NOT_READ}.
 */
public final class AciJoin<T extends Identified> {
    private final boolean read;
    private final Map<String, T> byDn = new HashMap<>();

    private AciJoin(AciRead<T> source) {
        this.read = source.usable();
        for (T object : source.objects()) {
            if (object.dn().known()) byDn.put(object.dn().value().raw(), object);
        }
    }

    public static <T extends Identified> AciJoin<T> on(AciRead<T> read) { return new AciJoin<>(read); }

    /** The object a relation {@code tDn} names (BD of an EPG, VRF of a BD, contract, redirect policy). */
    public AciValue<T> target(AciValue<AciOpaque> tDn) {
        if (!tDn.known()) return AciValue.unknown(tDn.reason());
        if (!read) return AciValue.unknown(Unknown.TARGET_NOT_READ);
        T found = byDn.get(tDn.value().raw());
        return found == null ? AciValue.unknown(Unknown.TARGET_NOT_FOUND) : AciValue.of(found);
    }

    /** The nearest object that contains {@code child} (L3Out of an external EPG, interface or route; VRF of a vzAny). */
    public AciValue<T> owner(AciValue<AciOpaque> child) {
        if (!child.known()) return AciValue.unknown(child.reason());
        if (!read) return AciValue.unknown(Unknown.TARGET_NOT_READ);
        for (String dn = parent(child.value().raw()); dn != null; dn = parent(dn)) {
            T found = byDn.get(dn);
            if (found != null) return AciValue.of(found);
        }
        return AciValue.unknown(Unknown.TARGET_NOT_FOUND);
    }

    /**
     * The entries directly under a filter {@code tDn} (A9 reads entries, not filters). No entry found is UNKNOWN, not an empty
     * filter.
     */
    public static AciValue<List<FilterEntry>> entries(AciValue<AciOpaque> filter, AciRead<FilterEntry> entries) {
        if (!filter.known()) return AciValue.unknown(filter.reason());
        if (!entries.usable()) return AciValue.unknown(Unknown.TARGET_NOT_READ);
        List<FilterEntry> found = new ArrayList<>();
        for (FilterEntry entry : entries.objects()) {
            if (entry.dn().known() && filter.value().raw().equals(parent(entry.dn().value().raw()))) found.add(entry);
        }
        return found.isEmpty() ? AciValue.unknown(Unknown.TARGET_NOT_FOUND) : AciValue.of(List.copyOf(found));
    }

    /** The {@code dn} up to the last {@code /} outside brackets ({@code rt-[192.0.2.0/24]} is one part). */
    public static String parent(String dn) {
        int depth = 0;
        for (int i = dn.length() - 1; i >= 0; i--) {
            char c = dn.charAt(i);
            if (c == ']') depth++;
            else if (c == '[') depth--;
            else if (c == '/' && depth == 0) return dn.substring(0, i);
        }
        return null;
    }
}
