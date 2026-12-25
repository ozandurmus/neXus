package com.securityexpert.nexus.ui2.worker.inventory.f5;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Answer.Entry;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;

/**
 * S8, S9 and S10 before their parsers are validated (F5_REGULAR_READ_CONTRACT_2026_12_25.md sections 7 and 9, lane R10): how
 * many objects the answer lists, and nothing of them. No name or property leaves this class.
 */
public final class F5ObjectCounts {
    private F5ObjectCounts() {}

    public static F5Read<Integer> pools(String answer) {
        return count(answer, "ltm", "pool");
    }

    public static F5Read<Integer> snatPools(String answer) {
        return count(answer, "ltm", "snatpool");
    }

    public static F5Read<Integer> snatTranslations(String answer) {
        return count(answer, "ltm", "snat-translation");
    }

    private static F5Read<Integer> count(String answer, String... component) {
        F5Read<List<Entry>> read = F5Answer.objects(answer, component);
        if (!read.read()) return F5Read.notRead(read.state());
        Set<NitroName> seen = new HashSet<>();
        boolean distinct = read.value().stream().map(F5Answer::name).allMatch(name -> name != null && seen.add(name));
        return distinct ? F5Read.of(read.value().size()) : F5Read.notRead(State.MALFORMED);
    }
}
