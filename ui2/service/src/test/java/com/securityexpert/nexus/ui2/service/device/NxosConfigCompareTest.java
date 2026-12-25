package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

/** The line comparison of two versions: order kept, the per-read headers ignored, only masked text in the result. */
class NxosConfigCompareTest {

    private static NxosConfigCompare.Result compare(String from, String to) {
        return NxosConfigCompare.compare(NxosConfigMasker.mask(from), NxosConfigMasker.mask(to));
    }

    private static List<String> changes(NxosConfigCompare.Result result) {
        return result.changes().stream().map(c -> (c.added() ? "+ " : "- ") + c.line().number() + " " + c.line().text()).toList();
    }

    @Test
    void addedAndRemovedLinesComeInOrderAndTheReadTimeIsNoChange() {
        NxosConfigCompare.Result result = compare(
                "!Time: one\ninterface Ethernet1/1\n  description A\n  shutdown\ninterface Ethernet1/2\n",
                "!Time: two\ninterface Ethernet1/1\n  description B\n  shutdown\ninterface Ethernet1/2\n  mtu 9216\n");

        assertTrue(result.ordered());
        assertEquals(List.of("- 3   description A", "+ 3   description B", "+ 6   mtu 9216"), changes(result));
        assertTrue(compare("!Time: one\nversion 1\n", "!Time: two\nversion 1\n").changes().isEmpty());
        assertTrue(compare("", "").changes().isEmpty());
        assertEquals(List.of("+ 1 version 1"), changes(compare("", "version 1\n")));
        assertEquals(List.of("- 1 version 1"), changes(compare("version 1\n", "")));
    }

    @Test
    void aChangedSecretShowsAsTwoLinesThatReadTheSame() {
        String before = "snmp-server community " + NxosConfigMaskerTest.SECRET + " group network-operator\n";
        String after = "snmp-server community " + NxosConfigMaskerTest.HEX + " group network-operator\n";
        NxosConfigCompare.Result result = compare(before, after);

        assertEquals(List.of("- 1 snmp-server community <withheld> group network-operator",
                "+ 1 snmp-server community <withheld> group network-operator"), changes(result));
        String all = result.toString();
        assertFalse(all.contains(NxosConfigMaskerTest.SECRET));
        assertFalse(all.contains(NxosConfigMaskerTest.HEX));
    }

    @Test
    void theEditScriptTurnsOneSideIntoTheOther() {
        java.util.Random random = new java.util.Random(7);
        for (int round = 0; round < 200; round++) {
            List<String> a = lines(random);
            List<String> b = lines(random);
            NxosConfigCompare.Result result = compare(String.join("\n", a), String.join("\n", b));
            java.util.Set<Integer> removed = result.changes().stream().filter(c -> !c.added())
                    .map(c -> c.line().number()).collect(Collectors.toSet());
            java.util.Set<Integer> added = result.changes().stream().filter(NxosConfigCompare.Change::added)
                    .map(c -> c.line().number()).collect(Collectors.toSet());
            List<String> keptA = IntStream.range(0, a.size()).filter(i -> !removed.contains(i + 1)).mapToObj(a::get).toList();
            List<String> keptB = IntStream.range(0, b.size()).filter(i -> !added.contains(i + 1)).mapToObj(b::get).toList();
            assertEquals(keptA, keptB, "round " + round);
        }
    }

    private static List<String> lines(java.util.Random random) {
        return IntStream.range(0, random.nextInt(12)).mapToObj(i -> "vlan " + random.nextInt(4)).toList();
    }

    @Test
    void versionsThatDifferTooMuchAreListedWithoutOrder() {
        String from = IntStream.range(0, 2000).mapToObj(i -> "vlan " + i).collect(Collectors.joining("\n"));
        String to = IntStream.range(0, 2000).mapToObj(i -> "vlan " + (i + 10_000)).collect(Collectors.joining("\n"));
        NxosConfigCompare.Result result = compare(from, to);

        assertFalse(result.ordered());
        assertEquals(4000, result.changes().size());
    }
}
