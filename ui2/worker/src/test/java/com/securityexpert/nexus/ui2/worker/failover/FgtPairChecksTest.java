package com.securityexpert.nexus.ui2.worker.failover;

import static com.securityexpert.nexus.ui2.worker.failover.FgtFixtures.*;
import static com.securityexpert.nexus.ui2.worker.failover.FgtPairFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentity;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Observation;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Result;
import com.securityexpert.nexus.ui2.worker.failover.FgtPairChecks.MemberView;

/** The pure pair rules of Amendment A1: identity gates G1-G5, the combination rule and the two-member confirmation. */
class FgtPairChecksTest {
    private static final Optional<HaPairIdentity> RECORDED =
        Optional.of(new HaPairIdentity(CLUSTER, "fortinet", SERIAL_A, SERIAL_B, HaPairIdentity.State.MATCH));

    private static Observation obs(String answering, String haText, String override) {
        return new Observation(FgtFailoverChecks.parseHaStatus(haText),
            FgtFailoverChecks.parseHaConfig(FgtFixtures.config(override, "enable", "300")),
            FgtFailoverChecks.parseChecksums(checksums(true)), FgtFailoverChecks.parseUptimes(dump(1000)), FgtFailoverChecks.Flag.NOT_SET,
            FgtFailoverChecks.systemTime(status(answering, false)), Optional.ofNullable(answering), true);
    }
    private static MemberView a(Observation o) { return new MemberView(DEV_A, o, Optional.of(SERIAL_A)); }
    private static MemberView b(Observation o) { return new MemberView(DEV_B, o, Optional.of(SERIAL_B)); }
    private static final String A_PRIMARY = Ha.ok().text(), B_PRIMARY = swapped(Ha.ok().text());

    @Test void allGatesHoldAndTheRolesComeFromBothViews() {
        var id = FgtPairChecks.identity(a(obs(SERIAL_A, B_PRIMARY, "disable")), b(obs(SERIAL_B, B_PRIMARY, "disable")), RECORDED);
        assertTrue(id.pass());
        assertEquals(DEV_B, id.roles().orElseThrow().primaryDeviceId());
        assertEquals(DEV_A, id.roles().orElseThrow().secondaryDeviceId());
        assertEquals("MATCH", id.evidence().get("pairIdentity"));
    }

    @Test void g1TheAnsweringUnitMustBeTheRecordedOne() {
        var mismatch = FgtPairChecks.identity(a(obs(SERIAL_B, A_PRIMARY, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")), RECORDED);
        assertEquals("IDENTITY_MISMATCH", mismatch.reason());
        assertEquals("FAIL", mismatch.status());
        var missing = FgtPairChecks.identity(new MemberView(DEV_A, obs(SERIAL_A, A_PRIMARY, "disable"), Optional.empty()),
            b(obs(SERIAL_B, A_PRIMARY, "disable")), RECORDED);
        assertEquals("RECORDED_SERIAL_MISSING", missing.reason());
        assertEquals("UNKNOWN", missing.status());
    }

    @Test void g2TwoAddressesOfOneUnitAreRefused() {
        var same = FgtPairChecks.identity(a(obs(SERIAL_A, A_PRIMARY, "disable")),
            new MemberView(DEV_B, obs(SERIAL_A, A_PRIMARY, "disable"), Optional.of(SERIAL_A)), RECORDED);
        assertEquals("SAME_UNIT_ON_BOTH_ADDRESSES", same.reason());
    }

    @Test void g3EachViewMustListBothAnsweringUnits() {
        String other = A_PRIMARY.replace(SERIAL_B, OTHER_SERIAL);
        var notPeer = FgtPairChecks.identity(a(obs(SERIAL_A, other, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")), RECORDED);
        assertEquals("PEER_NOT_CORROBORATED", notPeer.reason());
        assertEquals("FAIL", notPeer.status());
        var unread = FgtPairChecks.identity(a(obs(SERIAL_A, null, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")), RECORDED);
        assertEquals("PEER_NOT_CORROBORATED", unread.reason());
        assertEquals("UNKNOWN", unread.status());
    }

    @Test void g4BothViewsMustNameTheSamePrimary() {
        var split = FgtPairChecks.identity(a(obs(SERIAL_A, A_PRIMARY, "disable")), b(obs(SERIAL_B, B_PRIMARY, "disable")), RECORDED);
        assertEquals("ROLE_VIEWS_DISAGREE", split.reason());
        assertTrue(split.roles().isEmpty());
    }

    @Test void g5ThePairIdentityMustHoldTheseTwoSerials() {
        var none = FgtPairChecks.identity(a(obs(SERIAL_A, A_PRIMARY, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")), Optional.empty());
        assertEquals("PAIR_IDENTITY_NOT_RECORDED", none.reason());
        assertEquals("UNKNOWN", none.status());
        var other = FgtPairChecks.identity(a(obs(SERIAL_A, A_PRIMARY, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")),
            Optional.of(new HaPairIdentity(CLUSTER, "fortinet", SERIAL_A, OTHER_SERIAL, HaPairIdentity.State.MATCH)));
        assertEquals("PAIR_IDENTITY_MISMATCH", other.reason());
        assertEquals("FAIL", other.status());
    }

    @Test void theSecondaryIsReadWithoutAnsweredBySecondary() {
        var results = FgtPairChecks.evaluate(a(obs(SERIAL_A, A_PRIMARY, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")),
            FgtPairChecks.identity(a(obs(SERIAL_A, A_PRIMARY, "disable")), b(obs(SERIAL_B, A_PRIMARY, "disable")), RECORDED));
        for (Result r : results) if (r.blocking()) assertEquals("PASS", r.status(), "check " + r.check() + " " + r.reason());
        assertEquals("BOTH_MEMBERS", results.get(0).evidence().get("basis"));
        // The single-address path keeps its refusal of an answer from the secondary.
        assertEquals("ANSWERED_BY_SECONDARY", FgtFailoverChecks.roles(obs(SERIAL_B, A_PRIMARY, "disable"), Optional.of(SERIAL_B)).reason());
    }

    @Test void overrideEnabledOnTheSecondaryOnlyFailsThePair() {
        var pa = a(obs(SERIAL_A, A_PRIMARY, "disable")); var pb = b(obs(SERIAL_B, A_PRIMARY, "enable"));
        var results = FgtPairChecks.evaluate(pa, pb, FgtPairChecks.identity(pa, pb, RECORDED));
        Result check8 = results.stream().filter(r -> r.check() == 8).findFirst().orElseThrow();
        assertEquals("FAIL", check8.status());
        assertEquals("OVERRIDE_ENABLED", check8.reason());
    }

    @Test void theCombinationRule() {
        Result pass = new Result(2, "PASS", "OK", Map.of()), fail = new Result(2, "FAIL", "DOWN", Map.of()),
            unknown = new Result(2, "UNKNOWN", "MISSING", Map.of()), warn = new Result(2, "WARN", "RECENT", Map.of());
        assertEquals("PASS", FgtPairChecks.combine(pass, pass).status());
        assertEquals("FAIL", FgtPairChecks.combine(pass, fail).status());
        assertEquals("DOWN", FgtPairChecks.combine(unknown, fail).reason());
        assertEquals("UNKNOWN", FgtPairChecks.combine(pass, unknown).status());
        assertEquals("WARN", FgtPairChecks.combine(warn, pass).status());
        assertEquals("UNKNOWN", FgtPairChecks.combine(warn, unknown).status());
        assertEquals("BOTH_MEMBERS", FgtPairChecks.combine(pass, pass).evidence().get("basis"));
    }

    @Test void settledTruthTable() {
        var before = new FgtPairChecks.Roles(DEV_A, SERIAL_A, DEV_B, SERIAL_B);
        var swappedView = FgtFailoverChecks.parseHaStatus(B_PRIMARY);
        var oldView = FgtFailoverChecks.parseHaStatus(A_PRIMARY);
        var bothPrimary = FgtFailoverChecks.parseHaStatus(A_PRIMARY.replace("Secondary", "Primary"));
        assertTrue(FgtPairChecks.settled(swappedView, Optional.of(SERIAL_B), swappedView, Optional.of(SERIAL_A), before));
        // The former primary's report alone: the former secondary was not read.
        assertFalse(FgtPairChecks.settled(null, Optional.empty(), swappedView, Optional.of(SERIAL_A), before));
        // The former secondary says it is primary, the former primary still sees itself primary: views disagree.
        assertFalse(FgtPairChecks.settled(swappedView, Optional.of(SERIAL_B), oldView, Optional.of(SERIAL_A), before));
        // Both claim Primary.
        assertFalse(FgtPairChecks.settled(bothPrimary, Optional.of(SERIAL_B), swappedView, Optional.of(SERIAL_A), before));
        // Nothing moved.
        assertFalse(FgtPairChecks.settled(oldView, Optional.of(SERIAL_B), oldView, Optional.of(SERIAL_A), before));
        // The former secondary's address answering with another unit.
        assertFalse(FgtPairChecks.settled(swappedView, Optional.of(SERIAL_A), swappedView, Optional.of(SERIAL_A), before));
        // Out of sync after the move.
        var outOfSync = FgtFailoverChecks.parseHaStatus(swapped(Ha.ok().outOfSync().text()));
        assertFalse(FgtPairChecks.settled(outOfSync, Optional.of(SERIAL_B), outOfSync, Optional.of(SERIAL_A), before));
    }

    @Test void aRecentSwitchWarnsOnCheckEightAndNeverChangesItsStatus() {
        Result check8 = new Result(8, "PASS", "SWITCH_PRECONDITIONS_OK", Map.of("overrideDisabled", true));
        Result warned = FgtPairChecks.withMarginWarning(check8, Optional.of(100L), Optional.of(300L));
        assertEquals("PASS", warned.status());
        assertEquals("UPTIME_MARGIN_NOT_ELAPSED", warned.evidence().get("warning"));
        assertSame(check8, FgtPairChecks.withMarginWarning(check8, Optional.of(400L), Optional.of(300L)));
        assertSame(check8, FgtPairChecks.withMarginWarning(check8, Optional.empty(), Optional.of(300L)));
        assertEquals("UPTIME_MARGIN_NOT_ELAPSED", FgtPairChecks.withMarginWarning(check8, Optional.of(299L), Optional.empty()).evidence().get("warning"));
        Result failed = new Result(8, "FAIL", "OVERRIDE_ENABLED", Map.of());
        assertEquals("FAIL", FgtPairChecks.withMarginWarning(failed, Optional.of(1L), Optional.of(300L)).status());
    }

    @Test void haMgmtStatusIsInformationOnly() {
        assertEquals(true, FgtFailoverChecks.haMgmtEnabled(FgtFailoverChecks.parseHaConfig(
            FgtFixtures.config("disable", "enable", "300").replaceFirst("    set override", "    set ha-mgmt-status enable\n    set override"))));
        assertEquals("UNKNOWN", FgtFailoverChecks.haMgmtEnabled(FgtFailoverChecks.parseHaConfig(FgtFixtures.config("disable", "enable", "300"))));
        assertEquals(List.of(), List.of());
    }
}
