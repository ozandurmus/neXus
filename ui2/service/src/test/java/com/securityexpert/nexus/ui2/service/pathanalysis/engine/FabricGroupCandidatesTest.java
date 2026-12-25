package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.BLOCKED;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.PERMITTED;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.UNKNOWN;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Side.BRIDGE_DOMAIN;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Side.EITHER;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Side.L3OUT;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decision;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Candidates;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.HopAnswer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricGroupCandidates.Side;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.BridgeDomain;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.ExternalPrefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;

/** Candidate groups of one side (ACI-contracts amendment 2026-12-25 §3.2, lane L3). Synthetic keys only. */
class FabricGroupCandidatesTest {

    // ---- bridge domain side ---------------------------------------------------------------------------------------

    @Test
    void twoEpgsOnOneBridgeDomainAreBothCandidates() {
        Fabric fabric = new Fabric().domain(List.of("192.0.2.64/27"), "web", "db");
        assertGroups(List.of("db", "web"), fabric.of(BRIDGE_DOMAIN, "192.0.2.70"));
    }

    @Test
    void aNarrowerEpgSubnetDropsNoSibling() {
        // The /28 is stored on one EPG; it identifies the bridge domain and nothing more.
        Fabric fabric = new Fabric().domain(List.of("192.0.2.64/27", "192.0.2.64/28"), "web", "db");
        assertGroups(List.of("db", "web"), fabric.of(BRIDGE_DOMAIN, "192.0.2.70"));
    }

    @Test
    void theLongestBridgeDomainNetworkWinsAndAnotherVrfsDoesNotCount() {
        Fabric fabric = new Fabric().domain(List.of("192.0.2.0/24"), "wide").domain(List.of("192.0.2.64/27"), "web");
        fabric.domains.add(new BridgeDomain("other", List.of("192.0.2.64/30"), List.of("foreign")));
        assertGroups(List.of("web"), fabric.of(BRIDGE_DOMAIN, "192.0.2.65"));
    }

    @Test
    void noNetworkOrNoEpgIsNotFound() {
        assertUnknown(FABRIC_GROUP_NOT_FOUND, new Fabric().of(BRIDGE_DOMAIN, "192.0.2.70"));
        assertUnknown(FABRIC_GROUP_NOT_FOUND,
                new Fabric().domain(List.of("192.0.2.64/27")).of(BRIDGE_DOMAIN, "192.0.2.70"));
    }

    // ---- external side --------------------------------------------------------------------------------------------

    @Test
    void theLongestExternalPrefixWinsAcrossL3Outs() {
        Fabric fabric = new Fabric().external("out-a", "198.51.100.0/24").external("out-b", "198.51.100.0/26")
                .external("out-c", "198.51.100.0/26");
        assertGroups(List.of("out-b", "out-c"), fabric.of(L3OUT, "198.51.100.20"));
        assertGroups(List.of("out-a"), fabric.of(L3OUT, "198.51.100.200"));
    }

    @Test
    void theDefaultPrefixIsAGroupOnlyWhilePreferredGroupIsOff() {
        assertGroups(List.of("all"), new Fabric().external("all", "0.0.0.0/0").of(L3OUT, "198.51.100.20"));
        for (String preferred : List.of("yes", "unknown")) {
            Fabric fabric = new Fabric().external("all", "0.0.0.0/0");
            fabric.preferred = preferred;
            assertUnknown(FABRIC_CONTRACT_NOT_EVALUABLE, fabric.of(L3OUT, "198.51.100.20"));
        }
        Fabric noSwitch = new Fabric().external("all", "0.0.0.0/0");
        noSwitch.preferred = null;
        assertUnknown(FABRIC_CONTRACT_NOT_EVALUABLE, noSwitch.of(L3OUT, "198.51.100.20"));
    }

    @Test
    void anUnknownFlagOnALongerOrEqualPrefixMakesTheSideUnknown() {
        Fabric longer = new Fabric().external("a", "198.51.100.0/24").unknownFlag("b", "198.51.100.0/26");
        assertUnknown(FABRIC_CONTRACT_NOT_EVALUABLE, longer.of(L3OUT, "198.51.100.20"));
        Fabric equal = new Fabric().external("a", "198.51.100.0/24").unknownFlag("b", "198.51.100.0/24");
        assertUnknown(FABRIC_CONTRACT_NOT_EVALUABLE, equal.of(L3OUT, "198.51.100.20"));
        Fabric shorter = new Fabric().external("a", "198.51.100.0/24").unknownFlag("b", "198.0.0.0/8");
        assertGroups(List.of("a"), shorter.of(L3OUT, "198.51.100.20"));
    }

    @Test
    void noExternalPrefixIsNotFound() {
        assertUnknown(FABRIC_GROUP_NOT_FOUND,
                new Fabric().external("a", "198.51.100.0/24").of(L3OUT, "203.0.113.10"));
    }

    // ---- which side ------------------------------------------------------------------------------------------------

    @Test
    void aBridgeDomainAddressEnteringOnAnL3OutIsExternal() {
        Fabric fabric = new Fabric().domain(List.of("192.0.2.64/27"), "web").external("in", "192.0.2.0/24");
        assertGroups(List.of("in"), fabric.of(L3OUT, "192.0.2.70"));
        assertGroups(List.of("web"), fabric.of(BRIDGE_DOMAIN, "192.0.2.70"));
        assertGroups(List.of("web", "in"), fabric.of(EITHER, "192.0.2.70"));
    }

    @Test
    void eitherSideKeepsAnUnknownThatIsNotAMissingGroup() {
        Fabric fabric = new Fabric().domain(List.of("192.0.2.64/27"), "web").unknownFlag("in", "192.0.2.0/24");
        assertUnknown(FABRIC_CONTRACT_NOT_EVALUABLE, fabric.of(EITHER, "192.0.2.70"));
        assertGroups(List.of("web"),
                new Fabric().domain(List.of("192.0.2.64/27"), "web").of(EITHER, "192.0.2.70"));
        assertUnknown(FABRIC_GROUP_NOT_FOUND, new Fabric().of(EITHER, "192.0.2.70"));
    }

    @Test
    void classesNeverReadAreNotEmptyClasses() {
        Fabric fabric = new Fabric().domain(List.of("192.0.2.64/27"), "web").external("in", "192.0.2.0/24");
        fabric.domainsRead = false;
        assertUnknown(FABRIC_CONTRACT_NOT_READ, fabric.of(BRIDGE_DOMAIN, "192.0.2.70"));
        assertUnknown(FABRIC_CONTRACT_NOT_READ, fabric.of(EITHER, "192.0.2.70"));
        fabric.domainsRead = true;
        fabric.externalsRead = false;
        assertUnknown(FABRIC_CONTRACT_NOT_READ, fabric.of(L3OUT, "192.0.2.70"));
    }

    // ---- pairs -----------------------------------------------------------------------------------------------------

    @Test
    void pairsThatAgreeGiveTheHopsAnswer() {
        HopAnswer permitted = FabricGroupCandidates.answer(candidates("web", "db"), candidates("app"),
                (s, d) -> Decision.of(PERMITTED, null));
        assertAnswer(PERMITTED, null, permitted);
        assertEquals(List.of("web>app", "db>app"),
                permitted.pairs().stream().map(p -> p.source() + ">" + p.destination()).toList());
        assertAnswer(BLOCKED, FABRIC_CONTRACT_DENY, FabricGroupCandidates.answer(candidates("web", "db"),
                candidates("app"), (s, d) -> Decision.of(BLOCKED, FABRIC_CONTRACT_DENY)));
        assertAnswer(BLOCKED, FABRIC_CONTRACT_NO_PERMIT,
                FabricGroupCandidates.answer(candidates("web", "db"), candidates("app"), (s, d) -> Decision.of(BLOCKED,
                        s.equals("web") ? FABRIC_CONTRACT_DENY : FABRIC_CONTRACT_NO_PERMIT)));
    }

    @Test
    void pairsThatDifferAreAmbiguous() {
        HopAnswer hop = FabricGroupCandidates.answer(candidates("web", "db"), candidates("app"),
                (s, d) -> s.equals("web") ? Decision.of(PERMITTED, null)
                        : Decision.of(BLOCKED, FABRIC_CONTRACT_NO_PERMIT));
        assertAnswer(UNKNOWN, FABRIC_GROUP_AMBIGUOUS, hop);
        assertEquals(2, hop.pairs().size());
    }

    @Test
    void anUnknownSideAsksNoPair() {
        HopAnswer hop = FabricGroupCandidates.answer(candidates("web"),
                Candidates.unknown(FABRIC_GROUP_NOT_FOUND), (s, d) -> {
                    throw new AssertionError("no pair to ask");
                });
        assertAnswer(UNKNOWN, FABRIC_GROUP_NOT_FOUND, hop);
        assertEquals(List.of(), hop.pairs());
    }

    private static Candidates candidates(String... groups) {
        return new Candidates(List.of(groups), null);
    }

    private static void assertGroups(List<String> expected, Candidates actual) {
        assertEquals(new Candidates(expected, null), actual);
    }

    private static void assertUnknown(String reason, Candidates actual) {
        assertEquals(Candidates.unknown(reason), actual);
    }

    private static void assertAnswer(Answer answer, String reason, HopAnswer actual) {
        assertEquals(answer, actual.answer());
        assertEquals(reason, actual.reason());
    }

    private static final class Fabric {
        private final List<BridgeDomain> domains = new ArrayList<>();
        private final List<ExternalPrefix> prefixes = new ArrayList<>();
        private final List<Group> groups = new ArrayList<>();
        private String preferred = "no";
        private boolean domainsRead = true;
        private boolean externalsRead = true;

        Fabric domain(List<String> networks, String... epgs) {
            domains.add(new BridgeDomain("vrf", networks, List.of(epgs)));
            return this;
        }

        Fabric external(String group, String network) {
            return prefix(group, network, false);
        }

        Fabric unknownFlag(String group, String network) {
            return prefix(group, network, true);
        }

        private Fabric prefix(String group, String network, boolean unknown) {
            groups.add(new Group(group, GroupKind.EXTERNAL_EPG, "vrf", "no", List.of(network)));
            prefixes.add(new ExternalPrefix(group, network, unknown));
            return this;
        }

        Candidates of(Side side, String address) {
            List<Group> all = new ArrayList<>(groups);
            if (preferred != null) {
                all.add(new Group("any", GroupKind.VZANY, "vrf", preferred, List.of()));
            }
            var policy = new FabricModel.Policy(true, true, all, List.of(), Map.of(), List.of(), Map.of(), Map.of(),
                    List.of(), List.of(), Map.of(),
                    new FabricModel.Addressing(domainsRead, externalsRead, domains, prefixes));
            return FabricGroupCandidates.of(policy, "vrf", side,
                    Ipv4Prefix.parseHost(address).orElseThrow().host());
        }
    }
}
