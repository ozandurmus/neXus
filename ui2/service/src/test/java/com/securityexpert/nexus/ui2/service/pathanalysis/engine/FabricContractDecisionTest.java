package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.BLOCKED;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.PARTLY;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.PERMITTED;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decider;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decision;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Pair;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Clause;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.EntryFlags;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.FilterEntry;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/** Rules and decision for one pair (ACI-contracts amendment 2026-12-25 §4, §5, lane L2). Synthetic keys only. */
class FabricContractDecisionTest {

    private static final Tuple WEB_TO_APP = new Tuple("192.0.2.70", "192.0.2.100", "tcp", 443);
    private static final Tuple APP_TO_WEB = new Tuple("192.0.2.100", "192.0.2.70", "tcp", 443);

    // ---- contracts between two groups -----------------------------------------------------------------------------

    @Test
    void noContractBlocks() {
        Decision d = new Fabric().forward();
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, d);
        assertEquals(Set.of(new Decider(false, 21, null, null, false)), d.first());
    }

    @Test
    void aPermitWithReversedPortsPermits() {
        Decision d = new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", https()).forward();
        assertDecision(PERMITTED, null, d);
        assertEquals(Set.of(new Decider(true, 7, "c", "c-BOTH-permit", false)), d.first());
        assertEquals(d.first(), d.reply());
    }

    @Test
    void withoutReversalTheReplyIsBlocked() {
        assertDecision(PARTLY, FABRIC_CONTRACT_RETURN_BLOCKED,
                new Fabric().contract("c", "web", "app").permit("c", "BOTH", "no", https()).forward());
    }

    @Test
    void anUnknownReverseSettingIsUnknownUnlessBothReadingsAgree() {
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                new Fabric().contract("c", "web", "app").permit("c", "BOTH", "unknown", https()).forward());
        assertDecision(PERMITTED, null,
                new Fabric().contract("c", "web", "app").permit("c", "BOTH", "unknown", anyIp()).forward());
    }

    @Test
    void theProviderOpeningToTheConsumerIsPartlyAndBlockedWhenStateful() {
        assertDecision(PARTLY, FABRIC_CONTRACT_SOURCE_PORT_ONLY,
                new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", https()).reverse());
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, new Fabric().contract("c", "web", "app")
                .permit("c", "BOTH", "yes", tcp("443", Set.of("unspecified"), "yes")).reverse());
    }

    @Test
    void anEstablishedOnlyEntryBlocksTheFirstPacket() {
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, new Fabric().contract("c", "web", "app")
                .permit("c", "BOTH", "yes", tcp("443", Set.of("est"), "no")).forward());
    }

    @Test
    void anEntryWithUnstoredFlagsOrAMissingFilterIsUnknown() {
        FilterEntry unstored = new FilterEntry("ip", "6", "unspecified", "unspecified", "443", "443");
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", unstored).forward());
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes").forward());
    }

    @Test
    void anUnresolvedRelationAndAnUnreadPolicyAreUnknown() {
        Fabric unresolved = new Fabric();
        unresolved.relations.add(new FabricModel.Relation("web", false, null));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_READ, unresolved.forward());
        Fabric unread = new Fabric();
        unread.complete = false;
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_READ, unread.forward());
    }

    @Test
    void anUnresolvedRelationOfAnotherGroupIsIgnored() {
        Fabric fabric = new Fabric();
        fabric.relations.add(new FabricModel.Relation("db", false, null));
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, fabric.forward());
    }

    // ---- deny and priority ----------------------------------------------------------------------------------------

    @Test
    void aPairDenyBeatsAPairPermit() {
        Decision d = new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", https())
                .contract("d", "web", "app").deny("d", "default", https()).forward();
        assertDecision(BLOCKED, FABRIC_CONTRACT_DENY, d);
        assertEquals(Set.of(new Decider(false, 7, "d", "d-BOTH-deny", false)), d.first());
    }

    @Test
    void aPairPermitBeatsAVzAnyDeny() {
        assertDecision(PERMITTED, null, new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", https())
                .contract("d", "any", "any").deny("d", "default", https()).forward());
    }

    @Test
    void anUnstoredPriorityOverrideIsUnknownUnlessAllLevelsAgree() {
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_PRIORITY_UNPROVEN, new Fabric().contract("c", "web", "app")
                .permit("c", "BOTH", "yes", https()).contract("d", "any", "any").deny("d", null, https()).forward());
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_PRIORITY_UNPROVEN, new Fabric().contract("c", "web", "app")
                .permit("c", "BOTH", "yes", https()).contract("d", "web", "app").deny("d", "level1", https()).forward());
        // At every level the deny is at or above the VRF-wide any-filter permit (21).
        assertDecision(BLOCKED, FABRIC_CONTRACT_DENY, new Fabric().contract("c", "any", "any")
                .permit("c", "BOTH", "yes", anyIp()).contract("d", "web", "app").deny("d", null, https()).forward());
    }

    @Test
    void aSpecificPermitBeatsADefaultAnyDeny() {
        assertDecision(PERMITTED, null, new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", https())
                .contract("d", "web", "app").deny("d", "default", anyIp()).forward());
    }

    @Test
    void aDenyWithoutAnyPermitBlocks() {
        assertDecision(BLOCKED, FABRIC_CONTRACT_DENY,
                new Fabric().contract("d", "web", "app").deny("d", null, https()).forward());
    }

    // ---- vzAny and scope ------------------------------------------------------------------------------------------

    @Test
    void vzAnyGivesRulesForEveryGroup() {
        Decision d = new Fabric().contract("c", "any", "app").permit("c", "BOTH", "yes", https()).forward();
        assertDecision(PERMITTED, null, d);
        assertEquals(Set.of(new Decider(true, 14, "c", "c-BOTH-permit", false)), d.first());
        assertDecision(PERMITTED, null,
                new Fabric().contract("c", "web", "any").permit("c", "BOTH", "yes", https()).forward());
    }

    @Test
    void theContractScopeDecidesWhetherThereIsARule() {
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, new Fabric().contract("c", "web", "app", "tenant")
                .permit("c", "BOTH", "yes", https()).tenants("t1", "t2").forward());
        assertDecision(PERMITTED, null, new Fabric().contract("c", "web", "app", "tenant")
                .permit("c", "BOTH", "yes", https()).tenants("t1", "t1").forward());
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, new Fabric()
                .contract("c", "any", "any", "application-profile").permit("c", "BOTH", "yes", https()).forward());
    }

    // ---- preferred group ------------------------------------------------------------------------------------------

    @Test
    void preferredGroup() {
        Decision both = new Fabric().preferred("yes", "yes", "yes").forward();
        assertDecision(PERMITTED, null, both);
        assertEquals(Set.of(new Decider(true, 20, null, null, false)), both.first());
        assertDecision(BLOCKED, FABRIC_CONTRACT_DENY, new Fabric().preferred("yes", "yes", "yes")
                .contract("d", "web", "app").deny("d", null, https()).forward());

        Decision one = new Fabric().preferred("yes", "yes", "no").contract("c", "any", "any")
                .permit("c", "BOTH", "yes", anyIp()).forward();
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, one);
        assertEquals(Set.of(new Decider(false, 19, null, null, false)), one.first());
        assertDecision(PERMITTED, null, new Fabric().preferred("yes", "yes", "no").contract("c", "web", "app")
                .permit("c", "BOTH", "yes", https()).forward());

        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, new Fabric().preferred("no", "yes", "yes").forward());
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                new Fabric().preferred("unknown", "yes", "yes").forward());
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                new Fabric().preferred("yes", "yes", "unknown").forward());
        // An unknown membership that cannot change the answer does not.
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, new Fabric().preferred("yes", "no", "unknown").forward());
    }

    // ---- same group and enforcement -------------------------------------------------------------------------------

    @Test
    void sameGroup() {
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, new Fabric().isolation("enforced").same(true));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_READ, new Fabric().isolation("enforced").same(false));
        assertDecision(PERMITTED, null, new Fabric().isolation("unenforced").same(true));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_READ, new Fabric().isolation("unenforced").same(false));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, new Fabric().isolation("UNKNOWN").same(true));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, FabricContractDecision.decide(
                new Fabric().policy(), new Pair("vrf", "enforced", "ext", "ext", true), WEB_TO_APP));
    }

    @Test
    void anUnenforcedVrfPermitsDifferentGroupsAndAnUnknownOneDecidesNothing() {
        Fabric fabric = new Fabric().isolation("enforced");
        assertDecision(PERMITTED, null, fabric.decide("unenforced", "web", "app", WEB_TO_APP));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                fabric.decide("unenforced", "web", "web", WEB_TO_APP));
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE,
                fabric.decide("UNKNOWN", "web", "app", WEB_TO_APP));
    }

    // ---- one-direction terms and graphs ---------------------------------------------------------------------------

    @Test
    void termsThatAgreeUnderBothReadings() {
        FilterEntry[] both = {https(), httpsReply()};
        assertDecision(PERMITTED, null, new Fabric().contract("c", "web", "app").permit("c", "IN", "yes", both)
                .permit("c", "OUT", "yes", both).forward());
    }

    @Test
    void termsThatDifferAreUnknown() {
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, new Fabric().contract("c", "web", "app")
                .permit("c", "IN", "yes", https()).permit("c", "OUT", "yes", httpsReply()).forward());
    }

    @Test
    void aTermFilterWithoutAStoredActionMayBeADeny() {
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, new Fabric().contract("c", "web", "app")
                .clause("c", "IN", "UNKNOWN", "yes", null, false, anyIp())
                .clause("c", "OUT", "UNKNOWN", "yes", null, false, anyIp()).forward());
    }

    @Test
    void aGraphPermitIsMarkedAndAnotherFilterBesideItIsNotOrdered() {
        Decision d = new Fabric().contract("c", "web", "app").permit("c", "BOTH", "yes", https()).graph("c").forward();
        assertDecision(PERMITTED, null, d);
        assertEquals(Set.of(new Decider(true, 7, "c", "c-BOTH-permit", true)), d.first());
        assertDecision(Answer.UNKNOWN, FABRIC_CONTRACT_PRIORITY_UNPROVEN, new Fabric().contract("c", "web", "app")
                .permit("c", "BOTH", "yes", https()).graph("c").contract("p", "web", "app")
                .permit("p", "BOTH", "yes", https()).forward());
    }

    // ---- fixtures -------------------------------------------------------------------------------------------------

    private static void assertDecision(Answer answer, String reason, Decision d) {
        assertEquals(answer + " " + reason, d.answer() + " " + d.reason());
    }

    private static FilterEntry tcp(String port, Set<String> rules, String stateful) {
        return new FilterEntry("ip", "6", "unspecified", "unspecified", port, port,
                new EntryFlags(rules, stateful, "no", "unspecified", "unspecified"));
    }

    private static FilterEntry https() {
        return tcp("443", Set.of("unspecified"), "no");
    }

    private static FilterEntry httpsReply() {
        return new FilterEntry("ip", "6", "443", "443", "unspecified", "unspecified",
                new EntryFlags(Set.of("unspecified"), "no", "no", "unspecified", "unspecified"));
    }

    private static FilterEntry anyIp() {
        return new FilterEntry("unspecified", "unspecified", "unspecified", "unspecified", "unspecified",
                "unspecified", new EntryFlags(Set.of("unspecified"), "no", "no", "unspecified", "unspecified"));
    }

    /** One enforced VRF with the groups web, app, an external group and vzAny. web asks app unless said otherwise. */
    private static final class Fabric {
        final List<FabricModel.Relation> relations = new ArrayList<>();
        final Map<String, FabricModel.Contract> contracts = new LinkedHashMap<>();
        final List<Clause> clauses = new ArrayList<>();
        final Map<String, List<FilterEntry>> filters = new LinkedHashMap<>();
        boolean complete = true;
        private String preferredSwitch = "no";
        private String webPreferred = "no";
        private String appPreferred = "no";
        private String webTenant = "t1";
        private String appTenant = "t1";
        private String isolation = "unenforced";

        Fabric contract(String key, String consumer, String provider) {
            return contract(key, consumer, provider, "context");
        }

        Fabric contract(String key, String consumer, String provider, String scope) {
            contracts.put(key, new FabricModel.Contract(key + "-name", scope));
            relations.add(new FabricModel.Relation(consumer, false, key));
            relations.add(new FabricModel.Relation(provider, true, key));
            return this;
        }

        Fabric permit(String contract, String direction, String reverse, FilterEntry... entries) {
            return clause(contract, direction, "permit", reverse, null, false, entries);
        }

        Fabric deny(String contract, String override, FilterEntry... entries) {
            return clause(contract, "BOTH", "deny", "yes", override, false, entries);
        }

        /** A redirect-capable graph on the contract's permit subject. */
        Fabric graph(String contract) {
            return clause(contract, "BOTH", "permit", "yes", null, true);
        }

        Fabric clause(String contract, String direction, String action, String reverse, String override, boolean graph,
                FilterEntry... entries) {
            String subject = contract + "-" + ("IN".equals(direction) || "OUT".equals(direction) ? "BOTH" : direction)
                    + "-" + ("deny".equals(action) ? "deny" : "permit");
            String filter = graph ? null : "f" + clauses.size();
            if (!graph) {
                filters.put(filter, List.of(entries));
            }
            clauses.add(new Clause(contract, subject, graph, direction, filter, graph ? null : action, reverse,
                    graph ? "g" : null, override));
            return this;
        }

        Fabric preferred(String vrfSwitch, String web, String app) {
            preferredSwitch = vrfSwitch;
            webPreferred = web;
            appPreferred = app;
            return this;
        }

        Fabric tenants(String web, String app) {
            webTenant = web;
            appTenant = app;
            return this;
        }

        Fabric isolation(String value) {
            isolation = value;
            return this;
        }

        FabricModel.Policy policy() {
            List<Group> groups = List.of(
                    new Group("web", GroupKind.EPG, "vrf", webPreferred, List.of(), webTenant, isolation),
                    new Group("app", GroupKind.EPG, "vrf", appPreferred, List.of(), appTenant, isolation),
                    new Group("ext", GroupKind.EXTERNAL_EPG, "vrf", "no", List.of(), "t1", "unenforced"),
                    new Group("any", GroupKind.VZANY, "vrf", preferredSwitch, List.of()));
            return new FabricModel.Policy(true, complete, groups, relations, contracts, clauses, filters, Map.of(),
                    List.of(), List.of(), Map.of());
        }

        Decision decide(String enforcement, String source, String destination, Tuple tuple) {
            return FabricContractDecision.decide(policy(),
                    new Pair("vrf", enforcement, source, destination, false), tuple);
        }

        Decision forward() {
            return decide("enforced", "web", "app", WEB_TO_APP);
        }

        Decision reverse() {
            return decide("enforced", "app", "web", APP_TO_WEB);
        }

        Decision same(boolean intraContractsAbsent) {
            return FabricContractDecision.decide(policy(),
                    new Pair("vrf", "enforced", "web", "web", intraContractsAbsent), WEB_TO_APP);
        }
    }
}
