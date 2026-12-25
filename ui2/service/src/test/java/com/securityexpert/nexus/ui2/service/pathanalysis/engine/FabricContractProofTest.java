package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.BLOCKED;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.PARTLY;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.PERMITTED;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer.UNKNOWN;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Pair;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Construct;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Constructs;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Count;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.CountClass;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Evidence;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.PolicyClass;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Proven;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractProof.Read;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Clause;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.EntryFlags;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.FilterEntry;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;

/** The rule of proof, contract scope and age (ACI-contracts amendment 2026-12-25 §2, §5, lane L4). Synthetic only. */
class FabricContractProofTest {

    private static final Instant NOW = Instant.parse("2026-12-26T12:00:00Z");
    private static final Read FRESH = new Read("run-2", NOW.minus(Duration.ofHours(1)));
    private static final Read EARLIER_RUN = new Read("run-1", NOW.minus(Duration.ofHours(2)));
    private static final Read OLD = new Read("run-2", NOW.minus(Duration.ofHours(25)));
    private static final Tuple WEB_TO_APP = new Tuple("192.0.2.70", "192.0.2.100", "tcp", 443);

    private enum Scenario { PERMIT, IMPLICIT_DENY, DENY, PARTLY_PASS }

    // ---- §2: each row blocks exactly its answer -------------------------------------------------------------------

    @Test
    void withEverythingProvenAbsentEachAnswerStands() {
        assertDecision(PERMITTED, null, scenario(Scenario.PERMIT).ask());
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, scenario(Scenario.IMPLICIT_DENY).ask());
        assertDecision(BLOCKED, FABRIC_CONTRACT_DENY, scenario(Scenario.DENY).ask());
        assertDecision(PARTLY, FABRIC_CONTRACT_RETURN_BLOCKED, scenario(Scenario.PARTLY_PASS).ask());
        assertEquals(List.of(FABRIC_CONTRACTS_FROM_APIC_INTENT), scenario(Scenario.PERMIT).ask().caveats());
    }

    @Test
    void eachCountNotProvenZeroBlocksExactlyItsAnswers() {
        Map<CountClass, Set<Scenario>> blocks = new EnumMap<>(CountClass.class);
        Set<Scenario> all = Set.of(Scenario.values());
        Set<Scenario> drops = Set.of(Scenario.IMPLICIT_DENY, Scenario.DENY, Scenario.PARTLY_PASS);
        Set<Scenario> contractRules = Set.of(Scenario.PERMIT, Scenario.DENY, Scenario.PARTLY_PASS);
        blocks.put(CountClass.FV_RS_PROT_BY, Set.of(Scenario.PERMIT, Scenario.PARTLY_PASS));
        blocks.put(CountClass.FV_RS_CONS_IF, drops);
        blocks.put(CountClass.VZ_RS_ANY_TO_CONS_IF, drops);
        blocks.put(CountClass.FV_RS_SEC_INHERITED, drops);
        blocks.put(CountClass.FV_RS_INTRA_EPG, Set.of());
        for (CountClass label : List.of(CountClass.VZ_PROV_LBL, CountClass.VZ_CONS_LBL, CountClass.VZ_PROV_SUBJ_LBL,
                CountClass.VZ_CONS_SUBJ_LBL, CountClass.VZ_PROV_CTRCT_LBL, CountClass.VZ_CONS_CTRCT_LBL,
                CountClass.VZ_EXCEPTION)) {
            blocks.put(label, contractRules);
        }
        blocks.put(CountClass.FV_ESG, all);
        blocks.put(CountClass.L2_EXT_INST_P, all);
        assertEquals(CountClass.values().length, blocks.size());

        blocks.forEach((counted, expected) -> {
            for (Count count : new Count[] {null, new Count(3, FRESH)}) { // refused, and present
                Set<Scenario> unknown = new LinkedHashSet<>();
                for (Scenario scenario : Scenario.values()) {
                    Proven proven = scenario(scenario).count(counted, count).ask();
                    if (proven.decision().answer() == UNKNOWN) {
                        assertEquals(FABRIC_CONTRACT_NOT_READ, proven.decision().reason(), counted + " " + scenario);
                        assertEquals(1, proven.unproven().size(), counted + " " + scenario);
                        unknown.add(scenario);
                    }
                }
                assertEquals(expected, unknown, counted + " " + count);
            }
        });
    }

    @Test
    void multiSiteShutDownAndEnforcementDirectionMustBeKnown() {
        for (Scenario scenario : Scenario.values()) {
            assertUnproven(Construct.MULTI_SITE, FABRIC_CONTRACT_NOT_READ, scenario(scenario).stretched().ask());
            assertUnproven(Construct.SHUT_DOWN_GROUP, FABRIC_CONTRACT_NOT_READ,
                    scenario(scenario).shutDown("app", null).ask());
            assertUnproven(Construct.SHUT_DOWN_GROUP, FABRIC_CONTRACT_NOT_EVALUABLE,
                    scenario(scenario).shutDown("web", "yes").ask());
            assertUnproven(Construct.ENFORCEMENT_DIRECTION, FABRIC_CONTRACT_NOT_READ,
                    scenario(scenario).direction(null).ask());
            assertUnproven(Construct.ENFORCEMENT_DIRECTION, FABRIC_CONTRACT_NOT_EVALUABLE,
                    scenario(scenario).direction("mixed").ask());
        }
    }

    @Test
    void nothingReadIsUnknownAndListsWhatIsMissing() {
        Case permit = scenario(Scenario.PERMIT);
        Proven proven = FabricContractProof.decide(permit.fabric.policy(), permit.pair(), WEB_TO_APP,
                Constructs.NOT_READ, permit.evidence());
        assertDecision(UNKNOWN, FABRIC_CONTRACT_NOT_READ, proven);
        assertTrue(proven.unproven().containsAll(Set.of(Construct.TABOO, Construct.LABEL_OR_EXCEPTION,
                Construct.ENDPOINT_SECURITY_GROUP, Construct.L2OUT_GROUP, Construct.MULTI_SITE,
                Construct.SHUT_DOWN_GROUP, Construct.ENFORCEMENT_DIRECTION)), proven.unproven().toString());
        assertTrue(proven.caveats().isEmpty());
    }

    @Test
    void withoutADenyFilterOrGraphInheritanceCanOnlyAddAPermit() {
        assertDecision(PERMITTED, null, scenario(Scenario.PERMIT).count(CountClass.FV_RS_SEC_INHERITED, null).ask());
        // A deny filter anywhere in the fabric could come with an inherited contract.
        Case denyElsewhere = scenario(Scenario.PERMIT).count(CountClass.FV_RS_SEC_INHERITED, null);
        denyElsewhere.fabric.contract("d", "db", "db").deny("d", https());
        assertUnproven(Construct.CONTRACT_INHERITANCE, FABRIC_CONTRACT_NOT_READ, denyElsewhere.ask());
        // So could a service graph: the fabric may send the packet to a firewall the routes pass by (finding 3).
        Case graph = scenario(Scenario.PERMIT).count(CountClass.FV_RS_CONS_IF, null);
        graph.fabric.graph("c");
        assertUnproven(Construct.CONTRACT_INTERFACE, FABRIC_CONTRACT_NOT_READ, graph.ask());
    }

    @Test
    void aProvenGraphPermitKeepsItsRedirectMark() {
        Case graph = scenario(Scenario.PERMIT);
        graph.fabric.graph("c");
        Proven proven = graph.ask();
        assertDecision(PERMITTED, null, proven);
        assertTrue(proven.decision().first().stream().allMatch(FabricContractDecision.Decider::graph));
    }

    @Test
    void thePreferredGroupPermitIsNotRemovedByALabel() {
        Case preferred = new Case(new Fabric().preferred()).count(CountClass.VZ_PROV_LBL, null);
        assertDecision(PERMITTED, null, preferred.ask());
    }

    @Test
    void l2OutGroupsMatterOnlyOnABridgeDomainSide() {
        Case external = scenario(Scenario.IMPLICIT_DENY).count(CountClass.L2_EXT_INST_P, null).groups("ext", "ext2");
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, external.ask());
        // A bridge domain without any EPG gives no candidate, but may hold an L2Out group.
        external.fabric.domains.add(new FabricModel.BridgeDomain("vrf", List.of("192.0.2.64/26"), List.of()));
        assertUnproven(Construct.L2OUT_GROUP, FABRIC_CONTRACT_NOT_READ, external.ask());
    }

    // ---- same group -----------------------------------------------------------------------------------------------

    @Test
    void sameGroupNeedsTheIntraContractCount() {
        Case isolated = scenario(Scenario.IMPLICIT_DENY).groups("web", "web").isolation("enforced");
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, isolated.ask());
        assertUnproven(Construct.INTRA_GROUP_CONTRACT, FABRIC_CONTRACT_NOT_READ,
                isolated.count(CountClass.FV_RS_INTRA_EPG, null).ask());
        assertUnproven(Construct.INTRA_GROUP_CONTRACT, FABRIC_CONTRACT_EVIDENCE_STALE,
                isolated.count(CountClass.FV_RS_INTRA_EPG, new Count(0, OLD)).ask());

        Case open = scenario(Scenario.IMPLICIT_DENY).groups("web", "web");
        assertDecision(PERMITTED, null, open.ask());
        assertDecision(PERMITTED, null, open.count(CountClass.VZ_CONS_LBL, null).ask());
        assertUnproven(Construct.TABOO, FABRIC_CONTRACT_NOT_READ, open.count(CountClass.FV_RS_PROT_BY, null).ask());
    }

    // ---- unenforced -----------------------------------------------------------------------------------------------

    @Test
    void anUnenforcedVrfPermitsWithNothingRead() {
        Case open = scenario(Scenario.DENY).enforcement("unenforced");
        open.classes.keySet().retainAll(Set.of(PolicyClass.A1));
        Proven proven = FabricContractProof.decide(open.fabric.policy(), open.pair(), WEB_TO_APP, Constructs.NOT_READ,
                open.evidence());
        assertDecision(PERMITTED, null, proven);
        assertEquals(List.of(FABRIC_CONTRACTS_FROM_APIC_INTENT, FABRIC_VRF_UNENFORCED), proven.caveats());

        open.classes.put(PolicyClass.A1, OLD);
        assertDecision(UNKNOWN, FABRIC_CONTRACT_EVIDENCE_STALE, open.ask());
        open.classes.remove(PolicyClass.A1);
        assertDecision(UNKNOWN, FABRIC_CONTRACT_NOT_READ, open.ask());
    }

    @Test
    void aShutDownGroupIsUnknownEvenInAnUnenforcedVrf() {
        assertUnproven(Construct.SHUT_DOWN_GROUP, FABRIC_CONTRACT_NOT_EVALUABLE,
                scenario(Scenario.PERMIT).enforcement("unenforced").shutDown("app", "yes").ask());
    }

    // ---- scope ----------------------------------------------------------------------------------------------------

    @Test
    void contractScope() {
        assertDecision(PERMITTED, null, scoped("tenant", "t1", "t1").ask());
        assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT, scoped("tenant", "t1", "t2").ask());
        assertDecision(UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, scoped("tenant", "t1", null).ask());
        assertDecision(UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, scoped("application-profile", "t1", "t1").ask());
        assertDecision(UNKNOWN, FABRIC_CONTRACT_NOT_EVALUABLE, scoped("UNKNOWN", "t1", "t1").ask());
        assertDecision(PERMITTED, null, scoped("global", "t1", "t2").ask());
    }

    // ---- age ------------------------------------------------------------------------------------------------------

    @Test
    void classesMustBeFromTheLatestRunAndFresh() {
        for (PolicyClass policyClass : PolicyClass.values()) {
            for (Read read : List.of(EARLIER_RUN, OLD)) {
                Case stale = scenario(Scenario.PERMIT);
                stale.classes.put(policyClass, read);
                assertDecision(UNKNOWN, FABRIC_CONTRACT_EVIDENCE_STALE, stale.ask());
            }
            Case missing = scenario(Scenario.PERMIT);
            missing.classes.remove(policyClass);
            assertDecision(UNKNOWN, FABRIC_CONTRACT_NOT_READ, missing.ask());
        }
        Case limit = scenario(Scenario.PERMIT);
        limit.classes.put(PolicyClass.A8, new Read("run-2", NOW.minus(Duration.ofHours(24))));
        assertDecision(PERMITTED, null, limit.ask());
    }

    @Test
    void aZeroCountOfAnEarlierRunOrTooOldDoesNotProveAbsence() {
        for (Read read : List.of(EARLIER_RUN, OLD)) {
            assertUnproven(Construct.TABOO, FABRIC_CONTRACT_EVIDENCE_STALE,
                    scenario(Scenario.PERMIT).count(CountClass.FV_RS_PROT_BY, new Count(0, read)).ask());
            // A count the answer does not rest on is not used.
            assertDecision(BLOCKED, FABRIC_CONTRACT_NO_PERMIT,
                    scenario(Scenario.IMPLICIT_DENY).count(CountClass.FV_RS_PROT_BY, new Count(0, read)).ask());
        }
    }

    // ---- fixtures -------------------------------------------------------------------------------------------------

    private static void assertDecision(Answer answer, String reason, Proven proven) {
        assertEquals(answer + " " + reason, proven.decision().answer() + " " + proven.decision().reason(),
                proven.unproven().toString());
    }

    private static void assertUnproven(Construct construct, String reason, Proven proven) {
        assertDecision(UNKNOWN, reason, proven);
        assertEquals(Set.of(construct), proven.unproven());
    }

    private static Case scenario(Scenario scenario) {
        Fabric fabric = new Fabric();
        switch (scenario) {
            case PERMIT -> fabric.contract("c", "web", "app").permit("c", "yes", https());
            case DENY -> fabric.contract("d", "web", "app").deny("d", https());
            case PARTLY_PASS -> fabric.contract("c", "web", "app").permit("c", "no", https());
            case IMPLICIT_DENY -> {
            }
        }
        return new Case(fabric);
    }

    private static Case scoped(String scope, String webTenant, String appTenant) {
        Fabric fabric = new Fabric().contract("c", "web", "app", scope).permit("c", "yes", https());
        fabric.webTenant = webTenant;
        fabric.appTenant = appTenant;
        return new Case(fabric);
    }

    private static FilterEntry https() {
        return new FilterEntry("ip", "6", "unspecified", "unspecified", "443", "443",
                new EntryFlags(Set.of("unspecified"), "no", "no", "unspecified", "unspecified"));
    }

    /** One question with everything proven: web to app in an enforced VRF, all counts 0, all classes fresh. */
    private static final class Case {
        final Fabric fabric;
        final Map<CountClass, Count> counts = new EnumMap<>(CountClass.class);
        final Map<PolicyClass, Read> classes = new EnumMap<>(PolicyClass.class);
        final Map<String, String> shutDown = new LinkedHashMap<>(Map.of("web", "no", "app", "no"));
        final Map<String, String> directions = new LinkedHashMap<>(Map.of("vrf", "ingress"));
        boolean notStretched = true;
        private String enforcement = "enforced";
        private String source = "web";
        private String destination = "app";

        Case(Fabric fabric) {
            this.fabric = fabric;
            for (CountClass counted : CountClass.values()) {
                counts.put(counted, new Count(0, FRESH));
            }
            for (PolicyClass policyClass : PolicyClass.values()) {
                classes.put(policyClass, FRESH);
            }
        }

        Case count(CountClass counted, Count count) {
            if (count == null) {
                counts.remove(counted);
            } else {
                counts.put(counted, count);
            }
            return this;
        }

        Case stretched() {
            notStretched = false;
            return this;
        }

        Case shutDown(String group, String word) {
            if (word == null) {
                shutDown.remove(group);
            } else {
                shutDown.put(group, word);
            }
            return this;
        }

        Case direction(String word) {
            if (word == null) {
                directions.remove("vrf");
            } else {
                directions.put("vrf", word);
            }
            return this;
        }

        Case enforcement(String word) {
            enforcement = word;
            return this;
        }

        Case groups(String from, String to) {
            source = from;
            destination = to;
            return this;
        }

        Case isolation(String word) {
            fabric.isolation = word;
            return this;
        }

        Pair pair() {
            return new Pair("vrf", enforcement, source, destination, false);
        }

        Evidence evidence() {
            return new Evidence("run-2", classes, NOW);
        }

        Proven ask() {
            return FabricContractProof.decide(fabric.policy(), pair(), WEB_TO_APP,
                    new Constructs(counts, notStretched, shutDown, directions), evidence());
        }
    }

    /** The EPGs web, app and db, two external groups and vzAny of one VRF. */
    private static final class Fabric {
        final List<FabricModel.Relation> relations = new ArrayList<>();
        final Map<String, FabricModel.Contract> contracts = new LinkedHashMap<>();
        final List<Clause> clauses = new ArrayList<>();
        final Map<String, List<FilterEntry>> filters = new LinkedHashMap<>();
        final List<FabricModel.BridgeDomain> domains = new ArrayList<>();
        String webTenant = "t1";
        String appTenant = "t1";
        String isolation = "unenforced";
        private String preferred = "no";

        Fabric contract(String key, String consumer, String provider) {
            return contract(key, consumer, provider, "context");
        }

        Fabric contract(String key, String consumer, String provider, String scope) {
            contracts.put(key, new FabricModel.Contract(key + "-name", scope));
            relations.add(new FabricModel.Relation(consumer, false, key));
            relations.add(new FabricModel.Relation(provider, true, key));
            return this;
        }

        Fabric permit(String contract, String reverse, FilterEntry entry) {
            return clause(contract, "permit", reverse, entry);
        }

        Fabric deny(String contract, FilterEntry entry) {
            return clause(contract, "deny", "yes", entry);
        }

        private Fabric clause(String contract, String action, String reverse, FilterEntry entry) {
            String filter = "f" + clauses.size();
            filters.put(filter, List.of(entry));
            clauses.add(new Clause(contract, contract + "-" + action, false, "BOTH", filter, action, reverse, null,
                    "default"));
            return this;
        }

        /** A redirect-capable graph on the contract's permit subject. */
        Fabric graph(String contract) {
            clauses.add(new Clause(contract, contract + "-permit", true, "BOTH", null, null, "yes", "g", null));
            return this;
        }

        Fabric preferred() {
            preferred = "yes";
            return this;
        }

        FabricModel.Policy policy() {
            List<Group> groups = List.of(
                    new Group("web", GroupKind.EPG, "vrf", preferred, List.of(), webTenant, isolation),
                    new Group("app", GroupKind.EPG, "vrf", preferred, List.of(), appTenant, isolation),
                    new Group("db", GroupKind.EPG, "vrf", "no", List.of(), "t1", "unenforced"),
                    new Group("ext", GroupKind.EXTERNAL_EPG, "vrf", "no", List.of(), "t1", "unenforced"),
                    new Group("ext2", GroupKind.EXTERNAL_EPG, "vrf", "no", List.of(), "t1", "unenforced"),
                    new Group("any", GroupKind.VZANY, "vrf", preferred, List.of()));
            return new FabricModel.Policy(true, true, groups, relations, contracts, clauses, filters, Map.of(),
                    List.of(), List.of(), Map.of(),
                    new FabricModel.Addressing(true, true, domains, List.of()));
        }
    }
}
