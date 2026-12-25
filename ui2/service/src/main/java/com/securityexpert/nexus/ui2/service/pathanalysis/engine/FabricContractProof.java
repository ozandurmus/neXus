package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Answer;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Decision;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.FabricContractDecision.Pair;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.Group;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel.GroupKind;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;
import com.securityexpert.nexus.ui2.service.report.Freshness;

/**
 * The rule of proof on top of {@link FabricContractDecision} (ACI-contracts amendment 2026-12-25 §2, §5.7 and §5.12 to
 * §5.17, lane L4). Pure. An unread construct is not an absent one: an answer stands only when every construct that could
 * change it is proven absent, and every class and count it used is from the latest run and inside the freshness limit.
 * An unenforced VRF needs no proof of absence (§5.6). Nothing stores the counts yet, so no answer of an enforced VRF is
 * decided on stored data until lane L6.
 */
final class FabricContractProof {
    private FabricContractProof() {
    }

    /** What the evaluator does not read and could change an answer. */
    enum Construct {
        TABOO, CONTRACT_INTERFACE, CONTRACT_INHERITANCE, INTRA_GROUP_CONTRACT, LABEL_OR_EXCEPTION,
        ENDPOINT_SECURITY_GROUP, L2OUT_GROUP, MULTI_SITE, SHUT_DOWN_GROUP, ENFORCEMENT_DIRECTION
    }

    /** The count reads of §7 B, one per APIC class. A construct is absent only when all of its classes count 0. */
    enum CountClass {
        FV_RS_PROT_BY("fvRsProtBy", Construct.TABOO),
        FV_RS_CONS_IF("fvRsConsIf", Construct.CONTRACT_INTERFACE),
        VZ_RS_ANY_TO_CONS_IF("vzRsAnyToConsIf", Construct.CONTRACT_INTERFACE),
        FV_RS_SEC_INHERITED("fvRsSecInherited", Construct.CONTRACT_INHERITANCE),
        FV_RS_INTRA_EPG("fvRsIntraEpg", Construct.INTRA_GROUP_CONTRACT),
        VZ_PROV_LBL("vzProvLbl", Construct.LABEL_OR_EXCEPTION),
        VZ_CONS_LBL("vzConsLbl", Construct.LABEL_OR_EXCEPTION),
        VZ_PROV_SUBJ_LBL("vzProvSubjLbl", Construct.LABEL_OR_EXCEPTION),
        VZ_CONS_SUBJ_LBL("vzConsSubjLbl", Construct.LABEL_OR_EXCEPTION),
        VZ_PROV_CTRCT_LBL("vzProvCtrctLbl", Construct.LABEL_OR_EXCEPTION),
        VZ_CONS_CTRCT_LBL("vzConsCtrctLbl", Construct.LABEL_OR_EXCEPTION),
        VZ_EXCEPTION("vzException", Construct.LABEL_OR_EXCEPTION),
        FV_ESG("fvESg", Construct.ENDPOINT_SECURITY_GROUP),
        L2_EXT_INST_P("l2extInstP", Construct.L2OUT_GROUP);

        private final String apicClass;
        private final Construct construct;

        CountClass(String apicClass, Construct construct) {
            this.apicClass = apicClass;
            this.construct = construct;
        }

        String apicClass() {
            return apicClass;
        }
    }

    /** The classes of the regular read a contract answer rests on, by their contract row. */
    enum PolicyClass { A1, A2, A3, A4, A5, A8, A9, A10, A11, A12, A13, A14 }

    /** Where stored rows or a stored count come from. */
    record Read(String runId, Instant readAt) {
    }

    /** A complete count; a refused, missing or unreadable one has no record at all. */
    record Count(long objects, Read read) {
        Count {
            Objects.requireNonNull(read, "read");
        }
    }

    /**
     * What is known about the unread constructs.
     *
     * @param counts                the stored complete counts
     * @param notStretched          a team confirmed that the fabric is not stretched over several sites
     * @param shutDown              EPG key to yes or no; a missing EPG was not read
     * @param enforcementDirections VRF key to ingress, egress or mixed; a missing VRF was not read
     */
    record Constructs(Map<CountClass, Count> counts, boolean notStretched, Map<String, String> shutDown,
            Map<String, String> enforcementDirections) {
        static final Constructs NOT_READ = new Constructs(Map.of(), false, Map.of(), Map.of());

        Constructs {
            counts = Map.copyOf(counts);
            shutDown = Map.copyOf(shutDown);
            enforcementDirections = Map.copyOf(enforcementDirections);
        }
    }

    /**
     * How old the evidence is.
     *
     * @param latestRunId the newest finished run of the fabric
     * @param classes     the read behind each class's stored rows; a class never read has none
     */
    record Evidence(String latestRunId, Map<PolicyClass, Read> classes, Instant now) {
        Evidence {
            Objects.requireNonNull(now, "now");
            classes = Map.copyOf(classes);
        }

        private boolean current(Read read) {
            return latestRunId != null && latestRunId.equals(read.runId()) && read.readAt() != null
                    && !read.readAt().plus(Freshness.STALE_AFTER).isBefore(now);
        }
    }

    /**
     * @param decision the decision, or {@code UNKNOWN} with its reason when it is not proven
     * @param unproven what keeps it from being proven, by kind
     * @param caveats  those of a decided answer
     */
    record Proven(Decision decision, Set<Construct> unproven, List<String> caveats) {
        private static Proven unknown(String reason, Set<Construct> unproven) {
            return new Proven(Decision.unknown(reason), unproven, List.of());
        }
    }

    /** Worst last. */
    private enum State { ABSENT, UNDECIDABLE, STALE, UNPROVEN }

    /** @param pair its intra-group flag is replaced by what the counts prove */
    static Proven decide(FabricModel.Policy policy, Pair pair, Tuple tuple, Constructs constructs, Evidence evidence) {
        boolean unenforced = "unenforced".equals(pair.vrfEnforcement());
        boolean same = pair.source().equals(pair.destination());
        Group source = FabricContractDecision.group(policy, pair.vrfKey(), pair.source());
        Group destination = FabricContractDecision.group(policy, pair.vrfKey(), pair.destination());

        String age = age(unenforced ? unenforcedClasses(same, source) : EnumSet.allOf(PolicyClass.class), evidence);
        if (age != null) {
            return Proven.unknown(age, Set.of());
        }
        List<Group> epgs = Stream.of(source, destination)
                .filter(g -> g != null && g.kind() == GroupKind.EPG).toList();
        if (epgs.stream().anyMatch(g -> "yes".equals(constructs.shutDown().get(g.key())))) {
            return Proven.unknown(FABRIC_CONTRACT_NOT_EVALUABLE, Set.of(Construct.SHUT_DOWN_GROUP));
        }

        State intra = state(Construct.INTRA_GROUP_CONTRACT, pair, epgs, constructs, evidence);
        Decision decision = FabricContractDecision.decide(policy, new Pair(pair.vrfKey(), pair.vrfEnforcement(),
                pair.source(), pair.destination(), intra == State.ABSENT), tuple);
        if (decision.answer() == Answer.UNKNOWN) {
            return same && !unenforced && intra != State.ABSENT && FABRIC_CONTRACT_NOT_READ.equals(decision.reason())
                    ? Proven.unknown(reason(List.of(intra)), Set.of(Construct.INTRA_GROUP_CONTRACT))
                    : new Proven(decision, Set.of(), List.of());
        }
        if (unenforced) {
            return new Proven(decision, Set.of(), List.of(FABRIC_CONTRACTS_FROM_APIC_INTENT, FABRIC_VRF_UNENFORCED));
        }

        Map<Construct, State> unproven = new EnumMap<>(Construct.class);
        for (Construct construct : needed(policy, pair, epgs, tuple, decision)) {
            State state = state(construct, pair, epgs, constructs, evidence);
            if (state != State.ABSENT) {
                unproven.put(construct, state);
            }
        }
        return unproven.isEmpty()
                ? new Proven(decision, Set.of(), List.of(FABRIC_CONTRACTS_FROM_APIC_INTENT))
                : Proven.unknown(reason(unproven.values()), Collections.unmodifiableSet(unproven.keySet()));
    }

    /** §2: what must be absent for this answer of an enforced VRF. */
    private static Set<Construct> needed(FabricModel.Policy policy, Pair pair, List<Group> epgs, Tuple tuple,
            Decision decision) {
        boolean passes = decision.answer() != Answer.BLOCKED;
        boolean drops = decision.answer() != Answer.PERMITTED;
        Set<Construct> needed = EnumSet.of(Construct.ENDPOINT_SECURITY_GROUP, Construct.MULTI_SITE,
                Construct.ENFORCEMENT_DIRECTION);
        if (passes) {
            needed.add(Construct.TABOO);
        }
        // They are ordinary contracts: they add a permit, and a deny or a redirect only where the fabric has one (a).
        if (drops || policy.clauses().stream().anyMatch(c -> c.graph() || !"permit".equals(c.action()))) {
            needed.add(Construct.CONTRACT_INTERFACE);
            needed.add(Construct.CONTRACT_INHERITANCE);
        }
        if (pair.source().equals(pair.destination())) {
            needed.add(Construct.INTRA_GROUP_CONTRACT);
        }
        // §5.15: a label could remove any rule a contract states, never the rules no contract states.
        if (Stream.concat(decision.first().stream(), decision.reply().stream()).anyMatch(d -> d.contractKey() != null)) {
            needed.add(Construct.LABEL_OR_EXCEPTION);
        }
        if (!epgs.isEmpty()) {
            needed.add(Construct.SHUT_DOWN_GROUP);
        }
        // §5.17: an L2Out group hides on a bridge domain side. A domain without any EPG gave no candidate to show it.
        if (!epgs.isEmpty() || bridgeDomainWithoutEpg(policy, pair.vrfKey(), tuple.source())
                || bridgeDomainWithoutEpg(policy, pair.vrfKey(), tuple.destination())) {
            needed.add(Construct.L2OUT_GROUP);
        }
        return needed;
    }

    private static boolean bridgeDomainWithoutEpg(FabricModel.Policy policy, String vrfKey, String address) {
        return Ipv4Prefix.parseHost(address).map(host -> FabricGroupCandidates
                .bridgeDomainEpgs(policy, vrfKey, host.host()).isEmpty()
                && policy.addressing().bridgeDomains().stream().filter(d -> d.vrfKey().equals(vrfKey))
                        .flatMap(d -> d.networks().stream())
                        .anyMatch(n -> Ipv4Prefix.parse(n).filter(p -> p.contains(host.host())).isPresent()))
                .orElse(false);
    }

    private static State state(Construct construct, Pair pair, List<Group> epgs, Constructs constructs,
            Evidence evidence) {
        return switch (construct) {
            case MULTI_SITE -> constructs.notStretched() ? State.ABSENT : State.UNPROVEN;
            case SHUT_DOWN_GROUP -> epgs.stream().allMatch(g -> "no".equals(constructs.shutDown().get(g.key())))
                    ? State.ABSENT : State.UNPROVEN;
            case ENFORCEMENT_DIRECTION -> {
                String direction = constructs.enforcementDirections().getOrDefault(pair.vrfKey(), "");
                yield switch (direction) {
                    case "ingress", "egress" -> State.ABSENT;
                    case "mixed" -> State.UNDECIDABLE;
                    default -> State.UNPROVEN;
                };
            }
            default -> counted(construct, constructs, evidence);
        };
    }

    private static State counted(Construct construct, Constructs constructs, Evidence evidence) {
        List<State> states = new ArrayList<>();
        for (CountClass counted : CountClass.values()) {
            if (counted.construct != construct) {
                continue;
            }
            Count count = constructs.counts().get(counted);
            states.add(count == null || count.objects() != 0 ? State.UNPROVEN
                    : evidence.current(count.read()) ? State.ABSENT : State.STALE);
        }
        return Collections.max(states);
    }

    private static String reason(Collection<State> states) {
        return switch (Collections.max(states)) {
            case STALE -> FABRIC_CONTRACT_EVIDENCE_STALE;
            case UNDECIDABLE -> FABRIC_CONTRACT_NOT_EVALUABLE;
            default -> FABRIC_CONTRACT_NOT_READ;
        };
    }

    /** §5.6: the enforcement is all an unenforced VRF needs; inside one group also its isolation setting. */
    private static Set<PolicyClass> unenforcedClasses(boolean same, Group group) {
        Set<PolicyClass> classes = EnumSet.of(PolicyClass.A1);
        if (same && group != null) {
            classes.add(group.kind() == GroupKind.EXTERNAL_EPG ? PolicyClass.A5 : PolicyClass.A3);
        }
        return classes;
    }

    /** The age reason of an unenforced VRF's answer between groups that cannot differ in it (§5.6), else null. */
    static String unenforcedAge(Evidence evidence) {
        return age(EnumSet.of(PolicyClass.A1), evidence);
    }

    /** Null when every class is from the latest run and fresh. */
    private static String age(Set<PolicyClass> used, Evidence evidence) {
        boolean missing = false;
        for (PolicyClass policyClass : used) {
            Read read = evidence.classes().get(policyClass);
            if (read == null) {
                missing = true;
            } else if (!evidence.current(read)) {
                return FABRIC_CONTRACT_EVIDENCE_STALE;
            }
        }
        return missing ? FABRIC_CONTRACT_NOT_READ : null;
    }
}
