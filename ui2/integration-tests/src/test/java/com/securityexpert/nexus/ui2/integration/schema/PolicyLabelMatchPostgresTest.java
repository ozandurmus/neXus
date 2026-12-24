package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.label.JooqLabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Decision;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Suggestion;
import com.securityexpert.nexus.ui2.persistence.label.PolicyLabelMatchRepository;

/**
 * The label filter's matching read on PostgreSQL: any chosen label within a group, every group with a choice, "not labelled",
 * approved policy assignments only, and nothing at all for a label that is no longer in use. Synthetic values only.
 */
class PolicyLabelMatchPostgresTest {

    private static final String ACTOR = "actor-synthetic";
    private static final List<String> ALL = List.of("p-both", "p-db", "p-dmz", "p-suggested", "p-rejected", "p-bare", "p-device-only");

    @Test
    void approvedLabelsMatchAnyWithinAGroupAndEveryGroup() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("label_match")) {
            fixture.runFlyway();
            var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var labels = new JooqLabelRepository(transactions);
            var match = new PolicyLabelMatchRepository(transactions);
            String dmz = id(labels, "DMZ"), db = id(labels, "DB"), production = id(labels, "PRODUCTION");
            String environment = labels.groups().stream().filter(g -> "ENVIRONMENT".equals(g.seedKey())).findFirst().orElseThrow().id();
            labels.decide(ACTOR, List.of(
                    decision(dmz, "p-both", LabelRepository.APPROVED), decision(production, "p-both", LabelRepository.APPROVED),
                    decision(db, "p-db", LabelRepository.APPROVED), decision(dmz, "p-dmz", LabelRepository.APPROVED),
                    decision(dmz, "p-rejected", LabelRepository.REJECTED),
                    new Decision(dmz, LabelRepository.DEVICE, "p-device-only", LabelRepository.APPROVED)));
            labels.reconcile(ACTOR, List.of(new Suggestion(dmz, LabelRepository.POLICY, "p-suggested", "POLICY_NAME", "dmz")), List.of());

            assertEquals(Set.of("p-both", "p-dmz"), match.matching(ALL, List.of(dmz), List.of()));
            assertEquals(Set.of("p-both", "p-db", "p-dmz"), match.matching(ALL, List.of(dmz, db), List.of()));
            assertEquals(Set.of("p-both"), match.matching(ALL, List.of(dmz, db, production), List.of()));
            assertEquals(Set.of("p-db", "p-dmz"), match.matching(ALL, List.of(dmz, db), List.of(environment)));
            assertEquals(Set.of("p-both", "p-db", "p-dmz", "p-suggested", "p-rejected", "p-bare", "p-device-only"),
                    match.matching(ALL, List.of(production), List.of(environment)));
            assertEquals(Set.of("p-dmz"), match.matching(List.of("p-dmz", "p-bare"), List.of(dmz), List.of()),
                    "only asked-for policies");
            assertEquals(Set.of(), match.matching(ALL, List.of(), List.of()), "nothing chosen matches nothing");
            assertEquals(Set.of(), match.matching(List.of(), List.of(dmz), List.of()));
            assertEquals(Set.of("p-device-only"),
                    match.matchingDevices(List.of("p-device-only", "p-both"), List.of(dmz), List.of()),
                    "a firewall matches by its own assignments, never by those of a policy with the same id");

            labels.retireLabel(ACTOR, db);
            assertEquals(Set.of(), match.matching(ALL, List.of(dmz, db), List.of()), "a retired label never widens the answer");
            assertEquals(Set.of("p-both", "p-dmz"), match.matching(ALL, List.of(dmz), List.of()));
        }
    }

    private static Decision decision(String label, String policy, String state) {
        return new Decision(label, LabelRepository.POLICY, policy, state);
    }

    private static String id(LabelRepository repository, String seedKey) {
        return repository.labels().stream().filter(l -> seedKey.equals(l.seedKey())).findFirst().orElseThrow().id();
    }
}
