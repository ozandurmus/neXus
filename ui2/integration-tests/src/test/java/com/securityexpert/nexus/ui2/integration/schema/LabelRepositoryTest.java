package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.label.JooqLabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;

/**
 * Labels (V420) on PostgreSQL: the seeded list, names unique within a group in any case, a suggestion that does not come
 * back once decided, removal that ends assignments and can be undone, and the audit rows. Synthetic values only.
 */
class LabelRepositoryTest {

    private static final String ACTOR = "actor-synthetic";

    private static LabelRepository repository(Ui2PostgresFixture fixture) {
        return new JooqLabelRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static Map<String, String> labelIds(LabelRepository repository) {
        return repository.labels().stream().filter(l -> l.seedKey() != null)
                .collect(Collectors.toMap(LabelRepository.Label::seedKey, LabelRepository.Label::id));
    }

    private static List<String> states(LabelRepository repository) {
        return repository.assignments().stream().map(a -> a.targetId() + " " + a.state() + " " + a.source()).sorted().toList();
    }

    @Test
    void theStartingListIsSeededAndAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("label_seed")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            assertEquals(List.of("Purpose", "Environment"), repository.groups().stream().map(LabelRepository.Group::name).toList());
            assertEquals(11, repository.labels().size());
            assertEquals(List.of("db", "database"), repository.labels().stream().filter(l -> "DB".equals(l.seedKey()))
                    .findFirst().orElseThrow().nameParts());
            try (var db = fixture.migrateConnection()) {
                assertEquals(11, count(db, "select count(*) from audit_log where table_name = 'estate_label'"));
                assertEquals(2, count(db, "select count(*) from audit_log where table_name = 'estate_label_group'"));
            }
        }
    }

    @Test
    void aNameIsUniqueWithinItsGroupInAnyCase() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("label_names")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            String purpose = repository.groups().get(0).id();
            String environment = repository.groups().get(1).id();

            assertThrows(IntegrityConstraintViolationException.class,
                    () -> repository.createLabel(ACTOR, purpose, "dmz", List.of()));
            assertThrows(IntegrityConstraintViolationException.class, () -> repository.createGroup(ACTOR, "PURPOSE"));
            assertTrue(repository.createLabel(ACTOR, environment, "DMZ", List.of("web")).isPresent());
            assertTrue(repository.createLabel(ACTOR, "no-such-group", "Other", List.of()).isEmpty());
        }
    }

    @Test
    void aDecidedPairIsNeverSuggestedAgainAndOnlyALiveSuggestionCanBeDeleted() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("label_decisions")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            String app = labelIds(repository).get("APP");
            var suggestion = new LabelRepository.Suggestion(app, LabelRepository.DEVICE, "device-1", "DEVICE_NAME", "app");
            var other = new LabelRepository.Suggestion(app, LabelRepository.DEVICE, "device-2", "DEVICE_NAME", "app");
            repository.reconcile(ACTOR, List.of(suggestion, other), List.of());

            repository.decide(ACTOR, List.of(new LabelRepository.Decision(app, LabelRepository.DEVICE, "device-1", "REJECTED")));
            repository.reconcile(ACTOR, List.of(suggestion),
                    repository.assignments().stream().map(LabelRepository.Assignment::id).toList());

            assertEquals(List.of("device-1 REJECTED NAME_SUGGESTION"), states(repository),
                    "the rejection stays; the other, still only suggested, is dropped");
            repository.decide(ACTOR, List.of(new LabelRepository.Decision(app, LabelRepository.DEVICE, "device-1", "APPROVED")));
            assertEquals(List.of("device-1 APPROVED OPERATOR"), states(repository));
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("set app.actor_fingerprint = '" + ACTOR + "'");
                st.execute("set app.action_id = 'label_delete_probe'");
                SQLException kept = assertThrows(SQLException.class, () -> st.execute("delete from estate_label_assignment"));
                assertTrue(kept.getMessage().contains("ESTATE_LABEL_ASSIGNMENT_KEPT"), kept.getMessage());
                assertEquals(2, count(db, "select count(*) from audit_log where table_name = 'estate_label_assignment' "
                        + "and action_id = 'estate_label_assign' and actor_fingerprint = '" + ACTOR + "'"));
            }
        }
    }

    @Test
    void aRemovedLabelOrGroupEndsItsAssignmentsAndComesBackWithExactlyThose() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("label_retire")) {
            fixture.runFlyway();
            var repository = repository(fixture);
            Map<String, String> ids = labelIds(repository);
            String purpose = repository.groups().get(0).id();
            repository.decide(ACTOR, List.of(
                    new LabelRepository.Decision(ids.get("APP"), LabelRepository.DEVICE, "device-1", "APPROVED"),
                    new LabelRepository.Decision(ids.get("DB"), LabelRepository.POLICY, "policy-1", "APPROVED")));

            assertTrue(repository.retireLabel(ACTOR, ids.get("APP")));
            assertEquals(List.of("policy-1 APPROVED OPERATOR"), states(repository));
            assertTrue(repository.retireGroup(ACTOR, purpose));
            assertEquals(List.of(), states(repository));
            assertFalse(repository.restoreLabel(ACTOR, ids.get("APP")), "its group is still removed");

            assertTrue(repository.restoreGroup(ACTOR, purpose));
            assertEquals(List.of("policy-1 APPROVED OPERATOR"), states(repository),
                    "the label removed before its group stays removed");
            assertTrue(repository.restoreLabel(ACTOR, ids.get("APP")));
            assertEquals(List.of("device-1 APPROVED OPERATOR", "policy-1 APPROVED OPERATOR"), states(repository));
            try (var db = fixture.migrateConnection()) {
                assertEquals(11, count(db, "select count(*) from estate_label"), "nothing is deleted or seeded again");
            }
        }
    }
}
