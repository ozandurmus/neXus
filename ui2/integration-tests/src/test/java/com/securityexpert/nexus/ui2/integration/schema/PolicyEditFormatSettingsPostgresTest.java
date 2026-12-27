package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.Statement;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rulechange.PolicyEditFormatSettingsRepository;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;

/** V470 on a migrated database: no row means the defaults, values come back as typed, a stale write changes nothing. */
class PolicyEditFormatSettingsPostgresTest {

    @Test
    void valuesAreStoredAsTypedAStaleWriteIsRefusedAndTheAuditHoldsNoTypedText() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("policy_edit_formats")) {
            var repository = new PolicyEditFormatSettingsRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(Optional.empty(), repository.current());
            assertEquals(EditFormats.DEFAULTS, repository.effective());

            var names = NameFormats.DEFAULTS;
            var typed = new EditFormats(new NameFormats("HOST-{address}", names.network(), names.service(),
                    names.portRange(), names.addressRange(), names.ruleName()), "NARROW-TANGO",
                    List.of(new EditFormats.LabelEntry(EditFormats.Kind.RULE_NAME, "TANGO:*, one")),
                    List.of(new EditFormats.LabelEntry(EditFormats.Kind.TAG, "tag \"tango\"")));
            assertTrue(repository.save(typed, 0, "first", "person"));
            assertFalse(repository.save(EditFormats.DEFAULTS, 0, "stale", "person"));
            var stored = repository.current().orElseThrow();
            assertEquals(typed, stored.formats());
            assertEquals(1, stored.revision());
            assertEquals("person", stored.changedBy());

            assertTrue(repository.save(EditFormats.DEFAULTS, 1, "second", "person"));
            assertFalse(repository.save(typed, 1, "stale", "person"));
            assertEquals(EditFormats.DEFAULTS, repository.effective());

            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                st.execute("SELECT ui2_apply_change_role_grants()");
                assertEquals(2L, Ui2Rows.count(db, "select count(*) from audit_log where table_name = "
                        + "'policy_edit_format_settings'"));
                assertEquals(0L, Ui2Rows.count(db, "select count(*) from audit_log where table_name = "
                        + "'policy_edit_format_settings' and (coalesce(before_state::text, '') like '%TANGO%' "
                        + "or coalesce(after_state::text, '') like '%TANGO%')"));
            }
        }
    }
}
