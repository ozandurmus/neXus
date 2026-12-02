package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore.Row;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Checkpoint;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Decision;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService.Refusal;

/** The kill-switch settings service on an in-memory store: fail-closed load, role and reason refusals, audited change. */
class EventTriggerSettingsServiceTest {

    private static final String ADMIN = "synthetic-security-admin";
    private static final String OPERATOR = "synthetic-operator";
    private static final String SOURCE = "SYNTHETIC-SOURCE-01";

    /** Records every update call (what the audited transaction would carry) and can be made to fail. */
    private static final class Store implements EventTriggerSettingsStore {
        final List<Row> rows = new ArrayList<>();
        final List<String> updates = new ArrayList<>();
        RuntimeException readFailure;
        RuntimeException writeFailure;

        Store(Row... initial) {
            rows.addAll(List.of(initial));
        }

        @Override
        public List<Row> readAll() {
            if (readFailure != null) throw readFailure;
            return List.copyOf(rows);
        }

        @Override
        public Optional<Row> update(String actor, String level, String key, boolean enabled, String reason) {
            if (writeFailure != null) throw writeFailure;
            updates.add(String.join("|", EventTriggerSettingsStore.SET_ACTION, actor, level, key, String.valueOf(enabled), reason));
            for (int i = 0; i < rows.size(); i++) {
                Row row = rows.get(i);
                if (row.level().equals(level) && row.key().equals(key)) {
                    Row changed = new Row(level, key, enabled, reason, actor, Instant.parse("2026-12-01T10:00:00Z"));
                    rows.set(i, changed);
                    return Optional.of(changed);
                }
            }
            return Optional.empty();
        }
    }

    private static Row row(String level, String key, boolean enabled) {
        return new Row(level, key, enabled, "synthetic seed", "migration", Instant.parse("2026-12-01T00:00:00Z"));
    }

    private static Store seeded(boolean global, boolean vendor, boolean source) {
        return new Store(row("GLOBAL", "GLOBAL", global), row("VENDOR", "CHECK_POINT", vendor), row("EVENT_SOURCE", SOURCE, source));
    }

    private static EventTriggerSettingsService service(Store store) {
        return new EventTriggerSettingsService(store, Set.of(ADMIN)::contains);
    }

    @Test
    void loadsTheRowsIntoTheSnapshotTheKillSwitchEvaluates() {
        var service = service(seeded(true, true, true));
        var snapshot = service.load();
        assertTrue(snapshot.globalEnabled());
        assertEquals(Boolean.TRUE, snapshot.vendorEnabled().get("CHECK_POINT"));
        assertEquals(Boolean.TRUE, snapshot.eventSourceEnabled().get(SOURCE));
        assertEquals(Decision.PERMITTED, EventTriggerKillSwitch.evaluate(service::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", SOURCE));
        assertEquals(Decision.KILL_SWITCH_SOURCE_OFF,
                EventTriggerKillSwitch.evaluate(service::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", "SYNTHETIC-SOURCE-02"));
        assertEquals(Decision.KILL_SWITCH_GLOBAL_OFF,
                EventTriggerKillSwitch.evaluate(service(seeded(false, true, true))::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", SOURCE));
    }

    @Test
    void anUnreadableStoreIsTheUnavailableSnapshot() {
        var store = seeded(true, true, true);
        store.readFailure = new IllegalStateException("synthetic database failure");
        var service = service(store);
        var snapshot = service.load();
        assertNull(snapshot.vendorEnabled());
        assertNull(snapshot.eventSourceEnabled());
        assertFalse(snapshot.globalEnabled());
        assertEquals(Decision.KILL_SWITCH_SETTINGS_UNAVAILABLE,
                EventTriggerKillSwitch.evaluate(service::load, Checkpoint.UNCLAIMED_EXEMPTION_CLAIM, "CHECK_POINT", SOURCE));
    }

    @Test
    void aMissingGlobalRowOrAnUnknownLevelIsUnavailableToo() {
        var noGlobal = new Store(row("VENDOR", "CHECK_POINT", true));
        assertEquals(Decision.KILL_SWITCH_SETTINGS_UNAVAILABLE,
                EventTriggerKillSwitch.evaluate(service(noGlobal)::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", SOURCE));
        var unknownLevel = new Store(row("GLOBAL", "GLOBAL", true), row("TENANT", "X", true));
        assertNull(service(unknownLevel).load().vendorEnabled());
    }

    @Test
    void aCallerThatIsNotASecurityAdminChangesNothing() {
        var store = seeded(false, false, false);
        var service = service(store);
        for (String caller : new String[] {OPERATOR, "", null}) {
            var outcome = service.set(caller, "GLOBAL", "GLOBAL", true, "a long enough reason");
            assertEquals(Refusal.NOT_SECURITY_ADMIN, outcome.refusal());
            assertFalse(outcome.isChanged());
        }
        assertEquals(List.of(), store.updates);
        assertFalse(store.rows.get(0).enabled());
        // A role check that itself fails is no.
        var throwing = new EventTriggerSettingsService(store, actor -> {
            throw new IllegalStateException("synthetic evaluator failure");
        });
        assertEquals(Refusal.NOT_SECURITY_ADMIN, throwing.set(ADMIN, "GLOBAL", "GLOBAL", true, "a long enough reason").refusal());
    }

    @Test
    void aReasonShorterThanEightCharactersOrLongerThanFiveHundredIsRefused() {
        var store = seeded(false, false, false);
        var service = service(store);
        assertEquals(Refusal.REASON_TOO_SHORT, service.set(ADMIN, "GLOBAL", "GLOBAL", true, "1234567").refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set(ADMIN, "GLOBAL", "GLOBAL", true, "   short   ").refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.set(ADMIN, "GLOBAL", "GLOBAL", true, null).refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.set(ADMIN, "GLOBAL", "GLOBAL", true, "x".repeat(501)).refusal());
        assertEquals(List.of(), store.updates);
        assertTrue(service.set(ADMIN, "GLOBAL", "GLOBAL", true, "12345678").isChanged(), "eight characters are enough");
    }

    @Test
    void aLevelAndKeyPairThatDoesNotExistIsRefusedAndNothingIsCreated() {
        var store = seeded(false, false, false);
        var service = service(store);
        assertEquals(Refusal.UNKNOWN_SETTING, service.set(ADMIN, "VENDOR", "NO_SUCH_VENDOR", true, "a long enough reason").refusal());
        assertEquals(Refusal.UNKNOWN_SETTING, service.set(ADMIN, "TENANT", "X", true, "a long enough reason").refusal());
        assertEquals(Refusal.UNKNOWN_SETTING, service.set(ADMIN, null, "X", true, "a long enough reason").refusal());
        assertEquals(Refusal.UNKNOWN_SETTING, service.set(ADMIN, "VENDOR", " ", true, "a long enough reason").refusal());
        assertEquals(3, store.rows.size());
    }

    @Test
    void anAcceptedChangeGoesToTheAuditedStoreWithTheActorAndTheReasonAndTakesEffectOnTheNextLoad() {
        var store = seeded(false, true, true);
        var service = service(store);
        var outcome = service.set(ADMIN, "GLOBAL", "GLOBAL", true, "  Pilot starts, all safeguards in place  ");
        assertTrue(outcome.isChanged());
        assertEquals("Pilot starts, all safeguards in place", outcome.changed().reason());
        assertEquals(ADMIN, outcome.changed().updatedBy());
        assertEquals(List.of("event_trigger_settings_set|" + ADMIN + "|GLOBAL|GLOBAL|true|Pilot starts, all safeguards in place"),
                store.updates, "one audited update carrying the action id, the actor and the reason");
        assertTrue(service.load().globalEnabled(), "the change applies on the next read, no restart");
        service.set(ADMIN, "EVENT_SOURCE", SOURCE, false, "Source misbehaves, off");
        assertEquals(Decision.KILL_SWITCH_SOURCE_OFF,
                EventTriggerKillSwitch.evaluate(service::load, Checkpoint.UNCLAIMED_EXEMPTION_CLAIM, "CHECK_POINT", SOURCE));
    }

    @Test
    void aFailingStoreIsARefusalNotAnException() {
        var store = seeded(false, false, false);
        store.writeFailure = new IllegalStateException("synthetic database failure");
        assertEquals(Refusal.STORE_UNAVAILABLE, service(store).set(ADMIN, "GLOBAL", "GLOBAL", true, "a long enough reason").refusal());
    }
}
