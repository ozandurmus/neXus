package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateResolver;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * No gate row opens a rule change request under its own command text for any caller of {@link GateResolver}: the committed
 * rows of the rule change program are keyed by their line id (V469) and read only by that program. A request without a row
 * is refused, and a configuration-write row made up in a test is refused as well.
 */
class RuleChangeRequestsHaveNoGateRowTest {

    private static final List<GateRow> COMMITTED = GateRegistryFixtureLoader.loadFromStream(
            RuleChangeRequestsHaveNoGateRowTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));

    private static final Pattern CHANGING_REQUEST = Pattern.compile("config-lock|type=commit|<commit>|rulebase/security/rules"
            + "|(set|delete|add)-access-rule|(?<![\\w-])(publish|discard)(?![\\w-])");

    private static final List<CanonicalCommandKey> CHANGES = List.of(
            pan("<request><config-lock><add><comment><JOB></comment></add></config-lock></request>"),
            pan("<request><config-lock><remove/></config-lock></request>"),
            pan("type=config&action=set"),
            pan("type=config&action=delete"),
            pan("type=config&action=move"),
            pan("type=commit&action=partial"),
            cp("set-access-rule"), cp("delete-access-rule"), cp("add-access-rule"), cp("publish"), cp("discard"));

    private static CanonicalCommandKey pan(String command) {
        return new CanonicalCommandKey("palo_alto", "panorama", "not_applicable", "PAN_XML_API", command);
    }

    private static CanonicalCommandKey cp(String command) {
        return new CanonicalCommandKey("check_point", "cp_management", "not_applicable", "CP_WEB_API",
                "POST /web_api/" + command);
    }

    @Test
    void theCommittedRegistryHasNoRowUnderTheTextOfAChangingRequest() {
        assertFalse(COMMITTED.isEmpty());
        assertEquals(List.of(), COMMITTED.stream()
                .filter(row -> CHANGING_REQUEST.matcher(row.canonicalCommandKey()).find())
                .map(GateRow::gateId).toList());
    }

    @Test
    void withoutARowEveryChangingRequestIsUnknown() {
        for (CanonicalCommandKey key : CHANGES) {
            assertInstanceOf(GateResolution.Unknown.class, GateResolver.resolve(key,
                    Optional.of(ActionClass.CLASS_3_CONFIGURATION_WRITE),
                    wanted -> COMMITTED.stream().filter(row -> row.key().equals(wanted)).toList()), key.commandKey());
        }
    }

    @Test
    void aSignedOffConfigurationWriteRowMadeInATestIsStillRefused() {
        for (CanonicalCommandKey key : CHANGES) {
            GateRow madeUp = new GateRow("test_only", key.vendor(), key.platformRoleScope(), key.shellContext(),
                    key.transportKind(), key.commandKey(), ActionClass.CLASS_3_CONFIGURATION_WRITE, SignOffState.SIGNED_OFF,
                    60, "none", "none", "none", "none", "none", List.of(), "test");
            assertThrows(IllegalStateException.class,
                    () -> GateResolver.resolve(key, Optional.empty(), wanted -> List.of(madeUp)), key.commandKey());
        }
    }
}
