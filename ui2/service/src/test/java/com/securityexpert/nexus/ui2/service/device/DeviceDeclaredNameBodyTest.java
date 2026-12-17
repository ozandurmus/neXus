package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository.DeclaredName;

/**
 * V401: the registry list and detail carry the declared name only while the device has no observed hostname, labelled by {@code
 * name_basis}; the observed hostname always wins, and the keys are always present (null when there is nothing to show).
 */
class DeviceDeclaredNameBodyTest {

    private static final Optional<DeclaredName> DECLARED = Optional.of(new DeclaredName("dev-1", "SW-TANGO-01", "tufin"));

    private static Map<String, Object> body(Optional<String> observed, Optional<DeclaredName> declared) {
        Map<String, Object> body = new LinkedHashMap<>();
        DeviceRegistrationController.putDeclaredName(body, observed, declared);
        return body;
    }

    @Test
    void aDeclaredNameIsShownAndLabelledWhileNoHostnameIsObserved() {
        Map<String, Object> body = body(Optional.empty(), DECLARED);
        assertEquals("SW-TANGO-01", body.get("declared_name"));
        assertEquals("tufin", body.get("declared_name_source"));
        assertEquals("declared", body.get("name_basis"));
    }

    @Test
    void anObservedHostnameAlwaysWinsOverTheDeclaredName() {
        Map<String, Object> body = body(Optional.of("FW-OBSERVED-01"), DECLARED);
        assertNull(body.get("declared_name"));
        assertNull(body.get("declared_name_source"));
        assertEquals("observed", body.get("name_basis"));
    }

    @Test
    void aBlankObservedHostnameCountsAsAbsentAndNeitherNameLeavesEveryKeyNull() {
        assertEquals("declared", body(Optional.of("  "), DECLARED).get("name_basis"));
        Map<String, Object> none = body(Optional.empty(), Optional.empty());
        assertTrue(none.containsKey("declared_name") && none.containsKey("declared_name_source") && none.containsKey("name_basis"));
        assertNull(none.get("declared_name"));
        assertNull(none.get("name_basis"));
    }
}
