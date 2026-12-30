package com.securityexpert.nexus.ui2.service.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The settings list: managers with a stored policy or an earlier decision, the others counted; the two numbers. */
class RuleChangeSettingsListTest {

    @Test
    @SuppressWarnings("unchecked")
    void aServerWithoutPolicyIsCountedAndOneWithAStoredPermissionStays() {
        var settings = mock(RuleChangeSettingsRepository.class);
        when(settings.managers()).thenReturn(List.of(manager("with-policy"), manager("log-server-1"),
                manager("log-server-2"), manager("with-permission")));
        when(settings.targetPermissions()).thenReturn(List.of(new RuleChangeSettingsRepository.TargetPermission(
                "with-permission", "domain-one", false, null, "actor", Instant.EPOCH)));
        when(settings.accountPermissions()).thenReturn(List.of());
        when(settings.certificates()).thenReturn(List.of());
        when(settings.vendorSwitches()).thenReturn(List.of());
        var controller = new RuleChangeSettingsController(settings, RuleChangeLock.fromEnvironment(),
                DeviceDeclaredNameRepository.NONE, () -> Map.of("with-policy", "MGR-TANGO-01"),
                () -> Set.of("with-policy"));

        var body = controller.read().getBody();

        assertEquals(2, body.get("managers_without_policy"));
        var rows = (List<Map<String, Object>>) body.get("managers");
        assertEquals(List.of("MGR-TANGO-01", "name not known"), rows.stream().map(r -> r.get("name")).toList());
        assertEquals(List.of("with-policy", "with-permission"), rows.stream().map(r -> r.get("device_id")).toList());
    }

    @Test
    void aPanoramaManagerStoresBothNumbersAndOnlyBelowOneIsRefused() {
        var settings = mock(RuleChangeSettingsRepository.class);
        when(settings.manager("panorama")).thenReturn(Optional.of(new RuleChangeSettingsRepository.Manager(
                "panorama", "panorama", RuleChangeVendor.PALO_ALTO)));
        var request = mock(HttpServletRequest.class);
        when(request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE)).thenReturn("actor");
        var controller = new RuleChangeSettingsController(settings, RuleChangeLock.fromEnvironment(),
                DeviceDeclaredNameRepository.NONE, Map::of, Set::of);

        var stored = controller.dailyLimit("panorama",
                new RuleChangeSettingsController.DailyLimitRequest(20_000, 250), request);

        assertEquals(200, stored.getStatusCode().value());
        verify(settings).setDailyRuleLimit("panorama", 20_000, "actor");
        verify(settings).setJobRuleLimit("panorama", 250, "actor");
        assertEquals(422, controller.dailyLimit("panorama",
                new RuleChangeSettingsController.DailyLimitRequest(null, 0), request).getStatusCode().value());
    }

    private static RuleChangeSettingsRepository.Manager manager(String id) {
        return new RuleChangeSettingsRepository.Manager(id, id, RuleChangeVendor.CHECK_POINT);
    }
}
