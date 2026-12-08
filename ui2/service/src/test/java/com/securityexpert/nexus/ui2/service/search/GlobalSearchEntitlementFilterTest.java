package com.securityexpert.nexus.ui2.service.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ModuleEntitlements;

/**
 * Module structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4): every role searches, and the server keeps
 * each caller to the slices of its entitled business modules -- a slice it may not see is absent, never an empty list
 * that reads as "no match".
 */
class GlobalSearchEntitlementFilterTest {

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final DevicePlatformFactsRepository facts = mock(DevicePlatformFactsRepository.class);
    private final TransactionBoundary transactions = mock(TransactionBoundary.class);
    private final PolicyQueryService policies = mock(PolicyQueryService.class);
    private final GlobalSearchService search;

    GlobalSearchEntitlementFilterTest() {
        byte[] key = String.join("-", "synthetic", "search", "scope", "0001").getBytes(StandardCharsets.UTF_8);
        var masking = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        when(devices.listAll()).thenReturn(List.of(new DeviceSummaryRecord("dev-synthetic-1", "gateway", "check_point",
                DeviceEnrollmentState.ENROLLED, Optional.of("FW-TANGO-04"), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.of("192.0.2.14"), Optional.empty(), false, false)));
        when(facts.findAll()).thenReturn(Map.of());
        when(policies.searchAddresses(anyString(), anyInt(), anyInt(), anyBoolean())).thenReturn(Map.of(
                "items", List.of(Map.of("name", "OBJ-SYNTHETIC-HOST")), "total", 1));
        search = new GlobalSearchService(devices, facts, transactions, masking, policies);
    }

    @Test
    void aPolicyOnlyCallerGetsThePolicyObjectsAndNoInventorySlice() {
        var out = search.search("192.0.2.14", 20, false, "", 0, Set.of(ModuleEntitlements.POLICY));
        assertEquals(List.of("policy"), out.get("searched_modules"));
        assertEquals(List.of(), out.get("devices"), "no device hit outside inventory");
        assertTrue(out.containsKey("policy_objects"));
        assertFalse(out.containsKey("interfaces"));
        assertFalse(out.containsKey("routes"));
        assertEquals(Map.of("policy_objects", 1L), out.get("counts"));
        // The inventory slices are never queried (no database read at all for interfaces and routes).
        verifyNoInteractions(transactions);
    }

    @Test
    void aRecoveryOnlyCallerSearchesNeitherInventoryNorPolicy() {
        var out = search.search("192.0.2.14", 20, false, "", 0, Set.of(ModuleEntitlements.RECOVERY));
        assertEquals(List.of("recovery"), out.get("searched_modules"));
        assertEquals(List.of(), out.get("devices"));
        assertEquals(Map.of(), out.get("counts"));
        verify(policies, never()).searchAddresses(anyString(), anyInt(), anyInt(), anyBoolean());
        verifyNoInteractions(transactions);
    }

    @Test
    void anInventoryCallerFindsTheDeviceAndAnEmptyScopeFindsNothing() {
        when(transactions.inTransaction(org.mockito.ArgumentMatchers.any())).thenReturn(List.of());
        var hostname = search.search("FW-TANGO", 20, false, "", 0, Set.of(ModuleEntitlements.INVENTORY));
        // A hostname search also reads configuration runs; the mocked boundary answers no rows, so only the device hit.
        assertEquals(List.of("inventory"), hostname.get("searched_modules"));
        assertEquals(1, ((List<?>) hostname.get("devices")).size());
        var none = search.search("FW-TANGO", 20, false, "", 0, Set.of());
        assertEquals(List.of(), none.get("searched_modules"));
        assertEquals(List.of(), none.get("devices"));
    }
}
