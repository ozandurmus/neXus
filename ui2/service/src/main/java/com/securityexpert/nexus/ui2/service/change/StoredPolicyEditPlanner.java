package com.securityexpert.nexus.ui2.service.change;

import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.EditPlanner;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** {@link EditCompiler} behind {@link EditPlanner}. */
@Component
public final class StoredPolicyEditPlanner implements EditPlanner {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Override
    public Map<String, Object> plan(EditOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, Map<String, String> labels) {
        return JSON.convertValue(EditCompiler.compile(order, snapshot, inventories, formats, labels),
                new TypeReference<Map<String, Object>>() { });
    }
}
