package com.securityexpert.nexus.ui2.service.change;

import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.EditPlanner;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** {@link EditCompiler}, {@link PanEditCompiler} and {@link MergeCompiler} behind {@link EditPlanner}. */
@Component
public final class StoredPolicyEditPlanner implements EditPlanner {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Override
    public Map<String, Object> plan(EditOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, Map<String, String> labels) {
        return plain(EditCompiler.compile(order, snapshot, inventories, formats, labels));
    }

    @Override
    public Map<String, Object> planPanorama(EditOrder order, PolicySnapshot snapshot, PanoramaObjects objects,
            NameFormats formats, Map<String, String> labels) {
        return plain(PanEditCompiler.compile(order, snapshot, objects, formats, labels));
    }

    @Override
    public Map<String, Object> planMerge(MergeOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats) {
        return plain(MergeCompiler.compile(order, snapshot, inventories, formats));
    }

    private static Map<String, Object> plain(Record plan) {
        return JSON.convertValue(plan, new TypeReference<Map<String, Object>>() { });
    }
}
