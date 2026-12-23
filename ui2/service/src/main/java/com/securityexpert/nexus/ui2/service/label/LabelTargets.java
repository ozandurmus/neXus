package com.securityexpert.nexus.ui2.service.label;

import java.util.List;

/**
 * The stored firewalls and policies a label can be attached to: read from what Overwatch already holds. No device contact,
 * no command, no collection.
 */
public interface LabelTargets {

    /** {@code hostname}: observed; {@code declaredName}: the registry's presentation-only name, used while none was observed. */
    record DeviceTarget(String id, String hostname, String declaredName, String cluster, String vendor, String role,
            String managementAddress) {
        /** The firewalls are what the Labels page lists and what suggestions are made for. */
        boolean firewall() {
            return "gateway".equals(role) || "firewall".equals(role);
        }

        String name() {
            return hostname != null && !hostname.isBlank() ? hostname : declaredName;
        }
    }

    /** {@code deviceIds}: the firewalls the stored policy is installed on. */
    record PolicyTarget(String id, String sourceId, String name, String containerName, String vendor, List<String> deviceIds) {
        public PolicyTarget {
            deviceIds = List.copyOf(deviceIds);
        }
    }

    /** {@code complete} is false when part of the policy list could not be read; a missing policy then proves nothing. */
    record PolicyTargets(List<PolicyTarget> policies, boolean complete) {
        public PolicyTargets {
            policies = List.copyOf(policies);
        }
    }

    List<DeviceTarget> devices();

    PolicyTargets policies();
}
