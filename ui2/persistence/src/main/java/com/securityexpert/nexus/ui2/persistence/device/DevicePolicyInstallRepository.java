package com.securityexpert.nexus.ui2.persistence.device;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Port over {@code device_policy_install} (V60; per virtual system V503). */
public interface DevicePolicyInstallRepository {

    void record(DevicePolicyInstall install);

    Optional<DevicePolicyInstall> find(String deviceId);

    Map<String, DevicePolicyInstall> findAll();

    /**
     * Replaces what the device's row says about its virtual systems with this run's reads (one per virtual system). The
     * device's own (VS 0 / physical) columns are not touched, and {@link #find}/{@link #findAll} never return a row that
     * holds virtual-system reads only.
     */
    default void recordVirtualSystems(String deviceId, List<VirtualSystemPolicyInstall> reads) {
    }

    /** The stored per-virtual-system reads by device id; a device without any is absent. */
    default Map<String, List<VirtualSystemPolicyInstall>> findAllVirtualSystems() {
        return Map.of();
    }

    DevicePolicyInstallRepository NONE = new DevicePolicyInstallRepository() {
        @Override
        public void record(DevicePolicyInstall install) {
        }

        @Override
        public Optional<DevicePolicyInstall> find(String deviceId) {
            return Optional.empty();
        }

        @Override
        public Map<String, DevicePolicyInstall> findAll() {
            return Map.of();
        }
    };
}
