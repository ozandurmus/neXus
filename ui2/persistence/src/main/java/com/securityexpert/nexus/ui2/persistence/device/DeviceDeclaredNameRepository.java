package com.securityexpert.nexus.ui2.persistence.device;

import java.util.Map;
import java.util.Optional;

/**
 * Read port over {@code devices.declared_name} / {@code devices.declared_name_source} (V401): the name an operator or an external
 * list (for example the Tufin SecureTrack device list) declared for a device at registration. It is written only in the device
 * row's own INSERT ({@link DeviceDraft#declaredName()}, {@link JooqDeviceRepository#registerDraft}), so a device and its
 * declared name commit or roll back together; this port only reads it, by device ID.
 *
 * <p><b>Presentation only.</b> A declared name is never an identity or a join key (AGENTS.md identity law; "presentation identity
 * != security identity"): no deduplication, identity comparison, cluster/HA pairing or evidence join may read it. Identity stays on
 * the recorded and observed identity (observed hostname, first-contact identity, endpoint address). The registry shows it only while
 * the device has no observed hostname, labelled as declared, and the aiview projection masks it like a hostname.</p>
 *
 * <p>One exception (Product Owner direction, 2026-12-24): a Tufin rule query may use it to find the firewall an operator's
 * typed name, or a Tufin device name, means. The result line shows what the name was resolved to; nothing is written and no
 * identity, pairing or cluster is derived from it.</p>
 */
public interface DeviceDeclaredNameRepository {

    /** One device's declared name and where it came from; never an identity. */
    record DeclaredName(String deviceId, String name, String source) {
    }

    Optional<DeclaredName> find(String deviceId);

    /** Every device that carries a declared name, by device ID. */
    Map<String, DeclaredName> findAll();

    DeviceDeclaredNameRepository NONE = new DeviceDeclaredNameRepository() {
        @Override
        public Optional<DeclaredName> find(String deviceId) {
            return Optional.empty();
        }

        @Override
        public Map<String, DeclaredName> findAll() {
            return Map.of();
        }
    };
}
