package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionRepository;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentSnapshot;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDraft;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;
import com.securityexpert.nexus.ui2.service.security.routes.PlatformRoutes;

/**
 * {@code POST /devices/add-batch} (PO 2026-12-16): every item through the add-single path, one transaction per item, refused per
 * item; a declared name (V401) stored with the device and never used as an identity; cisco_nxos registered DRAFT with no job (no
 * device contact). Synthetic names and documentation addresses only.
 */
class DeviceAddBatchServiceTest {

    private static final String CREDENTIAL_REF = "cred-ref-synthetic";
    private static final String ACTOR = "actor-security-admin-synthetic";

    /** Snapshots the fakes before each item's transaction and restores them if it throws (jOOQ's rollback, simulated). */
    private static final class RollbackAwareTransactionBoundary implements TransactionBoundary {
        private final FakeDeviceRepository devices;

        RollbackAwareTransactionBoundary(FakeDeviceRepository devices) {
            this.devices = devices;
        }

        @Override
        public <T> T inTransaction(Function<DSLContext, T> work) {
            List<DeviceDraft> registered = new ArrayList<>(devices.registered);
            Map<String, DeviceRecord> byId = new HashMap<>(devices.byId);
            Map<String, String> byAddress = new HashMap<>(devices.byAddress);
            try {
                return work.apply(null);
            } catch (RuntimeException e) {
                devices.registered.clear();
                devices.registered.addAll(registered);
                devices.byId.clear();
                devices.byId.putAll(byId);
                devices.byAddress.clear();
                devices.byAddress.putAll(byAddress);
                throw e;
            }
        }
    }

    private static final class FakeDeviceRepository implements DeviceRepository {
        final List<DeviceDraft> registered = new ArrayList<>();
        final List<String> registerActions = new ArrayList<>();
        final Map<String, DeviceRecord> byId = new HashMap<>();
        final Map<String, String> byAddress = new HashMap<>();
        /** Every value the one-address-one-device check looked up: addresses only, never a declared name. */
        final List<String> addressLookups = new ArrayList<>();
        /** A registration at this address fails like a database refusal (the item's own transaction rolls back). */
        String failingAddress;

        @Override
        public Optional<String> findDeviceIdByEndpointAddress(String addressRef) {
            addressLookups.add(addressRef);
            return Optional.ofNullable(byAddress.get(addressRef));
        }

        @Override
        public Optional<DeviceRecord> find(String deviceId) {
            return Optional.ofNullable(byId.get(deviceId));
        }

        @Override
        public Optional<EndpointRecord> findEndpoint(String endpointId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public Optional<EndpointRecord> findEndpointByDeviceId(String deviceId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public String registerDraft(DeviceDraft draft, String actorFingerprint, String actionId) {
            if (draft.addressRef().equals(failingAddress)) {
                throw new IllegalStateException("synthetic database refusal");
            }
            registered.add(draft);
            registerActions.add(actionId);
            byAddress.put(draft.addressRef(), draft.deviceId());
            byId.put(draft.deviceId(), new DeviceRecord(draft.deviceId(), draft.role(), draft.vendorHint(),
                    draft.registrationSource(), Instant.now(), draft.isTestTarget(), DeviceEnrollmentState.DRAFT,
                    false, draft.credentialReferenceId()));
            return draft.deviceId();
        }

        @Override
        public boolean transitionEnrollmentState(String deviceId, DeviceEnrollmentState fromState,
                DeviceEnrollmentState toState, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public boolean withdrawDraft(String deviceId, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public boolean setDisabled(String deviceId, boolean disabled, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public boolean recordConfirmSuccess(String deviceId, DeviceConfirmFacts facts, String actorFingerprint,
                String actionId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public Optional<DeviceConfirmFacts> findConfirmFacts(String deviceId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public List<DeviceSummaryRecord> listAll() {
            throw new UnsupportedOperationException("not used by this test");
        }
    }

    private static final class InMemoryJobs implements JobAdmissionRepository {
        final Map<String, String> jobs = new HashMap<>();

        @Override
        public Optional<String> createRequestedIfAbsent(String jobId, String idempotencyKey, String capabilityId,
                String targetDeviceId, String actionClassId, String actorFingerprint, String actionId) {
            jobs.put(idempotencyKey, jobId);
            return Optional.of(jobId);
        }

        @Override
        public Optional<String> createRequestedIfAbsentForRun(String jobId, String idempotencyKey, String capabilityId,
                String targetRunId, String actionClassId, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not used by this test");
        }

        @Override
        public Optional<String> findByIdempotencyKey(String idempotencyKey) {
            return Optional.ofNullable(jobs.get(idempotencyKey));
        }
    }

    private final FakeDeviceRepository devices = new FakeDeviceRepository();
    private final InMemoryJobs jobs = new InMemoryJobs();
    private final DeviceAddBatchService batch;

    DeviceAddBatchServiceTest() {
        CredentialReferenceRepository credentials = new CredentialReferenceRepository() {
            @Override
            public boolean exists(String credentialReferenceId) {
                return CREDENTIAL_REF.equals(credentialReferenceId);
            }

            @Override
            public Optional<CredentialReferenceRecord> find(String credentialReferenceId) {
                throw new UnsupportedOperationException("not used by this test");
            }
        };
        // An empty capability registry: any confirm admission would be refused, so a registered Nexus proves no job was asked.
        JobAdmissionService admission = new JobAdmissionService(CapabilityRegistry.of(List.of()),
                deviceId -> Optional.ofNullable(devices.byId.get(deviceId))
                        .map(d -> new DeviceEnrollmentSnapshot(d.deviceId(), d.enrollmentState(), d.disabled())),
                jobs);
        DeviceAddSingleService single = new DeviceAddSingleService(new RollbackAwareTransactionBoundary(devices),
                new DeviceRegistrationService(devices, credentials), admission, devices);
        batch = new DeviceAddBatchService(single);
    }

    private static DeviceAddBatchService.Item nexus(String address, String name) {
        return new DeviceAddBatchService.Item("gateway", address, "cisco_nxos", CREDENTIAL_REF, name, "tufin");
    }

    /** The declared name each registered draft carried in its own INSERT, by device ID. */
    private Map<String, DeviceDeclaredNameRepository.DeclaredName> declared() {
        Map<String, DeviceDeclaredNameRepository.DeclaredName> out = new LinkedHashMap<>();
        for (DeviceDraft d : devices.registered) {
            d.declaredName().ifPresent(name -> out.put(d.deviceId(),
                    new DeviceDeclaredNameRepository.DeclaredName(d.deviceId(), name, d.declaredNameSource().orElseThrow())));
        }
        return out;
    }

    private static DeviceAddBatchService.Outcome.Completed completed(DeviceAddBatchService.Outcome outcome) {
        return assertInstanceOf(DeviceAddBatchService.Outcome.Completed.class, outcome);
    }

    @Test
    void aBatchOfNexusSwitchesRegistersEachDraftWithItsDeclaredNameAndNoJob() {
        var result = completed(batch.addBatch(ACTOR, List.of(nexus("192.0.2.11", "SW-TANGO-01"), nexus("192.0.2.12", "SW-TANGO-02"),
                nexus("192.0.2.13", "SW-TANGO-03"))));

        assertEquals(3, result.registered());
        assertEquals(0, result.refused());
        assertEquals(3, devices.registered.size());
        for (int i = 0; i < 3; i++) {
            DeviceAddBatchService.ItemOutcome item = result.items().get(i);
            assertEquals(i, item.index());
            assertEquals(DeviceAddBatchService.ItemOutcome.REGISTERED, item.status());
            assertNull(item.jobId(), "no confirm job for Nexus: no device contact");
            assertEquals(DeviceEnrollmentState.DRAFT, devices.byId.get(item.deviceId()).enrollmentState());
            assertEquals("ssh_exec", devices.registered.get(i).transportKind());
            assertEquals(new DeviceDeclaredNameRepository.DeclaredName(item.deviceId(), "SW-TANGO-0" + (i + 1), "tufin"),
                    declared().get(item.deviceId()));
        }
        assertTrue(jobs.jobs.isEmpty(), "nothing admitted against any DRAFT device");
        // audited per device exactly like add-single
        assertEquals(List.of(ActionRegistry.DEVICE_REGISTER, ActionRegistry.DEVICE_REGISTER, ActionRegistry.DEVICE_REGISTER),
                devices.registerActions);
    }

    @Test
    void aDuplicateAddressIsRefusedPerItemAndTheRestOfTheBatchStillRegisters() {
        batch.addBatch(ACTOR, List.of(nexus("192.0.2.20", "SW-JULIET-20")));
        var result = completed(batch.addBatch(ACTOR, List.of(nexus("192.0.2.20", "SW-JULIET-20"), nexus("192.0.2.21", "SW-JULIET-21"),
                nexus(" 192.0.2.21 ", "SW-JULIET-21B"))));

        assertEquals(List.of("REFUSED", "REGISTERED", "REFUSED"), result.items().stream().map(DeviceAddBatchService.ItemOutcome::status).toList());
        assertEquals("ADMISSION_REFUSED", result.items().get(0).error());
        assertEquals("DUPLICATE_ADDRESS", result.items().get(0).code());
        assertEquals("DUPLICATE_ADDRESS", result.items().get(2).code(), "a duplicate inside the same batch, whitespace aside");
        assertEquals(1, result.registered());
        assertEquals(2, result.refused());
        assertEquals(2, devices.registered.size());
        assertEquals(2, declared().size(), "a refused item leaves no declared name behind");
    }

    @Test
    void anInvalidItemIsRefusedAloneWithItsCode() {
        var result = completed(batch.addBatch(ACTOR, java.util.Arrays.asList(
                new DeviceAddBatchService.Item("gateway", "192.0.2.30", "no_such_vendor", CREDENTIAL_REF, "SW-BRAVO-30", "tufin"),
                new DeviceAddBatchService.Item("gateway", "192.0.2.31", "cisco_nxos", "missing-credential-ref", "SW-BRAVO-31", "tufin"),
                new DeviceAddBatchService.Item("management_server", "192.0.2.32", "cisco_nxos", CREDENTIAL_REF, "SW-BRAVO-32", "tufin"),
                nexus("192.0.2.33", "   "),
                nexus("192.0.2.34", "SW-BRAVO\u000734"),
                nexus("192.0.2.35", "S".repeat(DeviceAddBatchService.MAX_NAME_LENGTH + 1)),
                new DeviceAddBatchService.Item("gateway", "192.0.2.36", "cisco_nxos", CREDENTIAL_REF, "SW-BRAVO-36", "Tufin list"),
                new DeviceAddBatchService.Item("gateway", "not an address", "cisco_nxos", CREDENTIAL_REF, "SW-BRAVO-37", "tufin"),
                null,
                nexus("192.0.2.39", "SW-BRAVO-39"))));

        List<String> codes = result.items().stream().map(DeviceAddBatchService.ItemOutcome::code).toList();
        assertEquals(java.util.Arrays.asList(DeviceRegistrationService.REASON_VENDOR_HINT_INVALID,
                DeviceRegistrationService.REASON_CREDENTIAL_REFERENCE_NOT_FOUND,
                DeviceRegistrationService.REASON_VENDOR_HINT_INVALID,
                DeviceAddBatchService.REASON_DECLARED_NAME_INVALID,
                DeviceAddBatchService.REASON_DECLARED_NAME_INVALID,
                DeviceAddBatchService.REASON_DECLARED_NAME_INVALID,
                DeviceAddBatchService.REASON_DECLARED_NAME_SOURCE_INVALID,
                DeviceRegistrationService.REASON_ADDRESS_REF_INVALID,
                DeviceAddBatchService.REASON_ITEM_MISSING,
                null), codes);
        assertEquals(1, result.registered());
        assertEquals(9, result.refused());
        assertEquals(1, devices.registered.size());
        assertEquals("192.0.2.39", devices.registered.get(0).addressRef());
    }

    @Test
    void anItemWithoutADeclaredNameRegistersLikeAddSingleAndAMissingSourceIsTheOperator() {
        var result = completed(batch.addBatch(ACTOR, List.of(
                new DeviceAddBatchService.Item("gateway", "192.0.2.40", "cisco_nxos", CREDENTIAL_REF, null, null),
                new DeviceAddBatchService.Item("gateway", "192.0.2.41", "cisco_nxos", CREDENTIAL_REF, "  SW-ROMEO-41 ", null))));

        assertEquals(2, result.registered());
        assertFalse(declared().containsKey(result.items().get(0).deviceId()));
        assertEquals(new DeviceDeclaredNameRepository.DeclaredName(result.items().get(1).deviceId(), "SW-ROMEO-41",
                DeviceAddBatchService.DEFAULT_SOURCE), declared().get(result.items().get(1).deviceId()));
    }

    @Test
    void theDeclaredNameIsNeverAnIdentity() {
        // Same declared name, different addresses: two devices. Different declared name, same address: one device, second refused.
        var result = completed(batch.addBatch(ACTOR, List.of(nexus("192.0.2.50", "SW-ECHO-50"), nexus("192.0.2.51", "SW-ECHO-50"),
                nexus("192.0.2.50", "SW-ECHO-OTHER"))));

        assertEquals(List.of("REGISTERED", "REGISTERED", "REFUSED"),
                result.items().stream().map(DeviceAddBatchService.ItemOutcome::status).toList());
        assertNotEquals(result.items().get(0).deviceId(), result.items().get(1).deviceId());
        assertEquals("DUPLICATE_ADDRESS", result.items().get(2).code());
        // The one-address-one-device check looked up addresses only; no lookup ever carried a declared name.
        assertEquals(List.of("192.0.2.50", "192.0.2.51", "192.0.2.50"), devices.addressLookups);
        // The opaque device ID is never derived from the declared name.
        devices.registered.forEach(d -> assertFalse(d.deviceId().contains("ECHO"), d.deviceId()));
    }

    @Test
    void anItemWhoseTransactionFailsIsRolledBackAloneAndTheBatchGoesOn() {
        devices.failingAddress = "192.0.2.60";
        var result = completed(batch.addBatch(ACTOR, List.of(nexus("192.0.2.60", "SW-KILO-60"), nexus("192.0.2.61", "SW-KILO-61"))));

        assertEquals(DeviceAddBatchService.ItemOutcome.REFUSED, result.items().get(0).status());
        assertEquals(DeviceAddBatchService.REASON_ITEM_FAILED, result.items().get(0).code());
        assertEquals(DeviceAddBatchService.ItemOutcome.REGISTERED, result.items().get(1).status());
        assertEquals(List.of("192.0.2.61"), devices.registered.stream().map(DeviceDraft::addressRef).toList());
        assertEquals(1, declared().size(), "the failed item left neither a device nor a declared name");
    }

    @Test
    void anEmptyOrOversizedBatchIsRefusedWholeBeforeAnyWrite() {
        assertEquals(DeviceAddBatchService.REASON_BATCH_EMPTY, assertInstanceOf(DeviceAddBatchService.Outcome.BatchRefused.class,
                batch.addBatch(ACTOR, List.of())).reasonCode());
        List<DeviceAddBatchService.Item> tooMany = new ArrayList<>();
        for (int i = 0; i <= DeviceAddBatchService.MAX_ITEMS; i++) {
            tooMany.add(nexus("198.51.100." + (i % 250), "SW-LIMA-" + i));
        }
        assertEquals(201, tooMany.size());
        assertEquals(DeviceAddBatchService.REASON_BATCH_TOO_LARGE, assertInstanceOf(DeviceAddBatchService.Outcome.BatchRefused.class,
                batch.addBatch(ACTOR, tooMany)).reasonCode());
        assertTrue(devices.registered.isEmpty());
        assertTrue(devices.addressLookups.isEmpty());

        List<DeviceAddBatchService.Item> exactly = new ArrayList<>();
        for (int i = 0; i < DeviceAddBatchService.MAX_ITEMS; i++) {
            exactly.add(nexus("198.51.100." + i, "SW-LIMA-" + i));
        }
        var result = completed(batch.addBatch(ACTOR, exactly));
        assertEquals(DeviceAddBatchService.MAX_ITEMS, result.registered(), "200 is allowed");
    }

    @Test
    void theRouteIsSecurityAdminOnlyAndAiviewIsRefused() {
        assertEquals(ActionRegistry.DEVICE_REGISTER_BATCH,
                ModuleRoutes.ACTION_ID_BY_ROUTE.get("POST /devices/add-batch"));
        assertEquals(PlatformRoutes.MODULE, ModuleRoutes.moduleOf("POST /devices/add-batch"));
        var action = new ActionRegistry().find(ActionRegistry.DEVICE_REGISTER_BATCH).orElseThrow();
        assertEquals(java.util.Set.of(RoleToken.SECURITY_ADMIN), action.requiredRoleTokens());
        assertFalse(action.requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER), "aiview (replay viewer) is refused");
        assertFalse(action.requiredRoleTokens().contains(RoleToken.ONBOARDING_ADMIN));
        // add-single keeps its own grant
        assertEquals(java.util.Set.of(RoleToken.ONBOARDING_ADMIN),
                new ActionRegistry().find(ActionRegistry.DEVICE_REGISTER).orElseThrow().requiredRoleTokens());
    }
}
