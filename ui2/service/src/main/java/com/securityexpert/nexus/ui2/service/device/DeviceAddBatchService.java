package com.securityexpert.nexus.ui2.service.device;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * {@code POST /devices/add-batch} (PO 2026-12-16: register every Cisco Nexus switch of the Tufin device list by name; later F5 and
 * APIC): many devices in one call, each with a declared name (V401).
 *
 * <p>Every item goes through {@link DeviceAddSingleService#addSingle(String, String, String, String, String, Optional, String)} --
 * the add-single path: the same vendor mapping and validation, the same DRAFT row, the same confirm job (none for Cisco NX-OS, so
 * no device is contacted), the same one-address-one-device refusal -- in its own transaction, so a refused item never rolls back a
 * sibling already registered, and the call returns one outcome per item. Each item is audited per device exactly like add-single,
 * under {@link ActionRegistry#DEVICE_REGISTER} (so the admin-event notification and the audit screen treat a batch-registered device
 * as a registered device); the route itself is gated by {@link ActionRegistry#DEVICE_REGISTER_BATCH} (security_admin only). Logs
 * carry codes and counts only, never an address or a name.</p>
 *
 * <p>The declared name is presentation only (AGENTS.md identity law): it is checked for shape (non-blank, at most
 * {@link #MAX_NAME_LENGTH} characters, no control character) and stored; it is never compared, deduplicated or used to find a
 * device. Two items with the same declared name and different addresses are two devices; two items with the same address are one
 * device and the second is refused, whatever their names.</p>
 */
public final class DeviceAddBatchService {

    /** At most this many items per call (brief, PO 2026-12-16); a larger list is refused whole, before any write. */
    public static final int MAX_ITEMS = 200;
    public static final int MAX_NAME_LENGTH = 255;
    /** Where a declared name came from when the item does not say: the operator who sent it. */
    public static final String DEFAULT_SOURCE = "operator";

    public static final String REASON_BATCH_EMPTY = "batch_empty";
    public static final String REASON_BATCH_TOO_LARGE = "batch_too_large";
    public static final String REASON_DECLARED_NAME_INVALID = "declared_name_invalid";
    public static final String REASON_DECLARED_NAME_SOURCE_INVALID = "declared_name_source_invalid";
    public static final String REASON_ITEM_MISSING = "item_missing";
    /** The item's transaction failed for a reason that is not a validation or admission refusal; it was rolled back alone. */
    public static final String REASON_ITEM_FAILED = "item_failed";

    /** A source is a short lower-case token (tufin, operator, apic_inventory ...), never free text. */
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9_]{0,63}");
    private static final Pattern CONTROL = Pattern.compile("\\p{Cntrl}");

    private static final Logger LOG = Logger.getLogger(DeviceAddBatchService.class.getName());

    /** One requested device. {@code declaredName} may be null (no name declared); {@code declaredNameSource} defaults to operator. */
    public record Item(String role, String address, String vendor, String credentialReferenceId, String declaredName,
            String declaredNameSource) {
    }

    /** One item's result, in request order: {@code REGISTERED} with the device (and job, null for NX-OS) or {@code REFUSED} with a code. */
    public record ItemOutcome(int index, String status, String deviceId, String jobId, String error, String code) {
        public static final String REGISTERED = "REGISTERED";
        public static final String REFUSED = "REFUSED";
    }

    public sealed interface Outcome {
        /** The batch ran: one outcome per item, and the two counts. */
        record Completed(List<ItemOutcome> items, int registered, int refused) implements Outcome {
        }

        /** The batch itself was refused (empty or above {@link #MAX_ITEMS}): nothing was written. */
        record BatchRefused(String reasonCode) implements Outcome {
        }
    }

    private final DeviceAddSingleService addSingleService;

    public DeviceAddBatchService(DeviceAddSingleService addSingleService) {
        this.addSingleService = Objects.requireNonNull(addSingleService, "addSingleService");
    }

    public Outcome addBatch(String actorFingerprint, List<Item> items) {
        if (items == null || items.isEmpty()) {
            LOG.info("[DEVICE_ADD_BATCH] refused " + REASON_BATCH_EMPTY);
            return new Outcome.BatchRefused(REASON_BATCH_EMPTY);
        }
        if (items.size() > MAX_ITEMS) {
            LOG.info("[DEVICE_ADD_BATCH] refused " + REASON_BATCH_TOO_LARGE + " items=" + items.size());
            return new Outcome.BatchRefused(REASON_BATCH_TOO_LARGE);
        }
        List<ItemOutcome> outcomes = new ArrayList<>(items.size());
        int registered = 0;
        for (int index = 0; index < items.size(); index++) {
            ItemOutcome outcome = addOne(actorFingerprint, index, items.get(index));
            if (ItemOutcome.REGISTERED.equals(outcome.status())) {
                registered++;
            } else {
                // codes only, never an address, a name or a credential
                LOG.info("[DEVICE_ADD_BATCH] item " + index + " refused " + outcome.error() + " " + outcome.code());
            }
            outcomes.add(outcome);
        }
        int refused = items.size() - registered;
        LOG.info("[DEVICE_ADD_BATCH] done items=" + items.size() + " registered=" + registered + " refused=" + refused);
        return new Outcome.Completed(List.copyOf(outcomes), registered, refused);
    }

    private ItemOutcome addOne(String actorFingerprint, int index, Item item) {
        if (item == null) {
            return refused(index, "VALIDATION_FAILED", REASON_ITEM_MISSING);
        }
        Optional<DeviceAddSingleService.DeclaredName> declared;
        String name = item.declaredName() == null ? null : item.declaredName().strip();
        if (name == null || name.isEmpty()) {
            if (item.declaredName() != null) {
                return refused(index, "VALIDATION_FAILED", REASON_DECLARED_NAME_INVALID);
            }
            declared = Optional.empty();
        } else {
            if (name.length() > MAX_NAME_LENGTH || CONTROL.matcher(name).find()) {
                return refused(index, "VALIDATION_FAILED", REASON_DECLARED_NAME_INVALID);
            }
            String source = item.declaredNameSource() == null || item.declaredNameSource().isBlank() ? DEFAULT_SOURCE
                    : item.declaredNameSource().strip();
            if (!SOURCE.matcher(source).matches()) {
                return refused(index, "VALIDATION_FAILED", REASON_DECLARED_NAME_SOURCE_INVALID);
            }
            declared = Optional.of(new DeviceAddSingleService.DeclaredName(name, source));
        }
        // Whitespace around the address is stripped exactly as registration strips it, so the one-address-one-device check
        // compares the value that is stored (a representation-only change, applied identically on both sides).
        String address = item.address() == null ? null : item.address().strip();
        DeviceAddSingleService.Outcome outcome;
        try {
            outcome = addSingleService.addSingle(actorFingerprint, item.role(), address, item.vendor(),
                    item.credentialReferenceId(), declared, ActionRegistry.DEVICE_REGISTER);
        } catch (RuntimeException failure) {
            // One item's transaction failed and rolled back on its own; the batch goes on. The exception class only: a message
            // could carry a value.
            LOG.warning("[DEVICE_ADD_BATCH] item " + index + " failed " + failure.getClass().getSimpleName());
            return refused(index, "ITEM_FAILED", REASON_ITEM_FAILED);
        }
        return switch (outcome) {
            case DeviceAddSingleService.Outcome.Admitted admitted ->
                new ItemOutcome(index, ItemOutcome.REGISTERED, admitted.deviceId(), admitted.jobId(), null, null);
            case DeviceAddSingleService.Outcome.ValidationFailed failed -> refused(index, "VALIDATION_FAILED", failed.reasonCode());
            case DeviceAddSingleService.Outcome.AdmissionRefused refusedAdmission ->
                refused(index, "ADMISSION_REFUSED", refusedAdmission.code());
        };
    }

    private static ItemOutcome refused(int index, String error, String code) {
        return new ItemOutcome(index, ItemOutcome.REFUSED, null, null, error, code);
    }
}
