package com.securityexpert.nexus.ui2.jobs.routerread;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
import com.securityexpert.nexus.ui2.platform.ActionClass;

/**
 * The regular read of one Cisco IOS XR or IOS router, started by hand (PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md
 * sections 1 to 4; ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md, FROZEN, sections 1 to 7). The literals, their order, timeouts
 * and size rows are the approved ones of {@link Row}, shared with the trial; each is a signed-off class 0 gate row of its own
 * under the read's scope, so the trial's {@code MEASUREMENT_ONLY} rows stay what they are. No schedule exists.
 */
public final class CiscoRouterRead {
    private CiscoRouterRead() {}

    /** The read of an enrolled router. */
    public static final String CAPABILITY = "cisco_router_inventory_read";
    /** The same read of a {@code DRAFT} router: the chassis serial becomes the baseline in the same session. */
    public static final String CONFIRM_CAPABILITY = ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ROUTER;
    public static final Set<String> VENDORS = RouterCommandTrial.VENDORS;

    /** The read and the confirm job. */
    public static final List<String> JOB_TYPES = List.of(CONFIRM_CAPABILITY, CAPABILITY);

    /** Every job that logs in to a router with its registered account; step 0 of each is the login. */
    public static final List<String> LOGIN_JOB_TYPES =
            List.of(CONFIRM_CAPABILITY, CAPABILITY, RouterCommandTrial.CAPABILITY);

    public static String platformRoleScope(String vendor) {
        return vendor + "_router_read";
    }

    public static String gateId(Row row) {
        String kind = RouterCommandTrial.VENDOR_IOSXR.equals(row.vendor()) ? "iosxr_router_" : "ios_router_";
        return kind + row.name().toLowerCase(Locale.ROOT);
    }

    public static CanonicalCommandKey key(Row row) {
        return new CanonicalCommandKey(row.vendor(), platformRoleScope(row.vendor()), RouterCommandTrial.SHELL_CONTEXT,
                RouterCommandTrial.TRANSPORT_KIND, row.literal());
    }

    /**
     * The signed-off class 0 gate of one row; empty when the row is missing, ambiguous, not signed off, not a read, carries
     * another literal, scope, gate id or timeout, or trips the write-marker denylist.
     */
    public static Optional<GateResolution.Known> gate(Row row, GateRegistryPort registry) {
        if (row == null || registry == null) return Optional.empty();
        try {
            List<GateRow> matches = registry.findByCanonicalKey(key(row));
            if (matches == null || matches.size() != 1) return Optional.empty();
            GateRow found = matches.get(0);
            boolean exact = gateId(row).equals(found.gateId()) && row.vendor().equals(found.vendor())
                    && platformRoleScope(row.vendor()).equals(found.platformRoleScope())
                    && RouterCommandTrial.SHELL_CONTEXT.equals(found.shellContext())
                    && RouterCommandTrial.TRANSPORT_KIND.equals(found.transportKind())
                    && row.literal().equals(found.canonicalCommandKey()) && found.signOffState() == SignOffState.SIGNED_OFF
                    && found.actionClass() == ActionClass.CLASS_0_READ && found.timeoutS() == row.timeoutS()
                    && !found.violatesWriteMarkerDenylist();
            return exact ? Optional.of(new GateResolution.Known(found.gateId(), found.actionClass(), found.timeoutS()))
                    : Optional.empty();
        } catch (RuntimeException invalidGate) {
            return Optional.empty();
        }
    }
}
