package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The complete set of administrator accounts one stored-configuration source states for one device in one collection.
 * An empty list is a statement ("this configuration lists no account"); a source that could not be parsed produces no
 * snapshot at all, so the previous set is left alone. Replaces the device's rows of {@link #source()} atomically.
 *
 * @param source the stored-config source token ({@code FORTIOS_SYSTEM_ADMIN}, {@code ASA_USERNAME}, {@code PAN_MGT_CONFIG},
 *               {@code GAIA_USER}); another lane's source (Check Point management administrators) is a separate set
 */
public record AdminAccountSnapshot(String source, List<DeviceAdminAccount> accounts) {

    public static final String FORTIOS_SYSTEM_ADMIN = "FORTIOS_SYSTEM_ADMIN";
    public static final String ASA_USERNAME = "ASA_USERNAME";
    public static final String PAN_MGT_CONFIG = "PAN_MGT_CONFIG";
    public static final String GAIA_USER = "GAIA_USER";

    private static final Pattern SOURCE = Pattern.compile("[A-Z][A-Z0-9_]{2,40}");

    public AdminAccountSnapshot {
        Objects.requireNonNull(source, "source");
        if (!SOURCE.matcher(source).matches()) throw new IllegalArgumentException("malformed source token");
        // One row per (device, account name, source): a repeated name keeps its first statement.
        java.util.Map<String, DeviceAdminAccount> byName = new java.util.LinkedHashMap<>();
        for (DeviceAdminAccount a : accounts) byName.putIfAbsent(a.accountName(), a);
        accounts = List.copyOf(byName.values());
    }
}
