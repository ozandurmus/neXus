package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parsers of `show version` (XR1, IO1) and `show inventory` (XR2, IO2). A fact printed with two different values, or not
 * at all, is empty (UNKNOWN). The serial is an opaque exact string.
 */
public final class RouterIdentityParsers {
    private RouterIdentityParsers() {}

    public record Version(Optional<String> softwareVersion, Optional<String> model) {}

    /** {@code chassisSerial} is empty unless exactly one chassis entry holds one. */
    public record Inventory(Optional<String> chassisSerial) {}

    private static final Pattern XR_VERSION =
            Pattern.compile("Cisco IOS XR Software, Version ([0-9][^\\s\\[,]*)(?:\\s*\\[[^\\]]*\\])?");
    private static final Pattern XE_VERSION = Pattern.compile("Cisco IOS XE Software, Version ([0-9][^\\s,]*)");
    private static final Pattern IOS_VERSION = Pattern.compile("Cisco IOS Software.*, Version ([0-9][^\\s,]*),.*");
    private static final Pattern XR_MODEL = Pattern.compile("cisco (\\S+)(?: Series)? \\(.*\\) processor\\b.*");
    private static final Pattern IOS_MODEL = Pattern.compile("[Cc]isco (\\S+) \\([^)]*\\) processor\\b.*");

    private static final Pattern NAME = Pattern.compile("NAME:\\s*\"([^\"]*)\",\\s*DESCR:\\s*\".*\"");
    private static final Pattern PID = Pattern.compile("PID:[^,]*,\\s*VID:[^,]*,\\s*SN:(.*)");
    private static final Pattern XR_CHASSIS = Pattern.compile("Rack [0-9]{1,3}");
    private static final Pattern IOS_CHASSIS = Pattern.compile("Chassis");

    /**
     * The router kind a {@code show version} answer names by its software line. Empty when it names neither or both: that
     * says nothing about the kind.
     */
    public static Optional<RouterKind> namedKind(String text) {
        boolean xr = false;
        boolean ios = false;
        for (String raw : text.split("\n")) {
            String line = raw.strip();
            xr |= line.startsWith("Cisco IOS XR Software");
            ios |= line.startsWith("Cisco IOS XE Software") || line.startsWith("Cisco IOS Software");
        }
        return xr == ios ? Optional.empty() : Optional.of(xr ? RouterKind.IOS_XR : RouterKind.IOS);
    }

    public static RouterAnswer<Version> version(RouterKind kind, String text) {
        return RouterText.read(text, null, lines -> {
            Set<String> versions = new LinkedHashSet<>();
            Set<String> classic = new LinkedHashSet<>();
            Set<String> models = new LinkedHashSet<>();
            for (String raw : lines) {
                String line = raw.strip();
                if (kind == RouterKind.IOS_XR) {
                    collect(XR_VERSION, line, versions);
                    collect(XR_MODEL, line, models);
                } else {
                    collect(XE_VERSION, line, versions);
                    collect(IOS_VERSION, line, classic);
                    collect(IOS_MODEL, line, models);
                }
            }
            // IOS XE prints its version a second time in the classic form, spelled differently: the XE line decides.
            Optional<String> version = single(versions.isEmpty() ? classic : versions);
            Optional<String> model = single(models);
            return version.isEmpty() && model.isEmpty() ? RouterAnswer.notReadable(lines.size())
                    : RouterAnswer.read(new Version(version, model), lines.size(), 0);
        });
    }

    public static RouterAnswer<Inventory> inventory(RouterKind kind, String text) {
        Pattern chassis = kind == RouterKind.IOS_XR ? XR_CHASSIS : IOS_CHASSIS;
        return RouterText.read(text, null, lines -> {
            List<String> serials = new ArrayList<>();
            String name = null;
            long read = 0;
            long unreadable = 0;
            int chassisEntries = 0;
            for (String raw : lines) {
                String line = raw.strip();
                Matcher named = NAME.matcher(line);
                Matcher pid = PID.matcher(line);
                if (named.matches()) {
                    if (name != null) unreadable++;
                    name = named.group(1);
                    if (chassis.matcher(name).matches()) chassisEntries++;
                } else if (pid.matches() && name != null) {
                    read += 2;
                    String serial = pid.group(1).strip();
                    if (chassis.matcher(name).matches() && !serial.isEmpty()) serials.add(serial);
                    name = null;
                } else {
                    unreadable++;
                }
            }
            if (name != null) unreadable++;
            if (read == 0) return RouterAnswer.notReadable(unreadable);
            Optional<String> serial = chassisEntries == 1 && serials.size() == 1 ? Optional.of(serials.get(0))
                    : Optional.empty();
            return RouterAnswer.read(new Inventory(serial), read, unreadable);
        });
    }

    private static void collect(Pattern pattern, String line, Set<String> into) {
        Matcher matcher = pattern.matcher(line);
        if (matcher.matches()) into.add(matcher.group(1));
    }

    private static Optional<String> single(Set<String> values) {
        return values.size() == 1 ? Optional.of(values.iterator().next()) : Optional.empty();
    }
}
