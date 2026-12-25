package com.securityexpert.nexus.ui2.worker.inventory.f5;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Answer.Entry;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read.State;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroName;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/** S1 version, S2 partition count and S3 route domains. Pure functions over one answer. */
public final class F5SystemParsers {
    private F5SystemParsers() {}

    /** One route domain. Names are held in memory to join rows. */
    public record RouteDomain(NitroName name, NitroValue<Integer> id, NitroValue<NitroName> parent, NitroValue<Boolean> strict,
            NitroValue<List<NitroName>> vlans) {}

    private static final Pattern VERSION =
            Pattern.compile("(?m)^[ \\t]*Version[ \\t]+([0-9]{1,3}\\.[0-9]{1,3})(?![0-9])");
    private static final Pattern ID = Pattern.compile("[0-9]{1,5}");
    private static final Map<String, Boolean> STRICT = Map.of("enabled", true, "disabled", false);

    /** S1: the major.minor number only (D-1). Nothing else of the version table is read. */
    public static F5Read<String> version(String answer) {
        if (answer == null || answer.isBlank()) return F5Read.notRead(State.NO_OBJECTS_RETURNED);
        if (answer.length() > F5Answer.MAX_CHARS) return F5Read.notRead(State.OVER_LIMIT);
        if (answer.lines().anyMatch(line -> F5Answer.errorLine(line, 0))) return F5Read.notRead(State.REFUSED);
        Set<String> versions = new HashSet<>();
        Matcher line = VERSION.matcher(answer);
        while (line.find()) versions.add(line.group(1));
        return versions.size() == 1 ? F5Read.of(versions.iterator().next()) : F5Read.notRead(State.MALFORMED);
    }

    /** S2: how many partitions were listed. No partition name leaves this method. */
    public static F5Read<Integer> partitions(String answer) {
        F5Read<List<Entry>> read = F5Answer.objects(answer, "auth", "partition");
        if (!read.read()) return F5Read.notRead(read.state());
        return distinct(read.value()) ? F5Read.of(read.value().size()) : F5Read.notRead(State.MALFORMED);
    }

    /** S3. An absent property is UNKNOWN. */
    public static F5Read<List<RouteDomain>> routeDomains(String answer) {
        F5Read<List<Entry>> read = F5Answer.objects(answer, "net", "route-domain");
        if (!read.read()) return F5Read.notRead(read.state());
        if (!distinct(read.value())) return F5Read.notRead(State.MALFORMED);
        List<RouteDomain> domains = new ArrayList<>();
        for (Entry object : read.value()) {
            domains.add(new RouteDomain(F5Answer.name(object), id(object), F5Answer.reference(object, "parent"),
                    F5Answer.word(object, "strict", STRICT), F5Answer.names(object, "vlans")));
        }
        return F5Read.of(List.copyOf(domains));
    }

    private static boolean distinct(List<Entry> objects) {
        Set<NitroName> seen = new HashSet<>();
        return objects.stream().map(F5Answer::name).allMatch(name -> name != null && seen.add(name));
    }

    private static NitroValue<Integer> id(Entry object) {
        NitroValue<String> text = F5Answer.text(object, "id");
        if (!text.known()) return NitroValue.unknown(text.reason());
        if (!ID.matcher(text.value()).matches()) return NitroValue.unknown(Unknown.BAD_VALUE);
        int id = Integer.parseInt(text.value());
        return id <= 65_534 ? NitroValue.of(id) : NitroValue.unknown(Unknown.BAD_VALUE);
    }
}
