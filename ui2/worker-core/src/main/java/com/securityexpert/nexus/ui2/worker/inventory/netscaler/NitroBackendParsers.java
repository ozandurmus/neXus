package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/** N12a service groups, N12b members, N12c services and N12d server objects. Member and service health is not read. */
public final class NitroBackendParsers {
    private NitroBackendParsers() {}

    public record ServiceGroup(NitroName name, NitroValue<Integer> td, NitroValue<String> serviceType,
            NitroValue<Boolean> useSourceIp, NitroValue<Boolean> netProfile) {}

    public record Member(NitroValue<NitroName> group, NitroValue<NitroName> server, NitroValue<String> address,
            NitroValue<Integer> port) {}

    /** {@code useSourceIp} unknown with reason {@code MISSING}: the service inherits the global mode (TS C-U1). */
    public record Service(NitroName name, NitroValue<NitroName> server, NitroValue<String> address,
            NitroValue<Integer> port, NitroValue<Integer> td, NitroValue<String> serviceType,
            NitroValue<Boolean> useSourceIp, NitroValue<Boolean> netProfile) {}

    /** {@code dnsNamed}: the server is defined by a domain name, which is not kept. An absent key is unknown, not "no". */
    public record Server(NitroName name, NitroValue<String> address, NitroValue<Boolean> dnsNamed, NitroValue<Integer> td) {}

    private static final Map<String, Boolean> YES_NO = Map.of("YES", true, "NO", false);

    public static NitroRead<Named<ServiceGroup>> serviceGroups(byte[] body) {
        return NitroAnswer.named(body, "servicegroup", "servicegroupname", (name, row) -> new ServiceGroup(name, td(row),
                serviceType(row), NitroAnswer.word(row, "usip", YES_NO), NitroAnswer.presence(row, "netprofile")));
    }

    public static NitroRead<List<Member>> members(byte[] body) {
        return NitroAnswer.list(body, "servicegroup_servicegroupmember_binding", row -> new Member(
                NitroAnswer.name(row, "servicegroupname"), NitroAnswer.name(row, "servername"),
                realAddress(row, "ip"), port(row)));
    }

    public static NitroRead<Named<Service>> services(byte[] body) {
        return NitroAnswer.named(body, "service", "name", (name, row) -> new Service(name,
                NitroAnswer.name(row, "servername"), serviceAddress(row), port(row), td(row), serviceType(row),
                NitroAnswer.word(row, "usip", YES_NO), NitroAnswer.presence(row, "netprofile")));
    }

    public static NitroRead<Named<Server>> servers(byte[] body) {
        return NitroAnswer.named(body, "server", "name", (name, row) -> {
            NitroValue<String> domain = NitroAnswer.text(row, "domain");
            NitroValue<Boolean> dnsNamed = domain.known() ? NitroValue.of(true)
                    // A present, blank domain says there is none; an absent key says nothing.
                    : row.path("domain").isTextual() && domain.reason() == Unknown.MISSING ? NitroValue.of(false)
                    : NitroValue.unknown(domain.reason());
            NitroValue<String> address = dnsNamed.known() && dnsNamed.value()
                    ? NitroValue.unknown(Unknown.DNS_NAMED) : realAddress(row, "ipaddress");
            return new Server(name, address, dnsNamed, td(row));
        });
    }

    /** A service carries {@code ipaddress}; an {@code ip} without it, or one that differs, is UNKNOWN (contract 5). */
    private static NitroValue<String> serviceAddress(JsonNode row) {
        NitroValue<String> address = realAddress(row, "ipaddress");
        JsonNode ip = row.get("ip");
        if (ip == null || ip.isNull() || !address.known()) return address;
        return ip.isTextual() && ip.asText().equals(address.value()) ? address : NitroValue.unknown(Unknown.CONFLICT);
    }

    /** {@code 0.0.0.0} is no server address. */
    private static NitroValue<String> realAddress(JsonNode row, String key) {
        NitroValue<String> address = NitroAnswer.ipv4(row, key);
        return address.known() && address.value().equals("0.0.0.0") ? NitroValue.unknown(Unknown.BAD_VALUE) : address;
    }

    private static NitroValue<Integer> port(JsonNode row) {
        return NitroAnswer.number(row, "port", 0, 65535);
    }

    private static NitroValue<Integer> td(JsonNode row) {
        return NitroAnswer.number(row, "td", 0, 4094);
    }

    private static NitroValue<String> serviceType(JsonNode row) {
        return NitroAnswer.word(row, "servicetype", NitroVirtualServerParsers.SERVICE_TYPES);
    }
}
