package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/** N9 and N13a virtual servers, N11a, N11b and N13b bindings. Pure functions over one answer. */
public final class NitroVirtualServerParsers {
    private NitroVirtualServerParsers() {}

    public enum Kind { LB, CS }

    public enum RedirectionMode { IP, MAC, IPTUNNEL, TOS }

    /**
     * A virtual server. {@code enabled} is only "DISABLED or not" (health is not kept). The policy, backup, address set and net
     * profile values say that something is configured; names and expressions are not kept.
     */
    public record VirtualServer(NitroName name, Kind kind, NitroValue<Integer> td, NitroValue<String> address,
            NitroValue<String> ipPattern, NitroValue<String> ipMask, NitroValue<Integer> addressRange,
            NitroValue<Integer> port, NitroValue<String> serviceType, NitroValue<RedirectionMode> redirectionMode,
            NitroValue<Boolean> enabled, NitroValue<Boolean> listenPolicy, NitroValue<Boolean> backupServer,
            NitroValue<Boolean> ipSet, NitroValue<Boolean> netProfile) {}

    public record Binding(NitroValue<NitroName> server, NitroValue<NitroName> target) {}

    /** {@code defaultTarget}: the bound LB server. {@code policyTarget}: a policy chooses a target; which traffic is unknown. */
    public record ContentBinding(NitroValue<NitroName> server, NitroValue<NitroName> defaultTarget,
            NitroValue<Boolean> policyTarget) {}

    private static final Map<String, RedirectionMode> MODES = Stream.of(RedirectionMode.values())
            .collect(Collectors.toMap(Enum::name, Function.identity()));
    /** The {@code curstate} words; {@code UNKNOWN} is deliberately not listed. */
    private static final Map<String, Boolean> CURRENT_STATES = Map.of("UP", true, "DOWN", true, "BUSY", true,
            "OUT OF SERVICE", true, "GOING OUT OF SERVICE", true, "DOWN WHEN GOING OUT OF SERVICE", true,
            "DISABLED", false);
    /** The service type words; another word is UNKNOWN. */
    static final Map<String, String> SERVICE_TYPES = Stream.of("HTTP", "FTP", "TCP", "UDP", "SSL", "SSL_BRIDGE", "SSL_TCP",
            "DTLS", "NNTP", "RPCSVR", "DNS", "ADNS", "DNS_TCP", "ADNS_TCP", "SNMP", "RTSP", "DHCPRA", "ANY", "SIP_UDP",
            "SIP_TCP", "SIP_SSL", "PUSH", "SSL_PUSH", "RADIUS", "RDP", "MYSQL", "MSSQL", "ORACLE", "MONGO", "MONGO_TLS",
            "DIAMETER", "SSL_DIAMETER", "TFTP", "SMPP", "PPTP", "GRE", "SYSLOGTCP", "SYSLOGUDP", "FIX", "SSL_FIX",
            "USER_TCP", "USER_SSL_TCP", "PROXY", "QUIC", "HTTP_QUIC", "MQTT", "MQTT_TLS")
            .collect(Collectors.toUnmodifiableMap(Function.identity(), Function.identity()));

    public static NitroRead<Named<VirtualServer>> loadBalancing(byte[] body) {
        return NitroAnswer.named(body, "lbvserver", "name", (name, row) -> server(name, Kind.LB, row,
                NitroAnswer.word(row, "m", MODES), NitroAnswer.word(row, "curstate", CURRENT_STATES),
                NitroAnswer.presence(row, "backupvserver")));
    }

    /** N13a does not ask for the redirection mode, the state or a backup server, so they are unknown. */
    public static NitroRead<Named<VirtualServer>> contentSwitching(byte[] body) {
        return NitroAnswer.named(body, "csvserver", "name", (name, row) -> server(name, Kind.CS, row,
                NitroValue.unknown(Unknown.NOT_READ), NitroValue.unknown(Unknown.NOT_READ),
                NitroValue.unknown(Unknown.NOT_READ)));
    }

    public static NitroRead<List<Binding>> serviceGroupBindings(byte[] body) {
        return NitroAnswer.list(body, "lbvserver_servicegroup_binding", row -> new Binding(NitroAnswer.name(row, "name"),
                NitroAnswer.name(row, "servicegroupname")));
    }

    public static NitroRead<List<Binding>> serviceBindings(byte[] body) {
        return NitroAnswer.list(body, "lbvserver_service_binding", row -> new Binding(NitroAnswer.name(row, "name"),
                NitroAnswer.name(row, "servicename")));
    }

    public static NitroRead<List<ContentBinding>> contentSwitchingBindings(byte[] body) {
        return NitroAnswer.list(body, "csvserver_lbvserver_binding", row -> new ContentBinding(
                NitroAnswer.name(row, "name"), NitroAnswer.name(row, "lbvserver"),
                NitroAnswer.presence(row, "targetvserver")));
    }

    private static VirtualServer server(NitroName name, Kind kind, JsonNode row, NitroValue<RedirectionMode> mode,
            NitroValue<Boolean> enabled, NitroValue<Boolean> backup) {
        NitroValue<String> listen = NitroAnswer.text(row, "listenpolicy");
        // The reference gives the default "NONE": the presence of the key proves nothing.
        NitroValue<Boolean> listenPolicy = listen.known() ? NitroValue.of(!listen.value().equals("NONE"))
                : NitroValue.unknown(listen.reason());
        return new VirtualServer(name, kind, NitroAnswer.number(row, "td", 0, 4094), NitroAnswer.ipv4(row, "ipv46"),
                NitroAnswer.ipv4(row, "ippattern"), NitroAnswer.ipv4(row, "ipmask"),
                NitroAnswer.number(row, "range", 0, 65535), NitroAnswer.number(row, "port", 0, 65535),
                NitroAnswer.word(row, "servicetype", SERVICE_TYPES), mode, enabled, listenPolicy, backup,
                NitroAnswer.presence(row, "ipset"), NitroAnswer.presence(row, "netprofile"));
    }
}
