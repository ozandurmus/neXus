package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAddresses;

/**
 * Parsers of `show hsrp brief` (XR10), `show standby brief` (IO8) and IOS `show vrrp brief` (IO9). Only headers were
 * measured, so the rows follow Cisco's documented layout:
 * <ul>
 *   <li>`show standby` and `show vrrp`, First Hop Redundancy Protocols Command Reference:
 *       https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp_fhrp/command/fhp-cr-book/fhp-s1.html</li>
 *   <li>IOS XR `show hsrp brief`: the measured header, which names the same columns (contract source X-3; its sample was
 *       not readable on 2026-12-26).</li>
 * </ul>
 * A line that does not fit is counted, never guessed. The member's own state only; the peer columns are one side's claim
 * and are dropped.
 */
public final class RouterGatewayParsers {
    private RouterGatewayParsers() {}

    public enum Protocol { HSRP, VRRP }

    public enum State { INITIAL, LEARN, LISTEN, SPEAK, STANDBY, ACTIVE, BACKUP, MASTER }

    public record Group(Protocol protocol, String interfaceName, int group, boolean ipv6, Optional<State> state,
            Optional<String> virtualAddress) {}

    public record Groups(List<Group> groups) {}

    private static final String INTERFACE = "(?<intf>[A-Za-z][A-Za-z0-9/.:_-]{0,63})";
    private static final String PEER = "(?:local|unknown|[0-9A-Fa-f.:]{2,45})";
    private static final Pattern HSRP_HEADER = Pattern.compile("Interface\\s+Grp\\s+Prio?\\s+P\\s+State\\s+Active(?: addr)?"
            + "\\s+Standby(?: addr)?\\s+(?:Group addr|Virtual IP)");
    private static final Pattern HSRP_ROW = Pattern.compile(INTERFACE + "\\s+(?<group>[0-9]{1,4})\\s+[0-9]{1,3}\\s+(?:P\\s+)?"
            + "(?<state>[A-Za-z]{2,16})\\s+" + PEER + "\\s+" + PEER + "\\s+(?<vip>unknown|[0-9A-Fa-f.:]{2,45})");
    private static final Pattern VRRP_HEADER = Pattern.compile(
            "Interface\\s+Grp\\s+A-F\\s+Pri\\s+Time\\s+Own\\s+Pre\\s+State\\s+Master addr/Group addr");
    private static final Pattern VRRP_ROW = Pattern.compile(INTERFACE + "\\s+(?<group>[0-9]{1,3})\\s+(?<family>IPv4|IPv6)"
            + "\\s+[0-9]{1,3}\\s+[0-9]{1,8}\\s+(?:[YN]\\s+){0,2}(?<state>[A-Z]{2,16})\\s+(?:AF-UNDEFINED|"
            + "[0-9A-Fa-f.:]{2,45}(?:\\(local\\))?)\\s+(?<vip>no address|[0-9A-Fa-f.:]{2,45})");
    private static final List<String> LEGEND = List.of("P indicates configured to preempt.", "|");
    private static final Map<String, State> HSRP_STATES = Map.of("Init", State.INITIAL, "Initial", State.INITIAL, "Learn",
            State.LEARN, "Listen", State.LISTEN, "Speak", State.SPEAK, "Standby", State.STANDBY, "Active", State.ACTIVE);
    private static final Map<String, State> VRRP_STATES =
            Map.of("INIT", State.INITIAL, "BACKUP", State.BACKUP, "MASTER", State.MASTER);

    /** XR10 and IO8. */
    public static RouterAnswer<Groups> hsrp(String text) {
        return parse(Protocol.HSRP, text, HSRP_HEADER, HSRP_ROW, HSRP_STATES);
    }

    /** IO9, the VRRPv3 form whose header was measured. */
    public static RouterAnswer<Groups> vrrp(String text) {
        return parse(Protocol.VRRP, text, VRRP_HEADER, VRRP_ROW, VRRP_STATES);
    }

    private static RouterAnswer<Groups> parse(Protocol protocol, String text, Pattern headerShape, Pattern rowShape,
            Map<String, State> states) {
        return RouterText.read(text, null, lines -> {
            List<Group> groups = new ArrayList<>();
            boolean header = false;
            boolean ipv6Section = false;
            long read = 0;
            long unreadable = 0;
            for (String raw : lines) {
                String line = raw.strip();
                Matcher row;
                if (headerShape.matcher(line).matches()) {
                    header = true;
                    read++;
                } else if (LEGEND.contains(line)) {
                    read++;
                } else if (line.equals("IPv4 Groups:") || line.equals("IPv6 Groups:")) {
                    ipv6Section = line.startsWith("IPv6");
                    header = false;
                    read++;
                } else if (header && (row = rowShape.matcher(line)).matches()) {
                    boolean ipv6 = protocol == Protocol.VRRP ? row.group("family").equals("IPv6") : ipv6Section;
                    String vip = row.group("vip");
                    Optional<String> address = NxosAddresses.ipv4(vip) || NxosAddresses.ipv6(vip) ? Optional.of(vip)
                            : Optional.empty();
                    groups.add(new Group(protocol, row.group("intf"), Integer.parseInt(row.group("group")), ipv6,
                            Optional.ofNullable(states.get(row.group("state"))), address));
                    read++;
                } else {
                    unreadable++;
                }
            }
            if (!groups.isEmpty()) return RouterAnswer.read(new Groups(List.copyOf(groups)), read, unreadable);
            // Headers only is the answer of a router without groups.
            return unreadable == 0 ? RouterAnswer.empty(read) : RouterAnswer.notReadable(read + unreadable);
        });
    }
}
