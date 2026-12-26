package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAddresses;

/**
 * Parser of `show ipv4 [vrf all] interface` (XR4, XR5) and `show ip interface` (IO4). Only the header, the address, the
 * routing table and the access list lines are taken; every other line of a block is read and dropped. An access list is
 * kept as applied or not; its name is not kept. An interface without IPv4 is a normal entry with no address.
 */
public final class RouterInterfaceParser {
    private RouterInterfaceParser() {}

    public enum State { UP, DOWN, ADMIN_DOWN }

    public record Address(String address, int prefixLength, boolean secondary) {}

    /**
     * {@code addresses} is empty (UNKNOWN) when an address line was not readable or a cut block shows none; an empty list
     * means the router printed none. {@code complete}: the answer went on past this block.
     */
    public record Interface(String name, Optional<State> state, Optional<State> protocolState, Optional<String> vrf,
            Optional<List<Address>> addresses, Optional<Boolean> inboundAcl, Optional<Boolean> outboundAcl,
            boolean complete) {}

    public record Interfaces(List<Interface> interfaces) {

        /**
         * One entry per interface of both reads (XR4 and XR5 list the same table twice): an equal entry is stored once; of two
         * different ones the first wins unless only the second is complete.
         */
        public Interfaces merge(Interfaces other) {
            Map<String, Interface> byName = new LinkedHashMap<>();
            for (Interface entry : interfaces) byName.put(entry.name(), entry);
            for (Interface entry : other.interfaces) {
                byName.merge(entry.name(), entry, (kept, next) -> !kept.complete() && next.complete() ? next : kept);
            }
            return new Interfaces(List.copyOf(byName.values()));
        }
    }

    private static final Pattern HEADER = Pattern.compile("(?<name>\\S+) is (?<state>[A-Za-z][A-Za-z ]*?)(?: \\([^)]*\\))?, "
            + "(?:line|ipv4) protocol is (?<protocol>[A-Za-z]+)(?: \\([^)]*\\))?");
    private static final Map<String, State> STATES = Map.of("up", State.UP, "Up", State.UP, "down", State.DOWN, "Down",
            State.DOWN, "administratively down", State.ADMIN_DOWN, "Shutdown", State.ADMIN_DOWN);
    private static final Pattern ADDRESS =
            Pattern.compile("(?<kind>Internet|Secondary) address (?:is )?(?<ip>[0-9.]+)/(?<length>3[0-2]|[12]?[0-9])");
    private static final Pattern XR_VRF = Pattern.compile("Vrf is (\\S+) \\(vrfid [^)]*\\)");
    private static final Pattern IOS_VRF = Pattern.compile("VPN Routing/Forwarding \"([^\"]+)\"");
    private static final Pattern ACL = Pattern.compile("(?<direction>Outgoing|Inbound)\\s+(?<common>[Cc]ommon\\s+)?"
            + "access list is (?<value>.+?)(?:,\\s*access list is (?<second>.+))?");
    private static final String NO_IPV4 = "Internet protocol processing disabled";

    public static RouterAnswer<Interfaces> parse(RouterKind kind, String text) {
        return RouterText.read(text, null, lines -> {
            List<Interface> interfaces = new ArrayList<>();
            Block block = null;
            long read = 0;
            long unreadable = 0;
            for (String raw : lines) {
                String line = raw.strip();
                if (line.contains("line protocol is") || line.contains("ipv4 protocol is")) {
                    if (block != null) interfaces.add(block.build(kind, true));
                    Matcher header = HEADER.matcher(line);
                    // A header of another form ends the block: its lines belong to no known interface.
                    block = header.matches() ? new Block(header) : null;
                    if (block == null) unreadable++;
                    else read++;
                } else if (block != null && block.take(line)) {
                    read++;
                } else {
                    unreadable++;
                }
            }
            if (block != null) interfaces.add(block.build(kind, false));
            return interfaces.isEmpty() ? RouterAnswer.notReadable(unreadable)
                    : RouterAnswer.read(new Interfaces(List.copyOf(interfaces)), read, unreadable);
        });
    }

    /** The lines of one interface. */
    private static final class Block {
        private final String name;
        private final Optional<State> state;
        private final Optional<State> protocol;
        private final List<Address> addresses = new ArrayList<>();
        private final Acl inbound = new Acl();
        private final Acl outbound = new Acl();
        private String vrf;
        private boolean addressUnreadable;
        private boolean vrfUnreadable;
        private boolean anyUnreadable;
        private boolean ended;

        Block(Matcher header) {
            name = header.group("name");
            state = Optional.ofNullable(STATES.get(header.group("state")));
            protocol = Optional.ofNullable(STATES.get(header.group("protocol")));
        }

        /** False when the line is one of the taken facts and is not readable. */
        boolean take(String line) {
            boolean readable = true;
            if (line.startsWith("Internet address is ") || line.startsWith("Secondary address ")) {
                readable = address(line);
                addressUnreadable |= !readable;
            } else if (line.startsWith("Vrf is ") || line.startsWith("VPN Routing/Forwarding ")) {
                Matcher matcher = line.startsWith("Vrf") ? XR_VRF.matcher(line) : IOS_VRF.matcher(line);
                readable = matcher.matches() && vrf == null;
                if (readable) vrf = matcher.group(1);
                vrfUnreadable |= !readable;
            } else if ((line.startsWith("Outgoing ") || line.startsWith("Inbound ")) && line.contains("access list")) {
                readable = acl(line);
                if (!readable) (line.startsWith("Outgoing") ? outbound : inbound).unreadable = true;
            } else if (line.equals(NO_IPV4) || line.startsWith("Table Id is ") || line.startsWith("BGP Policy Mapping is ")) {
                ended = true;
            }
            anyUnreadable |= !readable;
            return readable;
        }

        private boolean address(String line) {
            Matcher matcher = ADDRESS.matcher(line);
            if (!matcher.matches() || !NxosAddresses.ipv4(matcher.group("ip"))) return false;
            boolean secondary = matcher.group("kind").equals("Secondary");
            // A second primary address means a header was not seen.
            if (!secondary && addresses.stream().anyMatch(a -> !a.secondary())) return false;
            addresses.add(new Address(matcher.group("ip"), Integer.parseInt(matcher.group("length")), secondary));
            return true;
        }

        private boolean acl(String line) {
            Matcher matcher = ACL.matcher(line);
            if (!matcher.matches()) return false;
            Acl direction = matcher.group("direction").equals("Outgoing") ? outbound : inbound;
            direction.take(matcher.group("value"), matcher.group("common") != null);
            if (matcher.group("second") != null) direction.take(matcher.group("second"), false);
            return true;
        }

        Interface build(RouterKind kind, boolean followed) {
            boolean complete = followed || ended;
            Optional<List<Address>> known = addressUnreadable || (!complete && addresses.isEmpty()) ? Optional.empty()
                    : Optional.of(List.copyOf(addresses));
            Optional<String> table = vrfUnreadable ? Optional.empty() : Optional.ofNullable(vrf);
            // IOS prints the routing table only for an interface outside the default one. That is concluded only for a whole,
            // fully read block with an address; IOS XR always prints it.
            if (kind == RouterKind.IOS && vrf == null && complete && !anyUnreadable && !addresses.isEmpty()) {
                table = Optional.of(RouterRouteParser.DEFAULT_TABLE);
            }
            return new Interface(name, state, protocol, table, known, inbound.applied(), outbound.applied(), complete);
        }
    }

    /** One direction: applied when any list is named; not applied only when the interface's own list line says so. */
    private static final class Acl {
        private boolean named;
        private boolean ownNotSet;
        private boolean unreadable;

        void take(String value, boolean common) {
            if (!value.startsWith("not set")) named = true;
            else if (!common) ownNotSet = true;
        }

        Optional<Boolean> applied() {
            if (named) return Optional.of(true);
            return ownNotSet && !unreadable ? Optional.of(false) : Optional.empty();
        }
    }
}
