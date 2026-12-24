package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRead.NotRead;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosValue.Unknown;

/**
 * The text parser of `show hsrp brief`, from the columns Cisco documents (NX-API CLI reference 9.3(x), "HSRP Commands",
 * and the Nexus Unicast Routing Command Reference): legend lines, then `Interface Grp Prio P State Active addr Standby
 * addr Group addr`. After the group number, `*` marks an IPv6 group and `#` a bundle. Any other line refuses the whole
 * answer. The peer columns are one side's claim and are dropped.
 */
public final class NxosHsrpBriefParser {
    private NxosHsrpBriefParser() {}

    static final int MAX_GROUPS = 4096;

    public enum State { INITIAL, LEARN, LISTEN, SPEAK, STANDBY, ACTIVE }

    /** The member's own view of one group; only its own state decides "active". */
    public record Group(String interfaceName, int group, boolean ipv6, NxosValue<Integer> priority, boolean preempt,
            NxosValue<State> state, NxosValue<String> virtualAddress) {}

    public record Groups(List<Group> groups) {}

    private static final Map<String, State> STATES = Map.of("Initial", State.INITIAL, "Learn", State.LEARN, "Listen",
            State.LISTEN, "Speak", State.SPEAK, "Standby", State.STANDBY, "Active", State.ACTIVE);
    private static final List<Pattern> LEGEND = List.of(
            Pattern.compile("\\*?:IPv6 group\\s+#:\\s*group belongs to a bundle"),
            Pattern.compile("P indicates configured to preempt\\."), Pattern.compile("\\|"));
    private static final Pattern HEADER =
            Pattern.compile("Interface\\s+Grp\\s+Prio\\s+P\\s+State\\s+Active addr\\s+Standby addr\\s+Group addr");
    private static final String PEER = "(?:local|unknown|[0-9A-Fa-f.:]{2,45})";
    private static final Pattern ROW = Pattern.compile("(?<intf>[A-Za-z][A-Za-z0-9/.-]{0,63})\\s+(?<group>[0-9]{1,4})"
            + "\\s*(?<marks>[*#](?:\\s*[*#])?)?\\s+(?<prio>[0-9]{1,3})\\s+(?:(?<preempt>P)\\s+)?(?<state>[A-Za-z]{2,16})"
            + "\\s+" + PEER + "\\s+" + PEER + "\\s+(?<vip>unknown|[0-9A-Fa-f.:]{2,45})(?:\\s+\\((?:conf|impl auto EUI64)\\))?");

    public static NxosRead<Groups> parse(String text) {
        if (text == null || text.isBlank()) return NxosRead.notRead(NotRead.EMPTY);
        if (text.length() > NxosAnswerText.MAX_CHARS) return NxosRead.notRead(NotRead.OVER_LIMIT);
        if (NxosAnswerText.errorShaped(text.strip())) return NxosRead.notRead(NotRead.COMMAND_REFUSED);
        if (NxosAnswerText.secretShaped(text)) return NxosRead.notRead(NotRead.SECRET_SHAPED);
        boolean header = false;
        List<Group> groups = new ArrayList<>();
        for (String raw : (Iterable<String>) text.lines()::iterator) {
            String line = raw.strip();
            if (line.isEmpty()) continue;
            if (!header) {
                if (HEADER.matcher(line).matches()) header = true;
                else if (LEGEND.stream().noneMatch(p -> p.matcher(line).matches())) {
                    return NxosRead.notRead(NotRead.LAYOUT_MISMATCH);
                }
                continue;
            }
            Matcher row = ROW.matcher(line);
            if (!row.matches()) return NxosRead.notRead(NotRead.LAYOUT_MISMATCH);
            if (groups.size() == MAX_GROUPS) return NxosRead.notRead(NotRead.TOO_MANY);
            groups.add(group(row));
        }
        // A header with no line under it may be a cut answer: it is not "no groups".
        if (!header || groups.isEmpty()) return NxosRead.notRead(NotRead.LAYOUT_MISMATCH);
        return NxosRead.of(new Groups(List.copyOf(groups)));
    }

    private static Group group(Matcher row) {
        int priority = Integer.parseInt(row.group("prio"));
        State state = STATES.get(row.group("state"));
        String vip = row.group("vip");
        String marks = row.group("marks");
        return new Group(row.group("intf"), Integer.parseInt(row.group("group")), marks != null && marks.contains("*"),
                priority > 255 ? NxosValue.unknown(Unknown.BAD_VALUE) : NxosValue.of(priority),
                row.group("preempt") != null,
                state == null ? NxosValue.unknown(Unknown.UNKNOWN_WORD) : NxosValue.of(state),
                vip.equals("unknown") ? NxosValue.unknown(Unknown.UNKNOWN_WORD)
                        : NxosAddresses.ipv4(vip) || NxosAddresses.ipv6(vip) ? NxosValue.of(vip)
                        : NxosValue.unknown(Unknown.BAD_VALUE));
    }
}
