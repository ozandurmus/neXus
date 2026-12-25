package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRead.NotRead;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosValue.Unknown;

/**
 * Parsers of the switch's own facts: `show version`, `show inventory`, `show feature` and `show vdc`, each with `| json`.
 * Pure functions over the answer text. `host_name` and every non-chassis inventory entry are not read.
 */
public final class NxosDeviceParsers {
    private NxosDeviceParsers() {}

    static final int MAX_INVENTORY_ENTRIES = 4096;
    static final int MAX_FEATURE_ROWS = 4096;
    static final int MAX_VDCS = 64;

    /** `show version`: the board id (second identity token) and the NX-OS version. */
    public record Version(String boardId, NxosValue<String> nxosVersion) {}

    /** `show inventory`: the chassis entry only. */
    public record Chassis(String serial, NxosValue<String> model) {}

    public enum Feature { HSRP, VRRP, VPC, INTERFACE_VLAN, NAT, PBR }

    public enum FeatureState { ENABLED, ENABLED_NOT_RUNNING, DISABLED }

    /** Every listed feature has an entry; one the answer does not name is UNKNOWN, not disabled. */
    public record Features(Map<Feature, NxosValue<FeatureState>> states) {}

    public enum VdcState { ACTIVE }

    public record Vdc(NxosValue<String> id, NxosValue<VdcState> state) {}

    public record Vdcs(List<Vdc> vdcs) {}

    private static final Map<String, Feature> FEATURE_NAMES = Map.of("hsrp_engine", Feature.HSRP, "vrrp", Feature.VRRP,
            "vrrpv3", Feature.VRRP, "vpc", Feature.VPC, "interface-vlan", Feature.INTERFACE_VLAN, "nat", Feature.NAT,
            "pbr", Feature.PBR);
    private static final Map<String, FeatureState> FEATURE_STATES = Map.of("enabled", FeatureState.ENABLED,
            "enabled(not-running)", FeatureState.ENABLED_NOT_RUNNING, "disabled", FeatureState.DISABLED);
    private static final Map<String, VdcState> VDC_STATES = Map.of("active", VdcState.ACTIVE);

    public static NxosRead<Version> version(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        NxosValue<String> boardId = NxosJsonAnswer.text(answer.value(), "proc_board_id");
        if (!boardId.known()) return NxosRead.notRead(NotRead.IDENTITY_MISSING);
        NxosValue<String> version = NxosJsonAnswer.text(answer.value(), "nxos_ver_str");
        if (version.known() && answer.value().has("kickstart_ver_str")
                && !version.equals(NxosJsonAnswer.text(answer.value(), "kickstart_ver_str"))) {
            version = NxosValue.unknown(Unknown.CONFLICT);
        }
        return NxosRead.of(new Version(boardId.value(), version));
    }

    public static NxosRead<Chassis> inventory(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        List<JsonNode> rows = NxosJsonAnswer.rows(answer.value(), "inv");
        if (rows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
        if (rows.size() > MAX_INVENTORY_ENTRIES) return NxosRead.notRead(NotRead.TOO_MANY);
        JsonNode chassis = null;
        for (JsonNode row : rows) {
            NxosValue<String> name = NxosJsonAnswer.text(row, "name");
            if (!name.known() || !unquoted(name.value()).equalsIgnoreCase("Chassis")) continue;
            if (chassis != null) return NxosRead.notRead(NotRead.AMBIGUOUS);
            chassis = row;
        }
        if (chassis == null) return NxosRead.notRead(NotRead.IDENTITY_MISSING);
        NxosValue<String> serial = NxosJsonAnswer.text(chassis, "serialnum");
        if (!serial.known()) return NxosRead.notRead(NotRead.IDENTITY_MISSING);
        return NxosRead.of(new Chassis(serial.value(), NxosJsonAnswer.text(chassis, "productid")));
    }

    /**
     * An entry name without the one pair of quotation marks NX-OS writes inside the value. The Cisco NX-API CLI reference shows
     * them on Nexus 9000 7.x and Nexus 3500 9.2; the MDS reference shows the bare word. Names only; a serial is never changed.
     */
    private static String unquoted(String name) {
        return name.length() > 2 && name.startsWith("\"") && name.endsWith("\"") ? name.substring(1, name.length() - 1).strip() : name;
    }

    public static NxosRead<Features> features(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        List<JsonNode> rows = NxosJsonAnswer.rows(answer.value(), "cfcFeatureCtrlTable");
        if (rows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
        if (rows.size() > MAX_FEATURE_ROWS) return NxosRead.notRead(NotRead.TOO_MANY);
        // Several rows may belong to one feature (instances, vrrp and vrrpv3): the strongest documented state wins, and
        // an unread state hides every weaker one.
        Map<Feature, Set<NxosValue<FeatureState>>> seen = new EnumMap<>(Feature.class);
        for (JsonNode row : rows) {
            NxosValue<String> name = NxosJsonAnswer.text(row, "cfcFeatureCtrlName2");
            Feature feature = name.known() ? FEATURE_NAMES.get(name.value()) : null;
            if (feature == null) continue;
            seen.computeIfAbsent(feature, f -> new HashSet<>())
                    .add(NxosJsonAnswer.word(row, "cfcFeatureCtrlOpStatus2", FEATURE_STATES));
        }
        Map<Feature, NxosValue<FeatureState>> states = new EnumMap<>(Feature.class);
        for (Feature feature : Feature.values()) states.put(feature, combined(seen.get(feature)));
        return NxosRead.of(new Features(Map.copyOf(states)));
    }

    private static NxosValue<FeatureState> combined(Set<NxosValue<FeatureState>> rows) {
        if (rows == null) return NxosValue.unknown(Unknown.NOT_LISTED);
        NxosValue<FeatureState> enabled = NxosValue.of(FeatureState.ENABLED);
        if (rows.contains(enabled)) return enabled;
        for (NxosValue<FeatureState> row : rows) if (!row.known()) return NxosValue.unknown(row.unknown());
        NxosValue<FeatureState> notRunning = NxosValue.of(FeatureState.ENABLED_NOT_RUNNING);
        return rows.contains(notRunning) ? notRunning : NxosValue.of(FeatureState.DISABLED);
    }

    public static NxosRead<Vdcs> vdcs(String text) {
        NxosRead<JsonNode> answer = NxosJsonAnswer.read(text);
        if (!answer.read()) return NxosRead.notRead(answer.notRead());
        List<JsonNode> rows = NxosJsonAnswer.rows(answer.value(), "vdc");
        if (rows == null) return NxosRead.notRead(NotRead.TABLE_MISSING);
        if (rows.size() > MAX_VDCS) return NxosRead.notRead(NotRead.TOO_MANY);
        List<Vdc> vdcs = new ArrayList<>();
        for (JsonNode row : rows) {
            vdcs.add(new Vdc(NxosJsonAnswer.identifier(row, "vdc_id"), NxosJsonAnswer.word(row, "state", VDC_STATES)));
        }
        return NxosRead.of(new Vdcs(List.copyOf(vdcs)));
    }
}
