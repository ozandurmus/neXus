package com.securityexpert.nexus.ui2.service.device;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

import jakarta.servlet.http.HttpServletRequest;

/**
 * One Generic Device: its state and what the approved reads stored, one table per kind of fact. The only route of the device
 * page and of the network map's side panel. Stored data only, the service contacts no device and reads nothing new. Every
 * table is filtered and paged here, so a switch with tens of thousands of routes stays usable. The header is the device's row
 * of the list, so both say the same about it; the replay viewer gets the masked forms of contract section 6.
 */
@RestController
public final class GenericDeviceDetailController {

    static final int DEFAULT_LIMIT = 50;
    static final int MAX_LIMIT = 100_000;
    private static final int MAX_FILTER = 200;

    /** The tables of one device and how its last read went. */
    private record Read(List<DeviceTable> tables, Map<String, Object> lastRead, String lastSuccessfulReadAt) {
    }

    private final DeviceRepository devices;
    private final GenericDeviceController list;
    private final SwitchReadRepository switchReads;
    private final SwitchFactsReader switchFacts;
    private final TopologySourceRepository sources;
    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker addresses;

    @Autowired
    public GenericDeviceDetailController(DeviceRepository devices, GenericDeviceController list,
            TransactionBoundary transactions, TopologyNamePseudonymizer names, SubnetPreservingIpMasker addresses) {
        this(devices, list, new JooqSwitchReadRepository(transactions), new JooqSwitchFactsReader(transactions),
                new JooqTopologySourceRepository(transactions), names, addresses);
    }

    GenericDeviceDetailController(DeviceRepository devices, GenericDeviceController list, SwitchReadRepository switchReads,
            SwitchFactsReader switchFacts, TopologySourceRepository sources, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker addresses) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.list = Objects.requireNonNull(list, "list");
        this.switchReads = Objects.requireNonNull(switchReads, "switchReads");
        this.switchFacts = Objects.requireNonNull(switchFacts, "switchFacts");
        this.sources = Objects.requireNonNull(sources, "sources");
        this.names = Objects.requireNonNull(names, "names");
        this.addresses = Objects.requireNonNull(addresses, "addresses");
    }

    /**
     * @param table  one table by key, to page or search it; absent returns every table's first page
     * @param filter part of any shown value, case-insensitive
     * @param offset first matching row of the named table
     */
    @GetMapping("/api/v2/generic-devices/{deviceId}")
    public ResponseEntity<GenericDeviceResponse> detail(@PathVariable String deviceId,
            @RequestParam(required = false) String table, @RequestParam(required = false) String filter,
            @RequestParam(required = false) Integer offset, @RequestParam(required = false) Integer limit,
            HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        Map<String, Object> listed = listedRow(deviceId, request);
        if (listed == null) return error(HttpStatus.NOT_FOUND, masked, "NOT_A_GENERIC_DEVICE");

        Read read = read(deviceId, String.valueOf(listed.get("vendor")), new DeviceValues(masked, names, addresses));
        List<DeviceTable> tables = read.tables();
        if (table != null) {
            tables = tables.stream().filter(t -> t.key().equals(table)).toList();
            if (tables.isEmpty()) return error(HttpStatus.BAD_REQUEST, masked, "UNKNOWN_TABLE");
        }
        int size = Math.min(Math.max(limit == null ? DEFAULT_LIMIT : limit, 1), MAX_LIMIT);
        // An offset belongs to one table; the first answer shows the first page of each.
        int from = table == null || offset == null ? 0 : Math.max(offset, 0);
        String needle = filter == null || filter.length() <= MAX_FILTER ? filter : filter.substring(0, MAX_FILTER);

        DeviceSummaryRecord summary = devices.listGeneric().stream().filter(d -> d.deviceId().equals(deviceId)).findFirst()
                .orElse(null);
        Map<String, Object> device = new LinkedHashMap<>(listed);
        device.remove("read");
        device.put("model", summary == null ? null : summary.observedModel().orElse(null));
        device.put("software_version", summary == null ? null : summary.observedSoftwareVersion().orElse(null));
        device.put("last_successful_read_at", read.lastSuccessfulReadAt());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device", device);
        body.put("last_read", read.lastRead());
        body.put("limit", size);
        body.put("tables", tables.stream().map(t -> t.page(needle, from, size)).toList());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new GenericDeviceResponse(masked, body));
    }

    /**
     * An APIC's contracts as who may talk to whom: one row per consumer, provider and contract, from the stored read.
     *
     * @param noContract the groups without any contract relation instead
     * @param address    an IPv4 address: only the rows of the groups whose network holds it
     */
    @GetMapping("/api/v2/generic-devices/{deviceId}/contracts")
    public ResponseEntity<GenericDeviceResponse> contracts(@PathVariable String deviceId,
            @RequestParam(name = "no_contract", required = false) Boolean noContract,
            @RequestParam(required = false) String address, @RequestParam(required = false) Integer offset,
            @RequestParam(required = false) Integer limit, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        Map<String, Object> listed = listedRow(deviceId, request);
        if (listed == null) return error(HttpStatus.NOT_FOUND, masked, "NOT_A_GENERIC_DEVICE");
        if (!"cisco_apic".equals(listed.get("vendor"))) return error(HttpStatus.NOT_FOUND, masked, "NOT_AN_ACI_DEVICE");

        Map<TopologySourceRepository.Request, TopologySourceRepository.Outcome> outcomes =
                sources.latestRun(deviceId).map(run -> sources.outcomes(run.runId())).orElse(Map.of());
        String typed = address == null || address.length() <= MAX_FILTER ? address : address.substring(0, MAX_FILTER);
        Map<String, Object> body = AciContracts.view(sources.read(deviceId), outcomes,
                new DeviceValues(masked, names, addresses), Boolean.TRUE.equals(noContract), typed,
                offset == null ? 0 : Math.max(offset, 0),
                Math.min(Math.max(limit == null ? DEFAULT_LIMIT : limit, 1), MAX_LIMIT));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new GenericDeviceResponse(masked, body));
    }

    private static ResponseEntity<GenericDeviceResponse> error(HttpStatus status, boolean masked, String code) {
        return ResponseEntity.status(status).body(new GenericDeviceResponse(masked, Map.of("error", code)));
    }

    /** The row of the Generic Devices list: the same name (or pseudonym), connection state and read button facts. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> listedRow(String deviceId, HttpServletRequest request) {
        List<Map<String, Object>> rows = (List<Map<String, Object>>) list.list(request).getBody().body().get("devices");
        return rows.stream().filter(row -> deviceId.equals(row.get("device_id"))).findFirst().orElse(null);
    }

    private Read read(String deviceId, String vendor, DeviceValues values) {
        return switch (vendor) {
            case "cisco_nxos" -> switchRead(deviceId, values);
            case "cisco_apic", "citrix_adc" -> sourceRead(deviceId, "cisco_apic".equals(vendor), values);
            case "f5_bigip" -> f5Read(deviceId);
            // No read exists for the other kinds (IOS XR and IOS routers): no table at all, never an empty one.
            default -> new Read(List.of(), null, null);
        };
    }

    private Read switchRead(String deviceId, DeviceValues values) {
        SwitchReadRepository.Summary summary = switchReads.summaries(List.of(deviceId))
                .getOrDefault(deviceId, SwitchReadRepository.Summary.NEVER);
        List<SwitchReadRepository.RowOutcome> rows = summary.lastRun().map(SwitchReadRepository.LastRun::rows).orElse(List.of());
        Map<String, Object> lastRead = summary.lastRun().map(run -> {
            List<Map<String, Object>> missed = new ArrayList<>();
            for (SwitchReadRepository.RowOutcome row : run.rows()) {
                String part = SwitchDeviceTables.PARTS.getOrDefault(row.rowId(), row.rowId());
                if (SwitchReadRepository.ROW_NOT_APPLICABLE.equals(row.outcome())) {
                    continue;
                }
                if (!SwitchReadRepository.ROW_OK.equals(row.outcome())) {
                    missed.add(missed(part, DeviceValues.words(row.reason().orElse(null))));
                } else if (row.skippedCount() > 0) {
                    missed.add(missed(part, row.skippedCount() + " entries not readable"));
                }
            }
            return lastRead(run.state(), run.finishedAt().toString(), missed);
        }).orElse(null);
        return new Read(SwitchDeviceTables.tables(switchFacts.facts(deviceId), rows, values), lastRead,
                summary.lastReadAt().map(Object::toString).orElse(null));
    }

    /** How the last read of an F5 went. Its stored rows have no table yet (contract lane R8): the tables say so. */
    private Read f5Read(String deviceId) {
        TopologySourceRepository.Run run = sources.latestRun(deviceId).orElse(null);
        Map<String, Object> lastRead = run == null ? null : lastRead(run, sources.outcomes(run.runId()));
        List<TopologySourceRepository.ClassCount> stored = sources.classCounts(deviceId);
        return new Read(TopologyDeviceTables.f5(!stored.isEmpty()), lastRead, stored.stream()
                .map(TopologySourceRepository.ClassCount::readAt).max(java.time.Instant::compareTo).map(Object::toString)
                .orElse(null));
    }

    private static Map<String, Object> lastRead(TopologySourceRepository.Run run,
            Map<TopologySourceRepository.Request, TopologySourceRepository.Outcome> outcomes) {
        List<Map<String, Object>> missed = outcomes.entrySet().stream()
                .filter(e -> e.getKey().data() && e.getValue() != TopologySourceRepository.Outcome.OK)
                .map(e -> missed(TopologyDeviceTables.PARTS.get(e.getKey()), DeviceValues.words(e.getValue().name())))
                .toList();
        return lastRead(TopologySourceRepository.viewState(run, outcomes), run.finishedAt() == null ? null : run.finishedAt().toString(), missed);
    }

    private Read sourceRead(String deviceId, boolean aci, DeviceValues values) {
        TopologySourceRepository.Run run = sources.latestRun(deviceId).orElse(null);
        Map<TopologySourceRepository.Request, TopologySourceRepository.Outcome> outcomes =
                run == null ? Map.of() : sources.outcomes(run.runId());
        Map<String, Object> lastRead = run == null ? null : lastRead(run, outcomes);
        TopologySourceRepository.Snapshot snapshot = sources.read(deviceId);
        List<DeviceTable> tables = aci ? TopologyDeviceTables.aci(snapshot, outcomes, values)
                : TopologyDeviceTables.loadBalancer(snapshot, outcomes, values);
        return new Read(tables, lastRead, snapshot.classes().values().stream()
                .map(TopologySourceRepository.ClassRead::readAt).max(java.time.Instant::compareTo).map(Object::toString)
                .orElse(null));
    }

    private static Map<String, Object> missed(String part, String reason) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("part", part);
        out.put("reason", reason);
        return out;
    }

    private static Map<String, Object> lastRead(String state, String finishedAt, List<Map<String, Object>> missed) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("state", state);
        out.put("finished_at", finishedAt);
        out.put("could_not_read", missed);
        return out;
    }
}
