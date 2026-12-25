package com.securityexpert.nexus.ui2.service.device;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The stored configuration text of a switch (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT): the version list with its
 * section names and line counts (read as the device page is read), and the text and the comparison of two versions (read as a
 * stored firewall configuration's text is). Every line passes {@link NxosConfigMasker} before it leaves; no parameter returns it
 * unmasked. The replay viewer gets the section names and line counts only. Stored data only: the service contacts no device.
 */
@RestController
public final class GenericDeviceConfigurationController {

    static final int DEFAULT_LIMIT = 500;
    static final int MAX_LIMIT = 100_000;
    static final int MAX_CHANGES = 5_000;
    private static final int MAX_FILTER = 200;

    private final DeviceRepository devices;
    private final SwitchConfigRepository versions;
    private final ArtefactStore artefacts;
    private final String approvedSwitchId;

    @Autowired
    public GenericDeviceConfigurationController(DeviceRepository devices, TransactionBoundary transactions,
            ArtefactStoreAccess artefacts) {
        this(devices, new JooqSwitchConfigRepository(transactions), artefacts.storeOrNull(),
                OverwatchEnv.get(NxosSwitchConfigRead.APPROVED_DEVICE_SETTING));
    }

    GenericDeviceConfigurationController(DeviceRepository devices, SwitchConfigRepository versions, ArtefactStore artefacts,
            String approvedSwitchId) {
        this.approvedSwitchId = approvedSwitchId;
        this.devices = Objects.requireNonNull(devices, "devices");
        this.versions = Objects.requireNonNull(versions, "versions");
        this.artefacts = artefacts;
    }

    /** A request that ends with an error body and no text. */
    private static final class Refused extends RuntimeException {
        final HttpStatus status;
        final String code;

        Refused(HttpStatus status, String code) {
            super(code, null, false, false);
            this.status = status;
            this.code = code;
        }
    }

    @GetMapping("/api/v2/generic-devices/{deviceId}/configuration")
    public ResponseEntity<GenericDeviceResponse> overview(@PathVariable String deviceId,
            @RequestParam(required = false) String version, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        try {
            requireSwitch(deviceId);
            List<SwitchConfigRepository.Version> all = versions.versions(deviceId);
            Optional<SwitchConfigRepository.Version> chosen = choose(all, version);
            NxosConfigMasker.Masked text = chosen.map(this::read).orElse(null);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("sections", sections(text));
            // The replay viewer gets the section names and line counts, and nothing else of the text or its history.
            if (masked) return ok(masked, body);
            body.put("versions", all.stream().map(GenericDeviceConfigurationController::versionBody).toList());
            body.put("version", chosen.map(GenericDeviceConfigurationController::versionBody).orElse(null));
            body.put("withheld_values", text == null ? null : text.withheldValues());
            body.put("withheld_lines", text == null ? null : text.withheldLines());
            body.put("last_read_job", versions.lastJob(deviceId, List.of(NxosSwitchConfigRead.CAPABILITY)).map(job -> {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("state", job.state());
                out.put("reason", job.reason().filter(r -> r.matches("[A-Z][A-Z0-9_]{0,59}")).orElse(null));
                return out;
            }).orElse(null));
            body.put("read_blocked", NxosSwitchConfigRead.approvedFor(approvedSwitchId, deviceId)
                    ? null : "APPROVAL_COVERS_ONE_SWITCH");
            return ok(masked, body);
        } catch (Refused refused) {
            return error(refused, masked);
        }
    }

    /**
     * @param section one section key; absent is the whole text
     * @param filter  part of a line of the masked text, case-insensitive: nothing withheld can be searched for
     */
    @GetMapping("/api/v2/generic-devices/{deviceId}/configuration/text")
    public ResponseEntity<GenericDeviceResponse> text(@PathVariable String deviceId,
            @RequestParam(required = false) String version, @RequestParam(required = false) String section,
            @RequestParam(required = false) String filter, @RequestParam(required = false) Integer offset,
            @RequestParam(required = false) Integer limit, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        try {
            // The route already refuses the replay viewer; no text for it here either.
            if (masked) throw new Refused(HttpStatus.FORBIDDEN, "TEXT_NOT_SHOWN_TO_THIS_VIEW");
            requireSwitch(deviceId);
            if (section != null && java.util.Arrays.stream(NxosConfigMasker.Section.values())
                    .noneMatch(s -> s.key().equals(section))) {
                throw new Refused(HttpStatus.BAD_REQUEST, "UNKNOWN_SECTION");
            }
            SwitchConfigRepository.Version chosen = choose(versions.versions(deviceId), version)
                    .orElseThrow(() -> new Refused(HttpStatus.NOT_FOUND, "CONFIGURATION_NEVER_READ"));
            NxosConfigMasker.Masked text = read(chosen);
            String needle = filter == null ? ""
                    : filter.substring(0, Math.min(filter.length(), MAX_FILTER)).toLowerCase(Locale.ROOT);
            List<NxosConfigMasker.Line> matching = text.lines().stream()
                    .filter(l -> section == null || l.section().key().equals(section))
                    .filter(l -> needle.isEmpty() || l.text().toLowerCase(Locale.ROOT).contains(needle))
                    .toList();
            int size = Math.min(Math.max(limit == null ? DEFAULT_LIMIT : limit, 1), MAX_LIMIT);
            int from = Math.min(Math.max(offset == null ? 0 : offset, 0), matching.size());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("version", versionBody(chosen));
            body.put("section", section);
            body.put("filter", needle.isEmpty() ? null : filter);
            body.put("total", matching.size());
            body.put("offset", from);
            body.put("limit", size);
            body.put("withheld_values", text.withheldValues());
            body.put("withheld_lines", text.withheldLines());
            body.put("lines", matching.subList(from, Math.min(from + size, matching.size())).stream()
                    .map(GenericDeviceConfigurationController::lineBody).toList());
            return ok(masked, body);
        } catch (Refused refused) {
            return error(refused, masked);
        }
    }

    @GetMapping("/api/v2/generic-devices/{deviceId}/configuration/compare")
    public ResponseEntity<GenericDeviceResponse> compare(@PathVariable String deviceId, @RequestParam String from,
            @RequestParam String to, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        try {
            if (masked) throw new Refused(HttpStatus.FORBIDDEN, "TEXT_NOT_SHOWN_TO_THIS_VIEW");
            requireSwitch(deviceId);
            List<SwitchConfigRepository.Version> all = versions.versions(deviceId);
            SwitchConfigRepository.Version older = choose(all, from)
                    .orElseThrow(() -> new Refused(HttpStatus.NOT_FOUND, "UNKNOWN_VERSION"));
            SwitchConfigRepository.Version newer = choose(all, to)
                    .orElseThrow(() -> new Refused(HttpStatus.NOT_FOUND, "UNKNOWN_VERSION"));
            NxosConfigCompare.Result result = NxosConfigCompare.compare(read(older), read(newer));
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("from", versionBody(older));
            body.put("to", versionBody(newer));
            body.put("ordered", result.ordered());
            body.put("removed", result.changes().stream().filter(c -> !c.added()).count());
            body.put("added", result.changes().stream().filter(NxosConfigCompare.Change::added).count());
            body.put("more", Math.max(0, result.changes().size() - MAX_CHANGES));
            body.put("changes", result.changes().stream().limit(MAX_CHANGES).map(change -> {
                Map<String, Object> out = lineBody(change.line());
                out.put("change", change.added() ? "added" : "removed");
                return out;
            }).toList());
            return ok(masked, body);
        } catch (Refused refused) {
            return error(refused, masked);
        }
    }

    private void requireSwitch(String deviceId) {
        if (devices.find(deviceId).filter(d -> NxosSwitchConfigRead.VENDOR.equals(d.vendorHint())).isEmpty()) {
            throw new Refused(HttpStatus.NOT_FOUND, "NO_CONFIGURATION_TEXT_FOR_THIS_DEVICE");
        }
    }

    /** The named version of this device, or the newest one; a name of another device's version is unknown. */
    private static Optional<SwitchConfigRepository.Version> choose(List<SwitchConfigRepository.Version> all, String versionId) {
        if (versionId == null) return all.stream().findFirst();
        Optional<SwitchConfigRepository.Version> named = all.stream().filter(v -> v.versionId().equals(versionId)).findFirst();
        if (named.isEmpty()) throw new Refused(HttpStatus.NOT_FOUND, "UNKNOWN_VERSION");
        return named;
    }

    /** The stored text, masked before anything else sees it. */
    private NxosConfigMasker.Masked read(SwitchConfigRepository.Version version) {
        if (artefacts == null) throw new Refused(HttpStatus.SERVICE_UNAVAILABLE, "ARTEFACT_STORE_UNAVAILABLE");
        try (InputStream stored = artefacts.retrieve(new ArtefactRef(version.artefactRef()), version.wrappedDataKey(), false)) {
            byte[] bytes = stored.readNBytes((int) NxosSwitchConfigRead.MAX_BYTES + 1);
            if (bytes.length > NxosSwitchConfigRead.MAX_BYTES) {
                throw new Refused(HttpStatus.SERVICE_UNAVAILABLE, "CONFIGURATION_UNREADABLE");
            }
            return NxosConfigMasker.mask(new String(bytes, StandardCharsets.UTF_8));
        } catch (IOException unreadable) {
            // The cause is not logged: it may name the file.
            throw new Refused(HttpStatus.SERVICE_UNAVAILABLE, "CONFIGURATION_UNREADABLE");
        }
    }

    /** Every section with its line count; empty when nothing was read, so "never read" is not shown as zero lines. */
    private static List<Map<String, Object>> sections(NxosConfigMasker.Masked text) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (text == null) return out;
        for (NxosConfigMasker.Section section : NxosConfigMasker.Section.values()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("section", section.key());
            row.put("line_count", text.lines().stream().filter(l -> l.section() == section).count());
            out.add(row);
        }
        return out;
    }

    private static Map<String, Object> versionBody(SwitchConfigRepository.Version version) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("version_id", version.versionId());
        out.put("first_read_at", version.firstReadAt().toString());
        out.put("last_read_at", version.lastReadAt().toString());
        out.put("line_count", version.lineCount());
        return out;
    }

    private static Map<String, Object> lineBody(NxosConfigMasker.Line line) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("n", line.number());
        out.put("section", line.section().key());
        out.put("text", line.text());
        return out;
    }

    private static ResponseEntity<GenericDeviceResponse> ok(boolean masked, Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new GenericDeviceResponse(masked, body));
    }

    private static ResponseEntity<GenericDeviceResponse> error(Refused refused, boolean masked) {
        return ResponseEntity.status(refused.status).cacheControl(CacheControl.noStore())
                .body(new GenericDeviceResponse(masked, Map.of("error", refused.code)));
    }
}
