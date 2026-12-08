package com.securityexpert.nexus.ui2.service.api;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.system.SystemStatusService;

/** Administration › System: pods (a read-only top) and storage use. Both are {@code system_status_read}. */
@RestController
public final class SystemStatusController {

    private final SystemStatusService systemStatusService;

    public SystemStatusController(SystemStatusService systemStatusService) {
        this.systemStatusService = systemStatusService;
    }

    /**
     * Every signed-in role reads it (the top-bar health light), but only the aiview persona sees the engineering pods
     * (scheduled runs, CI and end-to-end test pods, one-off Jobs); a customer role gets the long-running service pods only.
     */
    @GetMapping("/api/v2/system/pods")
    public Map<String, Object> pods(HttpServletRequest request) {
        Map<String, Object> body = systemStatusService.pods();
        return PrivacyMaskingResponseBodyAdvice.isReplayViewer(request) ? body : SystemStatusService.serviceView(body);
    }

    @GetMapping("/api/v2/system/storage")
    public Map<String, Object> storage() {
        return systemStatusService.storage();
    }
}
