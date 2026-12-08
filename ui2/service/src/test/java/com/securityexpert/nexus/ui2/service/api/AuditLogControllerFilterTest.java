package com.securityexpert.nexus.ui2.service.api;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService.AuditEvent;

/** Module step 4: {@code GET /audit-logs} filters by {@code product_module} and {@code correlation_id}; a malformed value is a 400. */
class AuditLogControllerFilterTest {

    private final AuditLogQueryService service = mock(AuditLogQueryService.class);
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new AuditLogController(service)).build();

    @Test
    void noFilterKeepsTheUnfilteredList() throws Exception {
        when(service.recent(null, null)).thenReturn(List.of());
        mvc.perform(get("/audit-logs")).andExpect(status().isOk()).andExpect(jsonPath("$.events").isArray());
        verify(service).recent(null, null);
    }

    @Test
    void bothFiltersAreParsedAndPassedAndTheTagsAreInTheBody() throws Exception {
        UUID chain = UUID.randomUUID();
        when(service.recent(ProductModuleId.POLICY, chain)).thenReturn(List.of(new AuditEvent(1L, Instant.parse("2026-12-08T10:00:00Z"),
                "actor-synthetic", "policy_step", "UPDATE", "k", "policy", chain.toString())));
        mvc.perform(get("/audit-logs").param("product_module", "policy").param("correlation_id", chain.toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events[0].product_module").value("policy"))
                .andExpect(jsonPath("$.events[0].correlation_id").value(chain.toString()));
    }

    @Test
    void anUnknownModuleOrAMalformedUuidIsRefusedAndNeverQueried() throws Exception {
        mvc.perform(get("/audit-logs").param("product_module", "billing")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("PRODUCT_MODULE_INVALID"));
        mvc.perform(get("/audit-logs").param("product_module", "")).andExpect(status().isBadRequest());
        mvc.perform(get("/audit-logs").param("correlation_id", "not-a-uuid")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("CORRELATION_ID_INVALID"));
        mvc.perform(get("/audit-logs").param("correlation_id", "1-1-1-1-1")).andExpect(status().isBadRequest());
        verify(service, never()).recent(any(), any());
        verify(service, never()).recent(eq(null), eq(null));
    }
}
