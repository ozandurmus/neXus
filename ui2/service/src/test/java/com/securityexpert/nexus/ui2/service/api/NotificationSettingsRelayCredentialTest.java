package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.notification.NotificationForwarder;
import com.securityexpert.nexus.ui2.service.notification.NotificationRoute;
import com.securityexpert.nexus.ui2.service.notification.NotificationSettings;
import com.securityexpert.nexus.ui2.service.notification.NotificationSettingsStore;
import com.securityexpert.nexus.ui2.service.notification.SmtpRelayCredentials;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** SCRIPT_EXECUTION_CONTRACT 3.5: the relay credential reference on the notification settings routes. */
class NotificationSettingsRelayCredentialTest {

    private static NotificationSettings settings(String ref, boolean starttls) {
        List<NotificationRoute> routes = NotificationRoute.TYPES.stream()
                .map(t -> new NotificationRoute(t, false, null, null, null)).toList();
        return new NotificationSettings(false, null, 514, "udp", 16, false, null, 25, starttls, null, null, false, false,
                null, routes, "masked", ref);
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<SmtpRelayCredentials> provider(SmtpRelayCredentials credentials) {
        ObjectProvider<SmtpRelayCredentials> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(credentials);
        return provider;
    }

    private static SmtpRelayCredentials knowing(String knownRef) {
        return new SmtpRelayCredentials() {
            @Override public Optional<String> problemWith(String referenceId) {
                return knownRef.equals(referenceId) ? Optional.empty() : Optional.of("does not exist in the credential store");
            }
            @Override public Optional<Login> resolve(String referenceId) { return Optional.empty(); }
        };
    }

    private static MockHttpServletRequest actor() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-fp");
        return request;
    }

    @SuppressWarnings("unchecked")
    private static List<String> problemsOf(ResponseEntity<Object> response) {
        return (List<String>) ((Map<String, Object>) response.getBody()).get("problems");
    }

    @Test
    void aReferenceThatExistsIsSavedWithTheActor() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings("ref-mail", true));
        NotificationSettingsController controller = new NotificationSettingsController(store, null, provider(knowing("ref-mail")));

        ResponseEntity<Object> saved = controller.save(settings(" ref-mail ", true), actor());

        assertEquals(200, saved.getStatusCode().value());
        verify(store).save(eq(settings("ref-mail", true)), eq("actor-fp"));
        assertEquals("ref-mail", ((NotificationSettings) saved.getBody()).smtpCredentialRef());
    }

    @Test
    void aDanglingReferenceIsRefusedWithANamedReasonAndNothingIsSaved() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        NotificationSettingsController controller = new NotificationSettingsController(store, null, provider(knowing("ref-mail")));

        ResponseEntity<Object> refused = controller.save(settings("ref-gone", true), actor());

        assertEquals(400, refused.getStatusCode().value());
        assertTrue(problemsOf(refused).contains("relay credential does not exist in the credential store"), problemsOf(refused).toString());
        verify(store, never()).save(any(), any());
    }

    @Test
    void withoutACredentialStoreAReferenceCannotBeSavedButNoReferenceStillCan() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings(null, false));
        NotificationSettingsController none = new NotificationSettingsController(store, null, provider(null));

        assertEquals(400, none.save(settings("ref-mail", true), actor()).getStatusCode().value());
        assertTrue(problemsOf(none.save(settings("ref-mail", true), actor())).get(0).startsWith("relay credential cannot be checked"));
        verify(store, never()).save(any(), any());

        assertEquals(200, none.save(settings(null, false), actor()).getStatusCode().value());
        verify(store).save(eq(settings(null, false)), eq("actor-fp"));
    }

    @Test
    void noReferenceMeansTodaysBehaviourAndTheCredentialStoreIsNeverAsked() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings(null, false));
        SmtpRelayCredentials credentials = mock(SmtpRelayCredentials.class);
        NotificationSettingsController controller = new NotificationSettingsController(store, null, provider(credentials));

        assertEquals(200, controller.save(settings("   ", false), actor()).getStatusCode().value());
        verifyNoInteractions(credentials);
        // The older constructors (no credential store) still build a working controller.
        assertEquals(200, new NotificationSettingsController(store).save(settings(null, false), actor()).getStatusCode().value());
        assertEquals(200, new NotificationSettingsController(store, (ObjectProvider<NotificationForwarder>) null)
                .save(settings(null, false), actor()).getStatusCode().value());
    }

    @Test
    void theTestMailRouteRefusesADanglingReferenceToo() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        NotificationSettingsController controller = new NotificationSettingsController(store, null, provider(knowing("ref-mail")));

        ResponseEntity<Map<String, Object>> refused = controller.testMail(
                new NotificationSettingsController.TestMailRequest(null, settings("ref-gone", true)));

        assertEquals(400, refused.getStatusCode().value());
        assertTrue(String.valueOf(refused.getBody().get("detail")).contains("relay credential does not exist in the credential store"));
    }

    @Test
    void theSettingsResponseCarriesTheReferenceAndNeverASecret() throws Exception {
        String planted = "pw-" + UUID.randomUUID();
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings("ref-mail", true));
        String json = new ObjectMapper().findAndRegisterModules().writeValueAsString(new NotificationSettingsController(store).read());
        JsonNode tree = new ObjectMapper().readTree(json);

        assertEquals("ref-mail", tree.get("smtp_credential_ref").asText());
        assertFalse(json.contains(planted));
        tree.fieldNames().forEachRemaining(name -> {
            String lower = name.toLowerCase();
            assertFalse(lower.contains("password") || lower.contains("secret") || lower.contains("token"), name);
        });
        // A setting without a login serializes the field as null, so a client can tell "none" from "missing".
        when(store.read()).thenReturn(settings(null, false));
        assertTrue(new ObjectMapper().readTree(new ObjectMapper().findAndRegisterModules()
                .writeValueAsString(new NotificationSettingsController(store).read())).get("smtp_credential_ref").isNull());
        // Older clients that send no field at all parse to "no login".
        NotificationSettings parsed = new ObjectMapper().findAndRegisterModules().readValue(
                json.replace(",\"smtp_credential_ref\":\"ref-mail\"", ""), NotificationSettings.class);
        assertNull(parsed.smtpCredentialRef());
    }

    @Test
    void onlyASecurityAdminMayReadOrWriteTheSettings() {
        for (String action : List.of(ActionRegistry.NOTIFICATION_CONFIG_READ, ActionRegistry.NOTIFICATION_CONFIG_WRITE)) {
            var descriptor = new ActionRegistry().find(action).orElseThrow();
            assertEquals(Optional.of(RoleToken.SECURITY_ADMIN), descriptor.requiredRoleToken(), action);
            assertTrue(descriptor.alternativeRoleTokens().isEmpty(), "no other role may use " + action);
        }
    }

    @Test
    void theStoreWritesTheReferenceInTheAuditedUpdateAndBlanksBecomeNull() {
        List<String> sql = new ArrayList<>();
        List<Object[]> bindings = new ArrayList<>();
        TransactionBoundary boundary = new TransactionBoundary() {
            @Override
            public <T> T inTransaction(java.util.function.Function<org.jooq.DSLContext, T> work) {
                return work.apply(DSL.using(new MockConnection(ctx -> {
                    sql.add(ctx.sql());
                    bindings.add(ctx.bindings());
                    return new MockResult[] { new MockResult(1) };
                }), SQLDialect.POSTGRES));
            }
        };
        NotificationSettingsStore store = new NotificationSettingsStore(boundary);
        store.save(settings("ref-mail", true), "actor-fp");
        String update = sql.stream().filter(s -> s.startsWith("update notification_settings")).findFirst().orElseThrow();
        assertTrue(update.contains("smtp_credential_ref ="), update);
        assertTrue(java.util.Arrays.asList(bindings.get(0)).contains("ref-mail"));
        assertTrue(java.util.Arrays.asList(bindings.get(0)).contains("actor-fp"), "updated_by feeds the audit trigger");

        bindings.clear();
        sql.clear();
        store.save(settings("  ", true), "actor-fp");
        assertFalse(java.util.Arrays.asList(bindings.get(0)).contains("  "));
    }
}
