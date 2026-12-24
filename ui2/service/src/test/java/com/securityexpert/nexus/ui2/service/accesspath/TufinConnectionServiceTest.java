package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialAdministration;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRecord;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.SnmpSettings;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

class TufinConnectionServiceTest {

    private static final String HOST = "tufin.example";
    private static final String USER = "synthetic-reader";
    private final String password = UUID.randomUUID().toString();

    private static Instant now = Instant.parse("2026-12-24T08:00:00Z");

    private static Instant tick() {
        now = now.plusSeconds(1);
        return now;
    }

    /** The credential tables in memory, behind the real credential store. */
    private static final class Records implements CredentialRepository {
        final Map<String, CredentialRecord> rows = new LinkedHashMap<>();
        final Map<String, String> references = new LinkedHashMap<>();

        @Override public String create(String credentialId, String referenceId, String displayName, CredentialKind kind,
                String username, byte[] secret, byte[] passphrase, String keyId, boolean cp, boolean pan, String actor,
                SnmpSettings snmp) {
            Instant at = tick();
            rows.put(credentialId, new CredentialRecord(credentialId, displayName, kind, username, secret, passphrase, keyId,
                    cp, pan, actor, at, at, snmp));
            references.put(credentialId, referenceId);
            return credentialId;
        }

        @Override public Optional<CredentialRecord> findById(String credentialId) {
            return Optional.ofNullable(rows.get(credentialId));
        }

        @Override public List<CredentialRecord> findAll() {
            return new ArrayList<>(rows.values());
        }

        @Override public Optional<String> findCredentialReferenceId(String credentialId) {
            return Optional.ofNullable(references.get(credentialId));
        }

        @Override public void replaceSecret(String credentialId, byte[] secret, byte[] passphrase, String keyId, String actor,
                String username, SnmpSettings snmp) {
            CredentialRecord r = rows.get(credentialId);
            rows.put(credentialId, new CredentialRecord(credentialId, r.displayName(), r.kind(), username, secret, passphrase,
                    keyId, r.allowsCheckPoint(), r.allowsPaloAlto(), r.createdByActorFingerprint(), r.createdAt(), tick(), snmp));
        }

        @Override public boolean isCredentialReferenceInUse(String referenceId) {
            return false;
        }

        @Override public void delete(String credentialId, String referenceId, String actor) {
            rows.remove(credentialId);
            references.remove(credentialId);
        }
    }

    private static final class Log implements TufinConnectionLog {
        final List<Entry> entries = new ArrayList<>();

        @Override public void record(String actor, Event event) {
            entries.add(new Entry(event, tick()));
        }

        @Override public Optional<Entry> latest() {
            return entries.isEmpty() ? Optional.empty() : Optional.of(entries.get(entries.size() - 1));
        }
    }

    private static final class Certificates implements TufinConnectionService.Certificates {
        final List<HttpsCertificateTrustRepository.Entry> entries = new ArrayList<>();
        HttpsCertificateTrustRepository.Acceptance verdict = HttpsCertificateTrustRepository.Acceptance.ACCEPTED;

        static HttpsCertificateTrustRepository.Certificate certificate() {
            return new HttpsCertificateTrustRepository.Certificate("a".repeat(64), "FW-TANGO-04", "FW-JULIET-06",
                    Instant.parse("2030-01-01T00:00:00Z"));
        }

        @Override public List<HttpsCertificateTrustRepository.Entry> entries(String host, int port) {
            return List.copyOf(entries);
        }

        @Override public HttpsCertificateTrustRepository.Acceptance observe(String host, int port,
                HttpsCertificateTrustRepository.Certificate certificate, String actor) {
            if (verdict != HttpsCertificateTrustRepository.Acceptance.ACCEPTED && entries.isEmpty()) {
                entries.add(new HttpsCertificateTrustRepository.Entry("pending-1", certificate, "PENDING"));
            }
            return verdict;
        }

        @Override public boolean accept(String host, int port, String pendingId, String actor) {
            if (entries.stream().noneMatch(e -> e.trustEntryId().equals(pendingId) && e.status().equals("PENDING"))) return false;
            entries.clear();
            entries.add(new HttpsCertificateTrustRepository.Entry(pendingId, certificate(), "ACTIVE"));
            verdict = HttpsCertificateTrustRepository.Acceptance.ACCEPTED;
            return true;
        }
    }

    /** The server: it sees a login only after the certificate was accepted, as the real probe does. */
    private static final class Probe implements TufinProbe {
        final List<String> logins = new ArrayList<>();
        Result answer = new Result(Event.WORKING, 7);

        @Override public Result devices(String host, int port, String username, char[] secret, Trust trust) {
            var verdict = trust.check(Certificates.certificate());
            if (verdict == HttpsCertificateTrustRepository.Acceptance.NOT_ACCEPTED) {
                return new Result(Event.CERTIFICATE_NOT_ACCEPTED, null);
            }
            if (verdict == HttpsCertificateTrustRepository.Acceptance.CHANGED) return new Result(Event.CERTIFICATE_CHANGED, null);
            logins.add(username + "|" + new String(secret));
            return answer;
        }
    }

    private final Records records = new Records();
    private final Log log = new Log();
    private final Certificates certificates = new Certificates();
    private final Probe probe = new Probe();
    private final AtomicReference<AccessPathStore.Settings> row = new AtomicReference<>();
    private final CredentialStoreCipher cipher = cipher();
    private final CredentialAdministration credentials = new CredentialAdministration(records, cipher, "key-1");
    private final TufinConnectionService service = service();

    private static CredentialStoreCipher cipher() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return CredentialStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key));
    }

    private TufinConnectionService service() {
        AccessPathStore store = mock(AccessPathStore.class);
        when(store.settings()).thenAnswer(call -> Optional.ofNullable(row.get()));
        Mockito.doAnswer(call -> {
            row.set(new AccessPathStore.Settings(call.getArgument(1), call.getArgument(2), call.getArgument(3),
                    call.getArgument(4), tick()));
            return null;
        }).when(store).saveSettings(anyString(), anyString(), anyInt(), anyBoolean(), nullable(String.class));
        return new TufinConnectionService(store, log, certificates, new TufinLogins(credentials, records, cipher), probe);
    }

    private Map<String, Object> save(String user, String secret, boolean enabled) {
        return service.save("actor", "https://" + HOST, user, secret.toCharArray(), enabled);
    }

    private static String json(Object body) {
        try {
            return new ObjectMapper().writeValueAsString(body);
        } catch (java.io.IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    @SuppressWarnings("unchecked")
    private static Object result(Map<String, Object> body, String field) {
        return ((Map<String, Object>) body.get("test")).get(field);
    }

    @Test
    void saveStoresTheLoginLinksItAndNeverAnswersIt() {
        Map<String, Object> body = service.save("actor", "https://TUFIN.example/securetrack/#devices", USER,
                password.toCharArray(), true);
        assertEquals(HOST, row.get().host());
        assertEquals(443, row.get().port());
        assertEquals("https://" + HOST, body.get("url"));
        assertEquals("NOT_TESTED", body.get("state"));
        assertNotNull(body.get("passwordSetAt"));
        assertEquals(1, records.rows.size());
        CredentialRecord stored = records.rows.values().iterator().next();
        assertEquals(CredentialKind.API_PASSWORD, stored.kind());
        assertEquals(password, cipher.decrypt(stored.encryptedSecret()));
        assertEquals(records.references.get(stored.credentialId()), row.get().credentialReferenceId());
        String text = json(body);
        for (String hidden : List.of(USER, password, row.get().credentialReferenceId())) assertFalse(text.contains(hidden));
    }

    @Test
    void emptyFieldsKeepTheStoredLoginAndAPasswordAloneReplacesIt() {
        save(USER, password, false);
        String reference = row.get().credentialReferenceId();
        Object setAt = service.view().get("passwordSetAt");

        Map<String, Object> kept = service.save("actor", "https://tufin.example:8443/x", "", new char[0], true);
        assertEquals(reference, row.get().credentialReferenceId());
        assertEquals("https://tufin.example:8443", kept.get("url"));
        assertEquals(setAt, kept.get("passwordSetAt"));

        String replaced = UUID.randomUUID().toString();
        save("", replaced, true);
        assertEquals(reference, row.get().credentialReferenceId());
        assertEquals(1, records.rows.size());
        assertEquals(replaced, cipher.decrypt(records.rows.values().iterator().next().encryptedSecret()));
        assertNotEquals(setAt, service.view().get("passwordSetAt"));

        save("synthetic-other", password, true);
        assertNotEquals(reference, row.get().credentialReferenceId());
        assertEquals(1, records.rows.size(), "the card's previous login is removed");
    }

    @Test
    void aCredentialLinkedFromElsewhereIsNeverRewrittenOrRemoved() {
        String theirs = credentials.create("actor", "Shared reader", CredentialKind.API_PASSWORD, USER, false, false,
                password.toCharArray(), Optional.empty()).credentialReferenceId();
        row.set(new AccessPathStore.Settings(HOST, 443, true, theirs, now));
        String mine = UUID.randomUUID().toString();
        save("", mine, true);
        assertNotEquals(theirs, row.get().credentialReferenceId());
        assertEquals(2, records.rows.size());
        assertEquals(password, cipher.decrypt(records.rows.values().iterator().next().encryptedSecret()));
    }

    @Test
    void invalidInputIsRefusedBeforeAnyWrite() {
        for (String url : List.of("", "http://tufin.example", "https://u:p@tufin.example", "https://tufin.example:70000",
                "https://bad host")) {
            assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                    () -> service.save("actor", url, USER, password.toCharArray(), false), url).status(), url);
        }
        assertEquals(400, assertThrows(AccessPathService.Refusal.class, () -> save(USER, "", false)).status());
        assertEquals(400, assertThrows(AccessPathService.Refusal.class, () -> save("", password, false)).status());
        assertEquals(400, assertThrows(AccessPathService.Refusal.class, () -> save("", "", true)).status());
        assertEquals(409, assertThrows(AccessPathService.Refusal.class, () -> service.test("actor")).status());
        assertNull(row.get());
        assertTrue(records.rows.isEmpty());
        assertEquals("NOT_SET_UP", service.view().get("state"));
    }

    @Test
    void theStatesFollowTheLastTestAndTheSwitch() {
        save(USER, password, true);
        Map<String, Object> working = service.test("actor");
        assertEquals("WORKING", working.get("state"));
        assertEquals(7, result(working, "devices"));
        assertEquals(List.of(USER + "|" + password), probe.logins);
        assertNotNull(working.get("lastTest"));
        assertFalse(json(working).contains(password));

        probe.answer = new TufinProbe.Result(Event.NO_PERMISSION, null);
        assertEquals("FAILING", service.test("actor").get("state"));
        assertEquals("OFF", save("", "", false).get("state"));
        assertEquals("NOT_TESTED", service.save("actor", "https://other.example", "", null, true).get("state"));
    }

    @Test
    void aRefusedLoginIsSentOnceUntilItIsSavedAgain() {
        save(USER, password, true);
        probe.answer = new TufinProbe.Result(Event.LOGIN_REFUSED, null);
        Map<String, Object> first = service.test("actor");
        assertEquals("LOGIN_REFUSED", result(first, "result"));
        assertEquals(true, result(first, "sent"));

        for (int press = 0; press < 3; press++) {
            Map<String, Object> again = service.test("actor");
            assertEquals(false, result(again, "sent"));
            assertEquals("FAILING", again.get("state"));
        }
        save("", "", false);
        save("", "", true);
        assertEquals(false, result(service.test("actor"), "sent"), "the switch does not make it a new login");
        assertEquals(1, probe.logins.size());

        probe.answer = new TufinProbe.Result(Event.WORKING, 1);
        save("", UUID.randomUUID().toString(), true);
        assertEquals("WORKING", service.test("actor").get("state"));
        assertEquals(2, probe.logins.size());
    }

    @Test
    void noLoginIsSentUntilTheCertificateIsAcceptedAndAChangedOneAsksAgain() {
        save(USER, password, true);
        certificates.verdict = HttpsCertificateTrustRepository.Acceptance.NOT_ACCEPTED;
        Map<String, Object> first = service.test("actor");
        assertEquals("CERTIFICATE_NOT_ACCEPTED", result(first, "result"));
        assertNull(first.get("acceptedCertificate"));
        String pending = json(first.get("pendingCertificate"));
        for (String shown : List.of("pending-1", "FW-TANGO-04", "FW-JULIET-06", "2030-01-01T00:00:00Z", "a".repeat(64))) {
            assertTrue(pending.contains(shown), shown);
        }
        assertTrue(probe.logins.isEmpty());

        assertEquals(409, assertThrows(AccessPathService.Refusal.class, () -> service.accept("actor", "other")).status());
        Map<String, Object> accepted = service.accept("actor", "pending-1");
        assertNotNull(accepted.get("acceptedCertificate"));
        assertNull(accepted.get("pendingCertificate"));
        assertEquals("NOT_TESTED", accepted.get("state"));
        assertEquals("WORKING", service.test("actor").get("state"));

        certificates.verdict = HttpsCertificateTrustRepository.Acceptance.CHANGED;
        Map<String, Object> changed = service.test("actor");
        assertEquals("CERTIFICATE_CHANGED", result(changed, "result"));
        assertEquals("FAILING", changed.get("state"));
        assertEquals(1, probe.logins.size());
    }

    @Test
    void theCardIsForSecurityAdminAndNeverForAiview() {
        ActionRegistry actions = new ActionRegistry(false);
        for (String id : List.of(ActionRegistry.ACCESS_PATH_SETTINGS, ActionRegistry.ACCESS_PATH_SETTINGS_TEST)) {
            assertEquals(Set.of(RoleToken.SECURITY_ADMIN),
                    Set.copyOf(actions.find(id).orElseThrow().requiredRoleTokens()), id);
        }
        save(USER, password, true);
        RbacEvaluator rbac = mock(RbacEvaluator.class, Mockito.RETURNS_DEEP_STUBS);
        when(rbac.evaluateAny(any(), anySet(), any()).outcome().proceeds()).thenReturn(true);
        var controller = new TufinConnectionController(service, actions, rbac);
        var aiview = new MockHttpServletRequest();
        aiview.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor");
        aiview.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        for (var answer : List.of(controller.settings(aiview), controller.test(aiview))) {
            assertEquals(403, answer.getStatusCode().value());
            String text = json(answer.getBody().body());
            for (String hidden : List.of(HOST, USER, row.get().credentialReferenceId())) assertFalse(text.contains(hidden));
        }
        assertTrue(probe.logins.isEmpty());
    }
}
