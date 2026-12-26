package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;

import javax.security.auth.x500.X500Principal;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;

class ManagerCertificateTrustTest {

    private static X509Certificate certificate() throws Exception {
        X509Certificate certificate = mock(X509Certificate.class);
        when(certificate.getEncoded()).thenReturn(new byte[] {1, 2, 3});
        when(certificate.getSubjectX500Principal()).thenReturn(new X500Principal("CN=fw-tango-mgmt"));
        when(certificate.getIssuerX500Principal()).thenReturn(new X500Principal("CN=test-authority"));
        when(certificate.getNotAfter()).thenReturn(Date.from(Instant.parse("2030-01-01T00:00:00Z")));
        return certificate;
    }

    @Test
    void onlyAnAcceptedCertificatePasses() throws Exception {
        for (Acceptance acceptance : Acceptance.values()) {
            var trust = new ManagerCertificateTrust((id, shown, actor) -> acceptance);
            var connection = trust.forManager("manager-1");
            var manager = trust.pinnedManager("manager-1", connection.refusal());
            X509Certificate[] chain = {certificate()};
            if (acceptance == Acceptance.ACCEPTED) {
                manager.checkServerTrusted(chain, "RSA");
                assertEquals(null, connection.refusal().get());
            } else {
                assertThrows(CertificateException.class, () -> manager.checkServerTrusted(chain, "RSA"));
                assertEquals(acceptance == Acceptance.CHANGED ? RuleChangeRefusal.MANAGER_CERTIFICATE_CHANGED
                        : RuleChangeRefusal.MANAGER_CERTIFICATE_NOT_ACCEPTED, connection.refusal().get());
            }
        }
    }
}
