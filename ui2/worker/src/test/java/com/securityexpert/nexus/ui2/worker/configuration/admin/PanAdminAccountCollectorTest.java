package com.securityexpert.nexus.ui2.worker.configuration.admin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;
import com.securityexpert.nexus.ui2.worker.configuration.pan.PaloAltoConfigStreamProcessor;

/**
 * ADM-01: Palo Alto firewall and Panorama administrators out of the effective-running XML by the one streaming pass. The
 * document is built at run time from synthetic names; the password hash and the public key are random tokens that must never
 * reach a stored field.
 */
class PanAdminAccountCollectorTest {

    private static String secret() {
        return "S" + UUID.randomUUID().toString().replace("-", "");
    }

    private static AdminAccountSnapshot parse(String xml) throws Exception {
        return PaloAltoConfigStreamProcessor.process(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)))
                .adminAccounts().orElseThrow();
    }

    private static DeviceAdminAccount account(AdminAccountSnapshot s, String name) {
        return s.accounts().stream().filter(a -> a.accountName().equals(name)).findFirst().orElseThrow();
    }

    @Test
    void rolesProfilesAuthenticationProfilesFlagsAndAccessDomainsAreReadAndNoSecretIsKept() throws Exception {
        String hash = secret();
        String key = secret();
        String xml = "<response><result><config>"
                + "<shared><authentication-profile>"
                + "<entry name=\"synthetic-radius-mfa\"><method><radius><server-profile>sp</server-profile></radius></method>"
                + "<multi-factor-auth><mfa-enable>yes</mfa-enable></multi-factor-auth></entry>"
                + "<entry name=\"synthetic-ldap\"><method><ldap><server-profile>lp</server-profile></ldap></method></entry>"
                + "</authentication-profile></shared>"
                + "<mgt-config><users>"
                + "<entry name=\"synthetic-super\"><phash>" + hash + "</phash><permissions><role-based><superuser>yes</superuser>"
                + "</role-based></permissions></entry>"
                + "<entry name=\"synthetic-keyed\"><public-key>" + key + "</public-key><permissions><role-based>"
                + "<superreader>yes</superreader></role-based></permissions></entry>"
                + "<entry name=\"synthetic-custom\"><authentication-profile>synthetic-radius-mfa</authentication-profile>"
                + "<permissions><role-based><custom><profile>synthetic-role-profile</profile></custom></role-based></permissions></entry>"
                + "<entry name=\"synthetic-ldap-user\"><authentication-profile>synthetic-ldap</authentication-profile>"
                + "<permissions><role-based><deviceadmin><entry name=\"localhost.localdomain\"><vsys><member>vsys1</member></vsys></entry>"
                + "</deviceadmin></role-based></permissions></entry>"
                + "<entry name=\"synthetic-unresolved\"><authentication-profile>synthetic-missing</authentication-profile>"
                + "<permissions><role-based><superuser>yes</superuser></role-based></permissions></entry>"
                + "<entry name=\"synthetic-panorama\"><permissions><role-based><device-admin>"
                + "<access-domain><member>synthetic-domain</member></access-domain></device-admin></role-based></permissions></entry>"
                + "</users></mgt-config></config></result></response>";
        AdminAccountSnapshot snap = parse(xml);
        assertEquals(AdminAccountSnapshot.PAN_MGT_CONFIG, snap.source());
        assertEquals(6, snap.accounts().size());

        DeviceAdminAccount sup = account(snap, "synthetic-super");
        assertEquals("superuser", sup.role());
        assertEquals("LOCAL", sup.authSource());
        assertEquals("YES", sup.passwordSet());
        assertEquals("UNKNOWN", sup.publicKey());
        assertEquals("UNKNOWN", sup.twoFactor(), "a local account with no authentication profile states no second factor");

        DeviceAdminAccount keyed = account(snap, "synthetic-keyed");
        assertEquals("superreader", keyed.role());
        assertEquals("YES", keyed.publicKey());
        assertEquals("UNKNOWN", keyed.passwordSet());
        assertEquals("LOCAL", keyed.authSource());

        DeviceAdminAccount custom = account(snap, "synthetic-custom");
        assertEquals("synthetic-role-profile", custom.role(), "a custom role-based profile is named by its profile");
        assertEquals("RADIUS", custom.authSource());
        assertEquals("YES", custom.twoFactor(), "the resolved profile enables multi-factor authentication");
        assertTrue(custom.detail().contains("auth_profile=synthetic-radius-mfa"), custom.detail());

        DeviceAdminAccount ldap = account(snap, "synthetic-ldap-user");
        assertEquals("deviceadmin", ldap.role());
        assertEquals("LDAP", ldap.authSource());
        assertEquals("UNKNOWN", ldap.twoFactor(), "a profile without mfa-enable does not state a second factor");

        DeviceAdminAccount unresolved = account(snap, "synthetic-unresolved");
        assertEquals("UNKNOWN", unresolved.authSource(), "a profile this document does not carry leaves the source UNKNOWN");
        assertEquals("UNKNOWN", unresolved.twoFactor());

        DeviceAdminAccount panorama = account(snap, "synthetic-panorama");
        assertEquals("device-admin", panorama.role());
        assertTrue(panorama.detail().contains("access_domain=synthetic-domain"), panorama.detail());

        String stored = snap.accounts().toString();
        assertFalse(stored.contains(hash), "no password hash survives");
        assertFalse(stored.contains(key), "no public key survives");
    }

    @Test
    void aDocumentWithoutManagementUsersLeavesTheStoredSetAlone() throws Exception {
        var none = PaloAltoConfigStreamProcessor.process(new ByteArrayInputStream(
                "<response><result><config><shared><address/></shared></config></result></response>".getBytes(StandardCharsets.UTF_8)));
        assertTrue(none.adminAccounts().isEmpty());
        var empty = PaloAltoConfigStreamProcessor.process(new ByteArrayInputStream(
                "<response><result><config><mgt-config><users/></mgt-config></config></result></response>".getBytes(StandardCharsets.UTF_8)));
        assertTrue(empty.adminAccounts().isPresent() && empty.adminAccounts().get().accounts().isEmpty(),
                "an empty users list is a statement: no account");
    }
}
