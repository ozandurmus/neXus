package com.securityexpert.nexus.ui2.worker.configuration.admin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;

/**
 * ADM-01 parsers (PO 2026-11-30): FortiGate, Cisco ASA and Check Point Gaia administrator accounts out of configuration text the
 * worker already holds. Every configuration here is built at run time from synthetic names; every secret is a fresh random
 * token, so no realistic hash or key sits in a source literal, and each test proves the token never reaches a stored field.
 */
class AdminAccountExtractorTest {

    private static String secret() {
        return "S" + UUID.randomUUID().toString().replace("-", "");
    }

    private static String everything(AdminAccountSnapshot snapshot) {
        return snapshot.accounts().toString();
    }

    private static DeviceAdminAccount account(AdminAccountSnapshot snapshot, String name) {
        return snapshot.accounts().stream().filter(a -> a.accountName().equals(name)).findFirst().orElseThrow();
    }

    // ---- FortiGate ------------------------------------------------------------------------------------------

    private static String fortiConfig(String hash, String key, boolean multiVdom) {
        String admin = String.join("\n",
                "config system admin",
                "    edit \"synthetic-super\"",
                "        set accprofile \"super_admin\"",
                "        set vdom \"root\" \"mgmt\"",
                "        set password ENC " + hash,
                "        set trusthost1 192.0.2.0 255.255.255.0",
                "        set trusthost2 198.51.100.0 255.255.255.0",
                "        set two-factor fortitoken",
                "        set fortitoken \"" + hash + "\"",
                "        set ssh-public-key1 \"" + key + "\"",
                "        config gui-dashboard",
                "            edit 1",
                "                set name \"nested\"",
                "            next",
                "        end",
                "    next",
                "    edit \"synthetic-remote\"",
                "        set accprofile \"prof_ops\"",
                "        set vdom \"root\"",
                "        set remote-auth enable",
                "        set remote-group \"synthetic-group\"",
                "        set wildcard enable",
                "        set two-factor disable",
                "    next",
                "    edit \"synthetic-plain\"",
                "        set accprofile \"super_admin\"",
                "        set password ENC " + hash,
                "    next",
                "end");
        String accprofile = "config system accprofile\n    edit \"super_admin\"\n        set secfabgrp read-write\n    next\nend";
        return multiVdom
                ? "#config-version=FGT-synthetic\nconfig global\n" + accprofile + "\n" + admin + "\nend\nconfig vdom\nedit root\nconfig system settings\nend\nnext\nend\n"
                : "#config-version=FGT-synthetic\n" + accprofile + "\n" + admin + "\n";
    }

    @Test
    void fortiGateAccountsKeepProfileVdomsTrusthostCountRemoteAuthAndTwoFactorAndNeverTheSecret() {
        String hash = secret();
        String key = secret();
        for (boolean multi : new boolean[] {false, true}) {
            AdminAccountSnapshot snap = AdminAccountExtractor.fortiGate(fortiConfig(hash, key, multi)).orElseThrow();
            assertEquals(AdminAccountSnapshot.FORTIOS_SYSTEM_ADMIN, snap.source());
            assertEquals(3, snap.accounts().size(), "multi-vdom " + multi + ": the nested dashboard edit is not an account");
            DeviceAdminAccount sup = account(snap, "synthetic-super");
            assertEquals("super_admin", sup.role());
            assertEquals("LOCAL", sup.authSource());
            assertEquals("YES", sup.twoFactor());
            assertEquals("YES", sup.publicKey());
            assertEquals("YES", sup.passwordSet());
            assertTrue(sup.detail().contains("vdoms=root,mgmt"), sup.detail());
            assertTrue(sup.detail().contains("trusthosts=2"), sup.detail());
            assertFalse(sup.detail().contains("192.0.2"), "the trusted host values are never kept");
            DeviceAdminAccount remote = account(snap, "synthetic-remote");
            assertEquals("REMOTE", remote.authSource());
            assertEquals("NO", remote.twoFactor());
            assertTrue(remote.detail().contains("remote_group=synthetic-group"), remote.detail());
            assertTrue(remote.detail().contains("wildcard=enable"), remote.detail());
            assertEquals("UNKNOWN", remote.passwordSet(), "no password line is not proof of no password");
            DeviceAdminAccount plain = account(snap, "synthetic-plain");
            assertEquals("UNKNOWN", plain.twoFactor(), "a missing two-factor line is UNKNOWN: the stored show omits defaults");
            assertEquals("UNKNOWN", plain.publicKey());
            assertEquals("LOCAL", plain.authSource());
            assertFalse(everything(snap).contains(hash), "no password hash or token value survives");
            assertFalse(everything(snap).contains(key), "no public key survives");
        }
    }

    @Test
    void fortiGateWithoutAnAdminSectionOrOutsideTheScopeStoresNothing() {
        assertTrue(AdminAccountExtractor.fortiGate(null).isEmpty());
        assertTrue(AdminAccountExtractor.fortiGate("not a fortios configuration").isEmpty());
        assertTrue(AdminAccountExtractor.fortiGate("#config-version=x\nconfig system global\n set hostname synthetic\nend\n").isEmpty(),
                "a configuration with no admin list leaves the stored set alone");
        Optional<AdminAccountSnapshot> none = AdminAccountExtractor.fortiGate("config system admin\nend\n");
        assertTrue(none.isPresent() && none.get().accounts().isEmpty(), "an empty admin list is a statement: no account");
    }

    // ---- Cisco ASA ------------------------------------------------------------------------------------------

    @Test
    void asaUsernamesKeepNamePrivilegeAndFlagsAndSkipTheSecretAndItsEncodingFlags() {
        String pw1 = secret();
        String pw2 = secret();
        String key = secret();
        String config = String.join("\n",
                "ASA Version 9.22",
                "hostname synthetic-asa",
                "username synthetic-root password " + pw1 + " encrypted privilege 15",
                "username synthetic-ops password " + pw2 + " pbkdf2 privilege 5",
                "username synthetic-nopass nopassword privilege 3",
                "username synthetic-key password " + pw1 + " encrypted",
                "username synthetic-key attributes",
                " service-type admin",
                " ssh authentication publickey " + key + " hashed",
                "enable password " + pw2,
                "aaa authentication ssh console LOCAL",
                "");
        AdminAccountSnapshot snap = AdminAccountExtractor.ciscoAsa(config).orElseThrow();
        assertEquals(AdminAccountSnapshot.ASA_USERNAME, snap.source());
        assertEquals(4, snap.accounts().size());
        DeviceAdminAccount root = account(snap, "synthetic-root");
        assertEquals("privilege 15", root.role());
        assertEquals("LOCAL", root.authSource());
        assertEquals("YES", root.passwordSet());
        assertEquals("UNKNOWN", root.twoFactor());
        assertEquals("privilege 5", account(snap, "synthetic-ops").role());
        DeviceAdminAccount nopass = account(snap, "synthetic-nopass");
        assertEquals("NO", nopass.passwordSet());
        assertEquals("privilege 3", nopass.role());
        DeviceAdminAccount keyed = account(snap, "synthetic-key");
        assertEquals("YES", keyed.publicKey());
        assertEquals("service-type admin", keyed.role(), "without a privilege level the service type is the role");
        assertFalse(everything(snap).contains(pw1) || everything(snap).contains(pw2) || everything(snap).contains(key));
        assertTrue(AdminAccountExtractor.ciscoAsa("some other text").isEmpty());
    }

    // ---- Check Point Gaia -----------------------------------------------------------------------------------

    @Test
    void gaiaUsersKeepNameUidShellRolesAndOnlyThatAHashExistsNeverTheHashOrTheRealName() {
        String hash = secret();
        String real = "Synthetic Person " + UUID.randomUUID();
        String config = String.join("\n",
                "# Configuration of synthetic-gaia",
                "set hostname synthetic-gaia",
                "add user synthetic-admin uid 0 homedir /home/synthetic-admin",
                "set user synthetic-admin realname \"" + real + "\"",
                "set user synthetic-admin shell /etc/cli.sh",
                "set user synthetic-admin password-hash $6$" + hash,
                "add rba user synthetic-admin roles adminRole",
                "add user synthetic-monitor uid 102 homedir /home/synthetic-monitor",
                "set user synthetic-monitor shell /sbin/nologin",
                "add rba user synthetic-monitor roles monitorRole,auditRole",
                "set user synthetic-bare shell /bin/bash",
                "");
        AdminAccountSnapshot snap = AdminAccountExtractor.gaiaUsers(config).orElseThrow();
        assertEquals(AdminAccountSnapshot.GAIA_USER, snap.source());
        assertEquals(3, snap.accounts().size());
        DeviceAdminAccount admin = account(snap, "synthetic-admin");
        assertEquals("adminRole", admin.role());
        assertEquals("YES", admin.passwordSet());
        assertEquals("LOCAL", admin.authSource());
        assertEquals("UNKNOWN", admin.twoFactor());
        assertEquals("UNKNOWN", admin.publicKey());
        assertEquals("uid=0; shell=/etc/cli.sh", admin.detail());
        DeviceAdminAccount monitor = account(snap, "synthetic-monitor");
        assertEquals("monitorRole,auditRole", monitor.role());
        assertEquals("UNKNOWN", monitor.passwordSet(), "no hash line is not proof of no password");
        assertEquals("uid=102; shell=/sbin/nologin", monitor.detail());
        assertEquals("UNKNOWN", account(snap, "synthetic-bare").role());
        String stored = everything(snap);
        assertFalse(stored.contains(hash), "the password hash is never stored");
        assertFalse(stored.contains(real) || stored.contains("Synthetic Person"), "the real name is never stored");
        assertTrue(AdminAccountExtractor.gaiaUsers("nothing configured").isEmpty());
    }

    @Test
    void hostileValuesAreBoundedAndControlCharactersAreRemoved() {
        String config = "set user synthetic" + "\t" + "x" + " shell /bin/bash\nadd user " + "n".repeat(300) + " uid 7 homedir /h\n";
        AdminAccountSnapshot snap = AdminAccountExtractor.gaiaUsers(config).orElseThrow();
        for (DeviceAdminAccount a : snap.accounts()) {
            assertTrue(a.accountName().length() <= DeviceAdminAccount.MAX_NAME);
            assertFalse(a.accountName().matches(".*\\p{Cntrl}.*"));
        }
        List<DeviceAdminAccount> accounts = snap.accounts();
        assertFalse(accounts.isEmpty());
    }
}
