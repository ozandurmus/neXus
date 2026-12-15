package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.PlainHttpPaloAltoEndpointCount;

/** The start-up warning counts stored Palo Alto endpoints that name plain http://, and only those (Mythos M-07). */
class PlainHttpPaloAltoEndpointCountTest {

    private static Ui2PostgresFixture fixture;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("plain_http_pan_endpoint_count");
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    @Test
    void countsOnlyPaloAltoEndpointsWithAnExplicitHttpScheme() throws SQLException {
        PlainHttpPaloAltoEndpointCount count = new PlainHttpPaloAltoEndpointCount(new JooqTransactionBoundary(
                DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
        assertEquals(0, count.count());

        endpoint("palo_alto", "http://198.51.100.9");
        endpoint("palo_alto", "HTTP://198.51.100.10:8443");
        endpoint("palo_alto", "https://198.51.100.11");
        endpoint("palo_alto", "198.51.100.12");
        endpoint("check_point", "http://198.51.100.13");

        assertEquals(2, count.count());
    }

    private static void endpoint(String vendor, String address) throws SQLException {
        try (Connection app = fixture.appConnection()) {
            String credentialId = Ui2Rows.insertCredentialReference(app);
            String deviceId = Ui2Rows.opaqueId("dev");
            String endpointId = Ui2Rows.opaqueId("ep");
            app.setAutoCommit(false);
            Ui2Rows.setAuditContext(app, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement st = app.createStatement()) {
                st.execute(Ui2Rows.insertDeviceSql(deviceId, credentialId, "DRAFT").replace("'harness-vendor'", "'" + vendor + "'"));
                st.execute("INSERT INTO endpoints(endpoint_id, device_id, transport_kind, address_ref) VALUES ('" + endpointId
                        + "', '" + deviceId + "', 'pan_xml_api', '" + address + "')");
            }
            app.commit();
        }
    }
}
