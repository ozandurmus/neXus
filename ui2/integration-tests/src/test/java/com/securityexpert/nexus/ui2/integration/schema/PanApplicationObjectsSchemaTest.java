package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;

/**
 * The application objects the Tufin rule queries take default ports from (PO 2026-12-24): only the application types of the
 * stored Palo Alto snapshots leave the database, once per source and content, with the newest time that holds it.
 */
class PanApplicationObjectsSchemaTest {

    private static String object(String id, String name, String type, String values) {
        return "\"" + id + "\":{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"type\":\"" + type + "\",\"members\":[],"
                + "\"values\":[" + values + "],\"status\":\"RESOLVED\"}";
    }

    private static String insert(String policy, String at, String source, String vendor, String... objects) {
        return "insert into policy_snapshot values ('" + policy + "', '" + at + "', '{\"sourceId\":\"" + source
                + "\",\"vendor\":\"" + vendor + "\"}', '{\"sections\":[],\"objects\":{" + String.join(",", objects)
                + "},\"failures\":[]}')";
    }

    @Test
    void onlyThePaloAltoApplicationObjectsAreReadOncePerSourceAndContent() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("pan_application_objects")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection(); var sql = db.createStatement()) {
                String web = object("o1", "app-web", "application-defaults", "\"default/port: tcp/443\"");
                String address = object("o2", "host-alpha", "address", "\"192.0.2.10\"");
                sql.execute(insert("p1", "2026-12-20T08:00:00Z", "source-a", "PAN", web, address));
                sql.execute(insert("p2", "2026-12-24T08:00:00Z", "source-a", "PAN", web,
                        object("o3", "app-own", "application-group", "")));
                sql.execute(insert("p3", "2026-12-23T08:00:00Z", "source-b", "CP", web));
                var repository = new PolicySnapshotRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)));

                var read = repository.panApplicationObjects().stream()
                        .map(o -> o.sourceId() + " " + o.collectedAt() + " " + o.name() + " " + o.type() + " " + o.valuesJson())
                        .sorted().toList();

                assertEquals(java.util.List.of(
                        "source-a 2026-12-24T08:00:00Z app-own application-group []",
                        "source-a 2026-12-24T08:00:00Z app-web application-defaults [\"default/port: tcp/443\"]"), read);
            }
        }
    }
}
