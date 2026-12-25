package com.securityexpert.nexus.ui2.integration.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import org.flywaydb.core.api.output.MigrateResult;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

import com.securityexpert.nexus.ui2.persistence.FlywayMigrationRunner;

/**
 * The integration harness's PostgreSQL 16 fixture.
 *
 * <p>{@code UI2_0_B1_02_SCHEMA_V1_CONTRACT.md} §7 specifies these tests as
 * "Testcontainers-backed, PostgreSQL 16". The load-bearing requirement is a
 * <b>real PostgreSQL 16 server</b> — Testcontainers is the carrier the
 * contract names, not the property it is asserting — so this fixture
 * carries two carriers and no third:</p>
 *
 * <ol>
 *   <li>{@code UI2_TEST_JDBC_URL} — a superuser DSN for an already-running
 *       PostgreSQL 16 server. Used when set.</li>
 *   <li>Otherwise a Testcontainers {@link PostgreSQLContainer} running
 *       {@code postgres:16}.</li>
 * </ol>
 *
 * <p>If neither is available the fixture <b>throws</b>. It never skips and
 * never degrades to an in-memory or fake database: a missing server is an
 * unproven assertion, and an unproven assertion fails closed (AGENTS.md
 * "UNKNOWN / fail-closed law"). No method here logs or returns a DSN, a
 * user name or a password — failures name the failure category only
 * (C1 §6.2).</p>
 *
 * <h2>Per-class isolation and the Flyway-before-app ordering</h2>
 *
 * <p>Each fixture instance bootstraps a brand-new database owned by
 * {@code ui2_migrate}, creates the two roles if the server does not already
 * have them (contract §2: role creation is the harness's bootstrap step,
 * never {@code V1}'s), and drops the database in {@link #close()}.</p>
 *
 * <h2>Migrated template (test speed, docs/design/TEST_SPEED_2026_12_02.md, 2026-12-26)</h2>
 *
 * <p>Migrating every fixture's database from {@code V1} was most of the suite's time. Each test JVM therefore migrates
 * one <b>template</b> database from empty (the same {@link #runFlyway()} path), and a fixture whose database nobody has
 * touched before its first {@code runFlyway()} gets it as a fresh copy ({@code CREATE DATABASE ... TEMPLATE}) with the
 * template's database-level grants replayed (a copy does not carry them), and answers the template's
 * {@link MigrateResult}. Every fixture still owns a database of its own. A test that asks for the database before
 * {@code runFlyway()} -- any connection, data source, URL or name -- gets a genuinely empty one and a genuine
 * migration, exactly as before; a test whose subject is Flyway itself says so with {@link #createForMigration}.</p>
 *
 * <p>The harness enforces §7 test 1's ordering structurally rather than by
 * convention: the fresh database has {@code CONNECT} revoked from
 * {@code PUBLIC} and granted only to {@code ui2_migrate}; {@code ui2_app}
 * receives {@code CONNECT} only after {@link #runFlyway()} returns. A
 * {@code ui2_app} connection therefore <em>cannot</em> be opened before
 * Flyway has run — which is exactly what {@code FlywayPrecedesAppAccessTest}
 * asserts. Database-level {@code CONNECT} grants are harness territory:
 * {@code V1} neither grants nor revokes them.</p>
 */
public final class Ui2PostgresFixture implements AutoCloseable {

    /** Superuser DSN for an already-running PostgreSQL 16 server. */
    public static final String JDBC_URL_ENV = "UI2_TEST_JDBC_URL";

    public static final String MIGRATE_ROLE = "ui2_migrate";
    public static final String APP_ROLE = "ui2_app";

    /**
     * The per-module runtime roles of docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md §2.1, in the
     * column order of its §2.3 matrix with {@code ui2_worker_general} last. Like the two roles above they are
     * cluster-wide objects created outside the migrations (V242 only grants to them): here {@code NOLOGIN}, no
     * password, no attribute — the shape the in-cluster hook and the DBA statement of design §6.3 create.
     */
    public static final java.util.List<String> MODULE_ROLES = java.util.List.of(
            "ui2_service", "ui2_policy", "ui2_packet_analysis", "ui2_backup", "ui2_inventory", "ui2_diagnostics",
            "ui2_failover", "ui2_configuration", "ui2_compliance", "ui2_scheduler", "ui2_worker_general");

    /**
     * The migration location the packaged image uses. {@code V1..V4} live in
     * {@code service/src/main/resources/db/migration} (B1-1 Amendment
     * B1-1-A item 3) and are packaged into {@code service} from there; this
     * module does not depend on {@code service}, so the same files are
     * handed to Flyway by filesystem path rather than by classpath scan.
     * They are the identical, single copy of the migrations — not a test
     * duplicate.
     */
    private static final String MIGRATION_RELATIVE_DIR = "service/src/main/resources/db/migration";

    private static final AtomicInteger COUNTER = new AtomicInteger();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static volatile PostgreSQLContainer<?> container;

    private final String adminUrl;
    private final String adminUser;
    private final String adminPassword;
    private final String databaseName;
    // Not final: bootstrap() replaces them with the server's shared role passwords (see ensureRoles).
    private String migratePassword;
    private String appPassword;

    /** The database exists on the server (it is created on first use, so an untouched fixture can be a copy). */
    private boolean created;
    /** A test has asked for the database before its migration: that migration then really runs, on that database. */
    private boolean fromEmpty;
    private boolean migrated;
    private Path secretDir;

    /** This JVM's migrated template: its name, what migrating it reported, and its database-level grants. */
    private record Template(String databaseName, MigrateResult result, List<String[]> grants) {
    }

    private static Template template;

    private Ui2PostgresFixture(String adminUrl, String adminUser, String adminPassword, String databaseName) {
        this.adminUrl = adminUrl;
        this.adminUser = adminUser;
        this.adminPassword = adminPassword;
        this.databaseName = databaseName;
        this.migratePassword = randomPassword();
        this.appPassword = randomPassword();
    }

    // -----------------------------------------------------------------
    // Construction
    // -----------------------------------------------------------------

    /**
     * Bootstraps a fresh, empty database. Flyway has <b>not</b> run and
     * {@code ui2_app} cannot yet connect; the caller drives
     * {@link #runFlyway()} itself. The database itself is created on first
     * use (class comment, "Migrated template").
     */
    public static Ui2PostgresFixture create(String label) {
        Ui2PostgresFixture fixture = new Ui2PostgresFixture(
                adminUrl(), adminUser(), adminPassword(), databaseName(label));
        fixture.bootstrapRoles();
        return fixture;
    }

    /**
     * A fresh, empty database whose {@link #runFlyway()} always runs every migration on it, never a copy of the template:
     * for the tests whose whole subject is Flyway or the migrate-then-connect ordering.
     */
    public static Ui2PostgresFixture createForMigration(String label) {
        Ui2PostgresFixture fixture = create(label);
        fixture.open();
        return fixture;
    }

    /** {@link #create(String)} followed by one {@link #runFlyway()}. */
    public static Ui2PostgresFixture createAndMigrate(String label) {
        Ui2PostgresFixture fixture = create(label);
        try {
            fixture.runFlyway();
        } catch (RuntimeException e) {
            fixture.close();
            throw e;
        }
        return fixture;
    }

    // -----------------------------------------------------------------
    // Carrier resolution
    // -----------------------------------------------------------------

    private static String adminUrl() {
        String configured = System.getenv(JDBC_URL_ENV);
        if (configured != null && !configured.isBlank()) {
            return stripCredentials(configured.strip());
        }
        return container().getJdbcUrl();
    }

    private static String adminUser() {
        String configured = System.getenv(JDBC_URL_ENV);
        if (configured != null && !configured.isBlank()) {
            String user = queryParameter(configured, "user");
            return user == null ? "postgres" : user;
        }
        return container().getUsername();
    }

    private static String adminPassword() {
        String file = System.getenv("UI2_TEST_DB_PASSWORD_FILE");
        if (file != null && !file.isBlank()) {
            try { return Files.readString(Path.of(file)).strip(); }
            catch (IOException e) { throw new IllegalStateException("could not read test database password file"); }
        }
        String configured = System.getenv(JDBC_URL_ENV);
        if (configured != null && !configured.isBlank()) {
            String password = queryParameter(configured, "password");
            return password == null ? "" : password;
        }
        return container().getPassword();
    }

    /**
     * Starts (once per JVM) the Testcontainers carrier. This code path is
     * deliberately kept and kept correct even where no container runtime
     * exists: the environment that has one must not need a code change to
     * use it.
     */
    private static PostgreSQLContainer<?> container() {
        PostgreSQLContainer<?> existing = container;
        if (existing != null) {
            return existing;
        }
        synchronized (Ui2PostgresFixture.class) {
            if (container == null) {
                PostgreSQLContainer<?> started;
                try {
                    started = new PostgreSQLContainer<>(DockerImageName.parse("postgres:16"));
                    started.start();
                } catch (RuntimeException e) {
                    throw new IllegalStateException(
                            "no real PostgreSQL 16 server is available: " + JDBC_URL_ENV
                                    + " is unset and no container runtime could start a postgres:16 container. "
                                    + "These tests require a real PostgreSQL 16 and must never be skipped or "
                                    + "faked -- set " + JDBC_URL_ENV + " to a superuser DSN or provide a "
                                    + "container runtime. Cause: " + e.getClass().getName(), e);
                }
                container = started;
                Runtime.getRuntime().addShutdownHook(new Thread(started::stop));
            }
            return container;
        }
    }

    // -----------------------------------------------------------------
    // Bootstrap / teardown
    // -----------------------------------------------------------------

    /** One line per database step, read by the HOST-A run summary (tools/delivery/TestRunSummary.java): a duration only. */
    private static void reportDatabaseTime(long startedNanos) {
        System.err.println("ui2-fixture db_ms=" + (System.nanoTime() - startedNanos) / 1_000_000);
    }

    private void bootstrapRoles() {
        try (Connection admin = admin()) {
            ensureRoles(admin);
        } catch (SQLException e) {
            throw new IllegalStateException("could not bootstrap the integration test database: "
                    + e.getSQLState(), e);
        }
    }

    /** The database for a test that reaches for it: created empty if need be, and from then on migrated for real. */
    private void open() {
        fromEmpty = true;
        if (!created) {
            createEmptyDatabase();
        }
    }

    private void createEmptyDatabase() {
        long started = System.nanoTime();
        try (Connection admin = admin(); Statement statement = admin.createStatement()) {
            // UTF8 explicitly, as the live database is (sclorg postgresql-16 and the CI postgres:16 both initdb
            // with UTF8). A local server initdb'd under the C locale defaults to SQL_ASCII, and template1 would
            // pass that on: the device summary's chr(1114111) prefix bound then fails ("requested character too
            // large for encoding"), which took the estate dictionary down and broke the HTTP characterization.
            // template0 because template1 may carry another encoding; the server's own locale is kept.
            statement.execute("CREATE DATABASE " + quoteIdentifier(databaseName)
                    + " OWNER " + quoteIdentifier(MIGRATE_ROLE) + " ENCODING 'UTF8' TEMPLATE template0");
            restrictConnect(statement);
        } catch (SQLException e) {
            throw new IllegalStateException("could not bootstrap the integration test database: "
                    + e.getSQLState(), e);
        }
        created = true;
        reportDatabaseTime(started);
    }

    /** §7 test 1's ordering, enforced by the harness rather than asserted about it: only ui2_migrate may connect until
     * Flyway has finished. */
    private void restrictConnect(Statement statement) throws SQLException {
        statement.execute("REVOKE CONNECT ON DATABASE " + quoteIdentifier(databaseName) + " FROM PUBLIC");
        statement.execute("GRANT CONNECT ON DATABASE " + quoteIdentifier(databaseName)
                + " TO " + quoteIdentifier(MIGRATE_ROLE));
    }

    // -----------------------------------------------------------------
    // Migrated template
    // -----------------------------------------------------------------

    /** This JVM's template, migrated from empty on first use; dropped when the JVM ends. A failure is not remembered. */
    private static synchronized Template template() {
        if (template != null) {
            return template;
        }
        Ui2PostgresFixture source = createForMigration("template");
        try {
            MigrateResult result = source.runFlyway();
            List<String[]> grants = new ArrayList<>();
            try (Connection admin = source.admin(); Statement statement = admin.createStatement()) {
                try (var select = admin.prepareStatement("SELECT r.rolname, a.privilege_type FROM pg_database d "
                        + "CROSS JOIN LATERAL aclexplode(d.datacl) a JOIN pg_roles r ON r.oid = a.grantee "
                        + "WHERE d.datname = ? AND a.grantee <> d.datdba AND r.rolname <> ?")) {
                    select.setString(1, source.databaseName);
                    select.setString(2, APP_ROLE);
                    try (var rows = select.executeQuery()) {
                        while (rows.next()) {
                            grants.add(new String[] {rows.getString(1), rows.getString(2)});
                        }
                    }
                }
                // PostgreSQL copies a database only while nothing is connected to it: allow nothing from here on.
                statement.execute("ALTER DATABASE " + quoteIdentifier(source.databaseName)
                        + " WITH ALLOW_CONNECTIONS false");
                statement.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = "
                        + sqlLiteral(source.databaseName));
            }
            template = new Template(source.databaseName, result, List.copyOf(grants));
        } catch (SQLException e) {
            source.close();
            throw new IllegalStateException("could not prepare the migrated template database: " + e.getSQLState(), e);
        } catch (RuntimeException e) {
            source.close();
            throw e;
        }
        source.deleteSecretDir();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                source.close();
            } catch (RuntimeException ignored) {
                // The disposable server may already be gone; there is nothing left to clean then.
            }
        }));
        return template;
    }

    /** This fixture's database as a copy of the template, with the grants a copy does not carry. */
    private void createFromTemplate(Template source) {
        long started = System.nanoTime();
        try (Connection admin = admin(); Statement statement = admin.createStatement()) {
            statement.execute("CREATE DATABASE " + quoteIdentifier(databaseName)
                    + " OWNER " + quoteIdentifier(MIGRATE_ROLE) + " TEMPLATE " + quoteIdentifier(source.databaseName()));
            created = true;
            restrictConnect(statement);
            for (String[] grant : source.grants()) {
                statement.execute("GRANT " + grant[1] + " ON DATABASE " + quoteIdentifier(databaseName)
                        + " TO " + quoteIdentifier(grant[0]));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("could not copy the migrated template database: " + e.getSQLState(), e);
        }
        reportDatabaseTime(started);
    }

    /**
     * Creates the two cluster-wide roles if missing and sets their passwords,
     * serialised across every JVM that shares the server.
     *
     * <p>The Test task runs several forks side by side
     * ({@code docs/design/TEST_SPEED_2026_11_05.md}). With Testcontainers each
     * fork has its own server, but with {@link #JDBC_URL_ENV} all forks share
     * one, and {@code ui2_migrate} / {@code ui2_app} are cluster-wide objects.
     * Two forks altering the same role at once fail with {@code XX000 tuple
     * concurrently updated}, and a fork setting its own random password would
     * lock out a password-auth connection another fork opens next. So the role
     * work runs under one transaction-scoped advisory lock, and the password
     * of each role is drawn once per server and kept in an admin-only harness
     * table that every fork reads back. The table lives in the admin database
     * of a disposable test server, never in a product database; its values
     * are random test passwords and are never logged or returned.</p>
     */
    private void ensureRoles(Connection admin) throws SQLException {
        boolean autoCommit = admin.getAutoCommit();
        admin.setAutoCommit(false);
        try (Statement statement = admin.createStatement()) {
            statement.execute("SELECT pg_advisory_xact_lock(hashtext('ui2_integration_harness_roles'))");
            statement.execute("CREATE TABLE IF NOT EXISTS ui2_test_harness_role_secret "
                    + "(role_name TEXT PRIMARY KEY, secret TEXT NOT NULL)");
            statement.execute("REVOKE ALL ON ui2_test_harness_role_secret FROM PUBLIC");
            migratePassword = ensureRole(admin, statement, MIGRATE_ROLE, migratePassword);
            appPassword = ensureRole(admin, statement, APP_ROLE, appPassword);
            for (String moduleRole : MODULE_ROLES) {
                statement.execute("DO $do$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = "
                        + sqlLiteral(moduleRole) + ") THEN CREATE ROLE " + quoteIdentifier(moduleRole)
                        + " NOLOGIN; END IF; END $do$;");
            }
            admin.commit();
        } catch (SQLException | RuntimeException e) {
            admin.rollback();
            throw e;
        } finally {
            admin.setAutoCommit(autoCommit);
        }
    }

    /** Returns the password the role now carries: the stored one if present, else {@code candidate}. */
    private static String ensureRole(Connection admin, Statement statement, String role, String candidate)
            throws SQLException {
        statement.execute("DO $do$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = "
                + sqlLiteral(role) + ") THEN CREATE ROLE " + quoteIdentifier(role) + " LOGIN; END IF; END $do$;");
        String password = candidate;
        boolean stored = false;
        try (var select = admin.prepareStatement(
                "SELECT secret FROM ui2_test_harness_role_secret WHERE role_name = ?")) {
            select.setString(1, role);
            try (var rows = select.executeQuery()) {
                if (rows.next()) {
                    password = rows.getString(1);
                    stored = true;
                }
            }
        }
        if (!stored) {
            try (var insert = admin.prepareStatement(
                    "INSERT INTO ui2_test_harness_role_secret (role_name, secret) VALUES (?, ?)")) {
                insert.setString(1, role);
                insert.setString(2, password);
                insert.execute();
            }
        }
        // Re-asserted every time (under the lock) so a role whose password was
        // changed outside this harness is brought back to the stored one; works
        // identically against a trust-auth server (ignored) and a password-auth one.
        statement.execute("ALTER ROLE " + quoteIdentifier(role) + " LOGIN PASSWORD " + sqlLiteral(password));
        return password;
    }

    @Override
    public void close() {
        deleteSecretDir();
        if (!created) {
            return;
        }
        try (Connection admin = admin(); Statement statement = admin.createStatement()) {
            statement.execute("REVOKE CONNECT ON DATABASE " + quoteIdentifier(databaseName) + " FROM PUBLIC, "
                    + quoteIdentifier(MIGRATE_ROLE) + ", " + quoteIdentifier(APP_ROLE));
            statement.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = "
                    + sqlLiteral(databaseName));
            statement.execute("DROP DATABASE IF EXISTS " + quoteIdentifier(databaseName));
        } catch (SQLException e) {
            throw new IllegalStateException("could not drop the integration test database: " + e.getSQLState(), e);
        }
    }

    // -----------------------------------------------------------------
    // Flyway
    // -----------------------------------------------------------------

    /**
     * Runs Flyway against the {@code ui2_migrate} DSN through the
     * production {@link FlywayMigrationRunner} — the same code path the
     * packaged image uses, credentials passed as separate file-backed
     * arguments and never concatenated into the URL (C1 §6.2). Safe to call
     * repeatedly; §7 test 2 depends on that.
     */
    public MigrateResult runFlyway() {
        if (!migrated && !fromEmpty) {
            Template source = template();
            createFromTemplate(source);
            grantAppConnect();
            migrated = true;
            return source.result();
        }
        open();
        long started = System.nanoTime();
        MigrateResult result = new FlywayMigrationRunner(
                jdbcUrl(databaseName), userFile(), passwordFile(), "filesystem:" + migrationDirectory())
                .migrate();
        if (!migrated) {
            grantAppConnect();
            migrated = true;
        }
        reportDatabaseTime(started);
        return result;
    }

    private void grantAppConnect() {
        try (Connection admin = admin(); Statement statement = admin.createStatement()) {
            statement.execute("GRANT CONNECT ON DATABASE " + quoteIdentifier(databaseName)
                    + " TO " + quoteIdentifier(APP_ROLE));
        } catch (SQLException e) {
            throw new IllegalStateException("could not grant CONNECT to the application role: "
                    + e.getSQLState(), e);
        }
    }

    public static Path migrationDirectory() {
        Path directory = ui2Root().resolve(MIGRATION_RELATIVE_DIR);
        if (!Files.isDirectory(directory)) {
            throw new IllegalStateException("migration directory not found at the expected repository location");
        }
        return directory;
    }

    /**
     * Gradle runs the {@code Test} task with the module's project directory
     * as the working directory, so {@code integration-tests/..} is
     * {@code ui2/} (mirrors {@code SchemaV1Fixture#ui2Root()}).
     */
    private static Path ui2Root() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }

    // -----------------------------------------------------------------
    // Connections
    // -----------------------------------------------------------------

    public String databaseName() {
        if (!migrated) {
            open();
        }
        return databaseName;
    }

    public boolean migrated() {
        return migrated;
    }

    public Connection adminConnection() throws SQLException {
        if (!migrated) {
            open();
        }
        return admin();
    }

    private Connection admin() throws SQLException {
        return connect(adminUrl, adminUser, adminPassword);
    }

    /**
     * A harness-superuser connection to this fixture's own database, for a test that must {@code SET ROLE} to a
     * NOLOGIN module role (superusers may; the role's own privileges then apply, never the superuser's).
     */
    public Connection adminDatabaseConnection() throws SQLException {
        if (!migrated) {
            open();
        }
        return connect(jdbcUrl(databaseName), adminUser, adminPassword);
    }

    /** A {@code ui2_migrate} connection to this fixture's own database. */
    public Connection migrateConnection() throws SQLException {
        if (!migrated) {
            open();
        }
        return connect(jdbcUrl(databaseName), MIGRATE_ROLE, migratePassword);
    }

    /**
     * A {@code ui2_app} connection to this fixture's own database. Refuses
     * before {@link #runFlyway()} has returned — the in-process half of the
     * §7 test 1 ordering rule, so a test cannot accidentally depend on app
     * access that precedes the migration.
     */
    public Connection appConnection() throws SQLException {
        if (!migrated) {
            throw new IllegalStateException(
                    "ui2_app access was requested before Flyway completed -- contract §7 test 1 forbids it");
        }
        return connect(jdbcUrl(databaseName), APP_ROLE, appPassword);
    }

    /**
     * Attempts a raw {@code ui2_app} connection with no ordering guard, so a
     * test can prove the <em>server</em> refuses it rather than merely that
     * this class does.
     */
    public Connection attemptAppConnectionWithoutOrderingGuard() throws SQLException {
        if (!migrated) {
            open();
        }
        return connect(jdbcUrl(databaseName), APP_ROLE, appPassword);
    }

    public DataSource appDataSource() {
        if (!migrated) {
            throw new IllegalStateException(
                    "ui2_app access was requested before Flyway completed -- contract §7 test 1 forbids it");
        }
        return dataSource(jdbcUrl(databaseName), APP_ROLE, appPassword);
    }

    public DataSource migrateDataSource() {
        if (!migrated) {
            open();
        }
        return dataSource(jdbcUrl(databaseName), MIGRATE_ROLE, migratePassword);
    }

    private static Connection connect(String url, String user, String password) throws SQLException {
        Properties properties = new Properties();
        properties.setProperty("user", user);
        properties.setProperty("password", password);
        return DriverManager.getConnection(url, properties);
    }

    private static DataSource dataSource(String url, String user, String password) {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setUrl(url);
        source.setUser(user);
        source.setPassword(password);
        return source;
    }

    private String jdbcUrl(String database) {
        int query = adminUrl.indexOf('?');
        String base = query < 0 ? adminUrl : adminUrl.substring(0, query);
        int slash = base.lastIndexOf('/');
        return base.substring(0, slash + 1) + database;
    }

    // -----------------------------------------------------------------
    // Secret files and URL for a booted application (the HTTP characterization test)
    // -----------------------------------------------------------------

    /** The JDBC URL of this fixture's own database (no credentials; they live in the secret files below). */
    public String databaseJdbcUrl() {
        if (!migrated) {
            open();
        }
        return jdbcUrl(databaseName);
    }

    public Path migrateUserSecretFile() {
        return userFile();
    }

    public Path migratePasswordSecretFile() {
        return passwordFile();
    }

    public Path appUserSecretFile() {
        return secretFile("app_user", APP_ROLE);
    }

    public Path appPasswordSecretFile() {
        return secretFile("app_password", appPassword);
    }

    // -----------------------------------------------------------------
    // Secret files for FlywayMigrationRunner
    // -----------------------------------------------------------------

    /** Credential files in the shape the service reads them: one value per file, deleted in {@link #close()}. */
    public Path migrateUserCredentialFile() {
        return userFile();
    }

    public Path migratePasswordCredentialFile() {
        return passwordFile();
    }

    public Path appUserCredentialFile() {
        return secretFile("app-user", APP_ROLE);
    }

    public Path appPasswordCredentialFile() {
        return secretFile("app-password", appPassword);
    }

    /** A further file under the same private directory, for a test-only secret such as a throwaway key. */
    public Path extraSecretFile(String name, String value) {
        return secretFile(name, value);
    }

    private Path userFile() {
        return secretFile("user", MIGRATE_ROLE);
    }

    private Path passwordFile() {
        return secretFile("password", migratePassword);
    }

    private Path secretFile(String name, String value) {
        try {
            if (secretDir == null) {
                secretDir = Files.createTempDirectory("ui2-harness-");
                secretDir.toFile().setReadable(false, false);
                secretDir.toFile().setReadable(true, true);
                secretDir.toFile().setWritable(false, false);
                secretDir.toFile().setWritable(true, true);
                secretDir.toFile().setExecutable(false, false);
                secretDir.toFile().setExecutable(true, true);
            }
            Path file = secretDir.resolve(name);
            if (!Files.exists(file)) {
                Files.writeString(file, value);
                file.toFile().setReadable(false, false);
                file.toFile().setReadable(true, true);
                file.toFile().setWritable(false, false);
                file.toFile().setWritable(true, true);
            }
            return file;
        } catch (IOException e) {
            throw new UncheckedIOException("could not materialise the harness credential file", e);
        }
    }

    private void deleteSecretDir() {
        if (secretDir == null) {
            return;
        }
        try (var paths = Files.walk(secretDir)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException e) {
                    throw new UncheckedIOException("could not delete a harness credential file", e);
                }
            });
        } catch (IOException e) {
            throw new UncheckedIOException("could not delete the harness credential directory", e);
        }
        secretDir = null;
    }

    // -----------------------------------------------------------------
    // Small helpers
    // -----------------------------------------------------------------

    private static String databaseName(String label) {
        String sanitized = label.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_]", "_");
        if (sanitized.length() > 24) {
            sanitized = sanitized.substring(0, 24);
        }
        return "ui2_test_" + sanitized + "_" + COUNTER.incrementAndGet() + "_"
                + Long.toString(System.nanoTime() & 0xffffffL, 36);
    }

    private static String randomPassword() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String stripCredentials(String url) {
        int query = url.indexOf('?');
        return query < 0 ? url : url.substring(0, query);
    }

    private static String queryParameter(String url, String name) {
        int query = url.indexOf('?');
        if (query < 0) {
            return null;
        }
        for (String pair : url.substring(query + 1).split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0 && pair.substring(0, equals).equals(name)) {
                return pair.substring(equals + 1);
            }
        }
        return null;
    }

    private static String quoteIdentifier(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private static String sqlLiteral(String value) {
        return "'" + value.replace("'", "''") + "'";
    }
}
