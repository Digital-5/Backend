package com.digital5.service;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.test.context.support.TestPropertySourceUtils;
import org.springframework.transaction.annotation.EnableTransactionManagement;

import javax.sql.DataSource;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Private disposable database shared by native restart and concurrent service tests. */
final class PostgresCluster implements AutoCloseable {
    private final Path root;
    private final Path data;
    private final Path bin = Path.of(System.getenv("D5_PHOTO_PG_BIN")).toAbsolutePath();
    private final String role = "photo_" + UUID.randomUUID().toString().replace("-", "");
    private final int port;
    private boolean started;

    PostgresCluster(Path root) throws Exception {
        this.root = root;
        data = root.resolve("pgdata"); // initdb must create it, never adopt an existing data directory
        assertFalse(Files.exists(data));
        try (var socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = socket.getLocalPort();
        }
        command("initdb", "-D", data.toString(), "--username=" + role, "--auth=trust", "--no-locale", "--encoding=UTF8");
    }

    void start() throws Exception {
        command("pg_ctl", "-D", data.toString(), "-l", root.resolve("postgres.log").toString(), "-w", "-t", "15",
                "-o", "-h 127.0.0.1 -p " + port + " -c unix_socket_directories=", "start");
        started = true;
        // Verify the identity of the listening cluster before Flyway or any fixture can write.
        var actual = new JdbcTemplate(dataSource()).queryForObject("SHOW data_directory", String.class);
        assertEquals(data.toRealPath(), Path.of(actual).toRealPath());
    }

    DriverManagerDataSource dataSource() {
        return new DriverManagerDataSource("jdbc:postgresql://127.0.0.1:" + port + "/postgres?connectTimeout=5&socketTimeout=20", role, "");
    }

    AnnotationConfigApplicationContext context(Class<?>[] services, String... properties) {
        var ctx = new AnnotationConfigApplicationContext();
        TestPropertySourceUtils.addInlinedPropertiesToEnvironment(ctx, properties);
        ctx.registerBean(DataSource.class, this::dataSource);
        ctx.register(JdbcConfig.class, DatabaseClock.class);
        ctx.register(services);
        ctx.refresh();
        return ctx;
    }

    @TestConfiguration(proxyBeanMethods = false)
    @EnableTransactionManagement
    static class JdbcConfig {
        @Bean JdbcTemplate jdbc(DataSource ds) { return new JdbcTemplate(ds); }
        @Bean JdbcTransactionManager transactionManager(DataSource ds) { return new JdbcTransactionManager(ds); }
    }

    private void command(String... args) throws Exception {
        args[0] = bin.resolve(args[0]).toString();
        // A redirected command file can still be locked when JUnit cleans up on Windows.
        var pb = new ProcessBuilder(args)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.INHERIT);
        pb.environment().keySet().removeIf(k -> k.startsWith("PG"));
        var process = pb.start();
        try {
            assertTrue(process.waitFor(30, TimeUnit.SECONDS), "PostgreSQL command timed out: " + args[0]);
            assertEquals(0, process.exitValue(), "PostgreSQL command failed: " + args[0]);
        } finally {
            process.destroyForcibly();
        }
    }

    @Override public void close() throws Exception {
        if (started) {
            command("pg_ctl", "-D", data.toString(), "-m", "fast", "-w", "stop");
            started = false;
        }
    }
}
