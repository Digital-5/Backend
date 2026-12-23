package com.digital5;

import com.digital5.service.TestInvites;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.flyway.autoconfigure.FlywayConfigurationCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

import javax.sql.DataSource;

import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1", "D5_FIREBASE_PROJECT_ID=",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.url=" + ProtocolInteropTest.H2, "spring.datasource.username=sa", "spring.datasource.password="
})
@EnabledIfEnvironmentVariable(named = "SIGNAL_LIB_DIR", matches = ".+")
@Import(TestInvites.class)
class ProtocolInteropTest {
    static final String H2 = "jdbc:h2:mem:interop;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH;DB_CLOSE_DELAY=-1";

    @TestConfiguration(proxyBeanMethods = false)
    static class MigrationConfig {
        // H2 2.4 retains the creating session in V3's IN-list CHECK. Migrate
        // through the application's pool, not a separately closed Flyway connection.
        @Bean FlywayConfigurationCustomizer useStagingPool(DataSource staging) {
            return flyway -> flyway.dataSource(staging);
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "D5_PHOTO_INTEROP", matches = "1")
    void stagedPhotoLifecycleOverHttp() throws Exception {
        runNode(Path.of("scripts", "test-photo-http.mjs"), Integer.toString(port));
    }

    @LocalServerPort
    int port;
    @Autowired private TestInvites invites;

    @Test
    void twoLibraryClientsExchangeEncryptedMessagesOverHttp() throws Exception {
        runNode(Path.of("scripts", "test-protocol-http.mjs"), Integer.toString(port));
    }

    private void runNode(Path script, String argument) throws Exception {
        String invitation = invites.next();
        // Surefire reserves the fork's stdout for its test-report channel.
        Process process = new ProcessBuilder("node", script.toAbsolutePath().toString(), argument)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start();
        try {
            try (var input = process.outputWriter()) {
                input.write(invitation);
            }
            assertTrue(process.waitFor(90, TimeUnit.SECONDS), "Node interoperability test timed out");
            assertEquals(0, process.exitValue(), "Node interoperability test failed");
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    @Test
    void threeLibraryClientsRunFullPrivateGroupLifecycleOverHttp() throws Exception {
        Path library = Path.of(System.getenv("SIGNAL_LIB_DIR")).toAbsolutePath();
        Process process = new ProcessBuilder("node", library.resolve(Path.of("scripts", "test-groups-backend.mjs")).toString(),
                "http://127.0.0.1:" + port + "/api/v1").inheritIO().start();
        try {
            assertTrue(process.waitFor(90, TimeUnit.SECONDS), "Node private groups interop test timed out");
            assertEquals(0, process.exitValue(), "Node private groups interop test failed");
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }
}
