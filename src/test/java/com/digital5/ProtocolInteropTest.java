package com.digital5;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@EnabledIfEnvironmentVariable(named = "SIGNAL_LIB_DIR", matches = ".+")
class ProtocolInteropTest {
    @LocalServerPort
    int port;

    @Test
    void twoLibraryClientsExchangeEncryptedMessagesOverHttp() throws Exception {
        Path library = Path.of(System.getenv("SIGNAL_LIB_DIR")).toAbsolutePath();
        Process process = new ProcessBuilder("node", library.resolve(Path.of("scripts", "test-backend.mjs")).toString(),
                "http://127.0.0.1:" + port + "/api/v1").inheritIO().start();
        try {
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
