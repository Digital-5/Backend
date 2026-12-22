package com.digital5;

import com.digital5.service.BootstrapService;
import com.digital5.service.SignupUrl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.Console;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static com.digital5.service.BootstrapService.Status.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class BootstrapConsoleTest {
    private final Console terminal = mock(Console.class);
    private final BootstrapService bootstrap = mock(BootstrapService.class);
    private final SignupUrl url = new SignupUrl("https://app.example.invalid/signup");
    private final BootstrapConsole console = new BootstrapConsole(bootstrap, url);

    @Test
    void setupUrlCannotEmbedCredentialsQueryOrFragment() {
        for (String value : new String[]{"http://example.invalid", "https://user@example.invalid",
                "https://example.invalid/signup?code=x", "https://example.invalid/#invite=x", "/signup"}) {
            assertThrows(IllegalArgumentException.class, () -> new SignupUrl(value));
        }
    }

    @Test
    void manualCommandRequiresAnInteractiveTerminalAndTakesNoValues() {
        assertFalse(BackendApplication.setup(new String[]{"--setup"}, null));
        assertFalse(BackendApplication.setup(new String[]{"--setup", "--unexpected"}, terminal));
        for (String marker : new String[]{"CI", "GITHUB_ACTIONS", "SSH_TTY", "ASCIINEMA_REC"}) {
            assertNull(BootstrapConsole.localTerminal(terminal, Map.of(marker, "true")));
        }
        verifyNoInteractions(terminal);
    }

    @Test
    void missingTerminalEofAndUnconfirmedTerminalLeaveSetupPending() {
        when(bootstrap.status()).thenReturn(PENDING);
        assertFalse(console.offer(false, null));
        assertFalse(console.offer(false, terminal));
        when(terminal.readLine(anyString())).thenReturn("yes");
        assertFalse(console.offer(true, terminal));
        verify(bootstrap, never()).issue(anyBoolean());
        verify(terminal, times(2)).readLine(anyString());
        verifyNoMoreInteractions(terminal);
    }

    @Test
    void upgradesAndRestartsDoNotPromptOrRenew() {
        when(bootstrap.status()).thenReturn(SEALED, SEALED, ACTIVE, EXPIRED);
        assertFalse(console.offer(false, terminal));
        assertFalse(console.offer(true, terminal));
        assertFalse(console.offer(false, terminal));
        assertFalse(console.offer(false, terminal));
        verify(bootstrap, never()).issue(anyBoolean());
        verifyNoInteractions(terminal);
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void onlyTheConfirmedWinnerDisplaysSeparateFieldsOnce(CapturedOutput output) {
        var fixture = new BootstrapService.Starter("placeholder", 1_800_000_000_123L);
        when(bootstrap.status()).thenReturn(PENDING, ACTIVE);
        when(terminal.readLine(anyString())).thenReturn("PRIVATE");
        when(bootstrap.issue(false)).thenReturn(Optional.of(fixture));
        assertTrue(console.offer(false, terminal));
        assertFalse(console.offer(false, terminal));

        var order = inOrder(terminal, bootstrap);
        order.verify(terminal).readLine(contains("private, unrecorded local terminal"));
        order.verify(bootstrap).issue(false);
        order.verify(terminal).printf(contains("%s%nOne-time code: %s%n"), eq(url.value()),
                eq(fixture.code()), eq(Instant.ofEpochMilli(fixture.expiresAt())));
        verifyNoMoreInteractions(terminal);
        assertFalse(output.getAll().contains(fixture.code()));
    }

    @Test
    void manualSetupDisplaysNothingIfAnotherOperatorWonDuringConfirmation() {
        when(bootstrap.status()).thenReturn(EXPIRED);
        when(terminal.readLine(anyString())).thenReturn("PRIVATE");
        when(bootstrap.issue(true)).thenReturn(Optional.empty());
        assertFalse(console.offer(true, terminal));
        verify(bootstrap).issue(true);
        verify(terminal).readLine(anyString());
        verifyNoMoreInteractions(terminal);
    }
}
