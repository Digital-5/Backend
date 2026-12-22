package com.digital5;

import com.digital5.service.BootstrapService;
import com.digital5.service.SignupUrl;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.Console;
import java.io.IOError;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

@Component
@RequiredArgsConstructor
@Slf4j
final class BootstrapConsole {
    private static final Set<String> UNSAFE_ENV = Set.of(
            "CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "TEAMCITY_VERSION", "TF_BUILD",
            "BUILDKITE", "CIRCLECI", "CODEBUILD_BUILD_ID", "SSH_TTY", "SSH_CONNECTION", "SSH_CLIENT", "ASCIINEMA_REC");
    private final BootstrapService bootstrap;
    private final SignupUrl signupUrl;

    static Console localTerminal(Console terminal, Map<String, String> environment) {
        // On newer JDKs System.console() alone may not guarantee a non-redirected terminal.
        if (Runtime.version().feature() != 21 || UNSAFE_ENV.stream().anyMatch(environment::containsKey)) return null;
        return terminal;
    }

    static void instructions() {
        log.info("Run java -jar app.jar --setup on a private, unrecorded local terminal. "
                + "If a code was already issued, wait for it to expire.");
    }

    boolean offer(boolean manual, Console terminal) {
        var status = bootstrap.status();
        if (!status.eligible(manual)) {
            if (status == BootstrapService.Status.EXPIRED) instructions();
            else if (manual) log.info("Setup is sealed or an unexpired code already exists.");
            return false;
        }
        try {
            if (terminal == null || !"PRIVATE".equals(terminal.readLine(
                    "Type PRIVATE only if this is a private, unrecorded local terminal (Enter to skip): "))) {
                instructions();
                return false;
            }
            var issued = bootstrap.issue(manual);
            if (issued.isEmpty()) {
                log.info("Setup is no longer available.");
                return false;
            }
            var starter = issued.get();
            terminal.printf("Signup URL: %s%nOne-time code: %s%nExpires (UTC): %s%n",
                    signupUrl.value(), starter.code(), Instant.ofEpochMilli(starter.expiresAt()));
            return true;
        } catch (IOError unavailable) {
            instructions();
            return false;
        }
    }
}
