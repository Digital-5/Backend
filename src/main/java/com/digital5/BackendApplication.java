package com.digital5;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

import java.io.Console;
import java.util.Arrays;

@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class BackendApplication {

    public static void main(String[] args) {
        Console terminal = BootstrapConsole.localTerminal(System.console(), System.getenv());
        if (Arrays.stream(args).anyMatch(arg -> arg.equals("--setup") || arg.startsWith("--setup="))) {
            if (!setup(args, terminal)) System.exit(1);
            return;
        }

        var context = SpringApplication.run(BackendApplication.class, args);
        context.getBean(BootstrapConsole.class).offer(false, terminal);
    }

    static boolean setup(String[] args, Console terminal) {
        if (terminal == null || args.length != 1 || !"--setup".equals(args[0])) {
            BootstrapConsole.instructions();
            return false;
        }
        try (var context = SpringApplication.run(BackendApplication.class, "--spring.main.web-application-type=none")) {
            return context.getBean(BootstrapConsole.class).offer(true, terminal);
        }
    }
}
