package com.digital5.exception;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpStatus;

import java.sql.SQLException;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
class ExceptionHandlerLoggingTest {

    private final ExceptionHandler handler = new ExceptionHandler();

    @Test
    void logsUnexpectedErrorTypesAndSqlStateWithoutMessagesOrCauses(CapturedOutput output) {
        SQLException cause = new SQLException("marker-sql", "marker-state", new SQLException("marker-detail", "22001"));
        var response = handler.handleErrors(new IllegalStateException("marker-request", cause));
        var fatal = handler.handleErrors(new AssertionError("marker-fatal", cause));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody()).containsEntry("message", "An unknown error occurred.");
        assertThat(fatal).isEqualTo(response);
        assertThat(output.getAll()).doesNotContain("marker-", "Caused by:")
                .contains("IllegalStateException", "SQLSTATE", "22001", "AssertionError");
    }

    @Test
    void keepsDigitalExceptionMessageInResponseOnly(CapturedOutput output) {
        var response = handler.handleErrors(new DigitalException(HttpStatus.BAD_REQUEST, "marker-client"));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody()).containsEntry("message", "marker-client");
        assertThat(output.getAll()).doesNotContain("marker-client").contains("DigitalException", "400");
    }
}
