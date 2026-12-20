package com.digital5.exception;

import lombok.Getter;
import org.springframework.http.HttpStatus;

public class DigitalException extends Exception {

    private final String message;
    @Getter
    private final HttpStatus statusCode;
    /** Optional machine-readable error code that clients can branch on; null for plain errors. */
    @Getter
    private final String code;

    public DigitalException(HttpStatus statusCode, String message) {
        this(statusCode, null, message);
    }

    public DigitalException(HttpStatus statusCode, String code, String message) {
        this.statusCode = statusCode;
        this.code = code;
        this.message = message;
    }

    @Override
    public String getMessage() {
        return message;
    }

}
