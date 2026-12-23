package com.digital5.controller;

import com.digital5.exception.DigitalException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;

import java.io.IOException;

final class BoundedBody {
    private BoundedBody() {}

    static byte[] read(HttpServletRequest request, int max) throws IOException, DigitalException {
        if (request.getContentLengthLong() > max) throw tooLarge();
        // Content-Length is optional. Probe one byte beyond the limit, never buffer the rest.
        byte[] body = request.getInputStream().readNBytes(max + 1);
        if (body.length > max) throw tooLarge();
        return body;
    }

    private static DigitalException tooLarge() {
        return new DigitalException(HttpStatus.PAYLOAD_TOO_LARGE, "Request body is too large.");
    }
}
