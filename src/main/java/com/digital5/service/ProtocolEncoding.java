package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.springframework.http.HttpStatus;

import java.util.Base64;

final class ProtocolEncoding {
    private ProtocolEncoding() {}

    static byte[] decode(String value, String field) throws DigitalException {
        if (value != null) {
            try {
                byte[] bytes = Base64.getDecoder().decode(value);
                if (Base64.getEncoder().encodeToString(bytes).equals(value)) {
                    return bytes;
                }
            } catch (IllegalArgumentException ignored) {
                // Report only the field name, never its contents.
            }
        }
        throw invalid(field);
    }

    static byte[] decode(String value, int length, int prefix, String field) throws DigitalException {
        byte[] bytes = decode(value, field);
        if (bytes.length != length || (prefix >= 0 && bytes[0] != prefix)) {
            throw invalid(field);
        }
        return bytes;
    }

    static DigitalException invalid(String field) {
        return new DigitalException(HttpStatus.BAD_REQUEST, "Invalid " + field + ".");
    }
}
