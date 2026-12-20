package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.springframework.http.HttpStatus;

import java.util.Arrays;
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

    /** Caller holds the recipient account lock; only compare against that device's stored key. */
    static void requireRecipientIdentity(String expectedKey, String storedKey) throws DigitalException {
        byte[] expected = decode(expectedKey, 33, 5, "recipientIdentityKey");
        if (!Arrays.equals(expected, decode(storedKey, "recipient identity"))) {
            throw new DigitalException(HttpStatus.CONFLICT, ProtocolMessageService.IDENTITY_CHANGED,
                    "The recipient moved to a new phone. Start a new session.");
        }
    }

    static DigitalException invalid(String field) {
        return new DigitalException(HttpStatus.BAD_REQUEST, "Invalid " + field + ".");
    }
}
