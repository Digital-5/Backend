package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.springframework.http.HttpStatus;

import java.time.Duration;
import java.util.UUID;
import java.util.regex.Pattern;

/** Both headers are absent (legacy POST), or together identify one immutable send. */
public record TextRetry(UUID key, long createdAt) {
    public static final Duration WINDOW = Duration.ofDays(1);
    private static final long FUTURE_SKEW_MS = Duration.ofSeconds(60).toMillis();
    private static final Pattern MILLIS = Pattern.compile("0|[1-9][0-9]{0,18}");

    public static TextRetry parse(String key, String timestamp) throws DigitalException {
        if (key == null && timestamp == null) return null;
        if (key != null && key.length() == 36 && timestamp != null && MILLIS.matcher(timestamp).matches()) {
            try {
                UUID uuid = UUID.fromString(key);
                if (uuid.version() == 4 && uuid.variant() == 2 && uuid.toString().equals(key)) {
                    return new TextRetry(uuid, Long.parseLong(timestamp));
                }
            } catch (IllegalArgumentException ignored) {
                // Reject malformed values without logging or echoing them.
            }
        }
        throw ProtocolEncoding.invalid("retry headers");
    }

    void requireOpen(long now) throws DigitalException {
        if (createdAt > now + FUTURE_SKEW_MS) throw ProtocolEncoding.invalid("message creation time");
        if (createdAt <= now - WINDOW.toMillis()) throw expired();
    }

    static DigitalException expired() {
        return new DigitalException(HttpStatus.GONE, "RETRY_WINDOW_EXPIRED", "The retry window has expired.");
    }
}
