package com.digital5.security;

import com.digital5.exception.DigitalException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Fixed-window per-client rate limiter for unauthenticated anonymous credential
 * and private group endpoints (without logging client IPs or payloads).
 */
@Component
public class AnonymousRateLimiter {

    private static final long WINDOW_MS = 60_000L;
    private static final int MAX_REQUESTS_PER_WINDOW = 120;

    private static final class Bucket {
        long window;
        int count;
    }

    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<>();

    public void check(HttpServletRequest request) throws DigitalException {
        String key = request.getRemoteAddr() == null ? "unknown" : request.getRemoteAddr();
        long nowWindow = System.currentTimeMillis() / WINDOW_MS;
        Bucket bucket = buckets.computeIfAbsent(key, k -> new Bucket());
        synchronized (bucket) {
            if (bucket.window != nowWindow) {
                bucket.window = nowWindow;
                bucket.count = 0;
            }
            if (bucket.count >= MAX_REQUESTS_PER_WINDOW) {
                throw new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "Rate limit exceeded.");
            }
            bucket.count++;
        }
        if (buckets.size() > 10_000) {
            buckets.entrySet().removeIf(e -> e.getValue().window < nowWindow - 1);
        }
    }
}
