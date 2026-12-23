package com.digital5.service;

import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class DatabaseClock {
    private final JdbcTemplate jdbc;
    private final boolean postgres;

    public DatabaseClock(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        String database = jdbc.execute((ConnectionCallback<String>)
                connection -> connection.getMetaData().getDatabaseProductName());
        postgres = "PostgreSQL".equals(database);
    }

    public long now() {
        // PostgreSQL CURRENT_TIMESTAMP predates any lock wait. H2 shares the JVM clock.
        return postgres ? jdbc.queryForObject("SELECT clock_timestamp()", (rs, n) -> rs.getTimestamp(1).getTime())
                : System.currentTimeMillis();
    }
}
