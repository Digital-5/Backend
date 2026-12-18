package com.digital5.logger;

import com.digital5.exception.DigitalException;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;

import java.sql.SQLException;

public class Logger {

    private static final org.slf4j.Logger log = LoggerFactory.getLogger("Digital5");

    public static void log(String logging) {
        log.info(logging);
    }

    public static void log(LogLevel loglevel, String logging) {
        switch (loglevel) {
            case DEBUG -> log.debug(logging);
            case INFO -> log.info(logging);
            case WARN -> log.warn(logging);
            case ERROR -> log.error(logging);
        }
    }

    public static void logError(Exception error) {
        String type = error.getClass().getName();
        String sqlState = findSqlState(error);
        if (sqlState == null) {
            log.error("Error occurred: {}", type);
        } else {
            log.error("Error occurred: {}; SQLSTATE: {}", type, sqlState);
        }
    }

    public static void logBackendException(DigitalException error) {
        HttpStatus code = error.getStatusCode();
        String type = error.getClass().getName();
        if (code == HttpStatus.INTERNAL_SERVER_ERROR) {
            log.error("Error occurred: {}; Status code: {}", type, code);
        } else {
            log.warn("Error occurred: {}; Status code: {}", type, code);
        }
    }

    private static String findSqlState(Throwable cause) {
        // Bound the search in case of cyclic causes.
        for (int depth = 0; cause != null && depth < 10; depth++) {
            if (cause instanceof SQLException sql) {
                String state = sql.getSQLState();
                if (state != null && state.matches("[A-Z0-9]{5}")) {
                    return state;
                }
            }
            cause = cause.getCause();
        }
        return null;
    }

}