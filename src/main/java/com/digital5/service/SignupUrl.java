package com.digital5.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URISyntaxException;

@Component
public record SignupUrl(@Value("${D5_APP_SIGNUP_URL}") String value) {
    public SignupUrl {
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Invalid D5_APP_SIGNUP_URL.");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getPort() > 65535
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("D5_APP_SIGNUP_URL must be an HTTPS URL without credentials, query or fragment.");
        }
    }
}
