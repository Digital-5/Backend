package com.digital5.security;

import com.digital5.data.ErrorResponse;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.logger.Logger;
import com.digital5.service.AccountAccessPolicy;
import com.digital5.service.JWTService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;

/**
 * Extracts and verifies XEdDSA-signed JWTs from the Authorization header.
 * Sets the authenticated AccountEntity in the SecurityContext on success.
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String AUTH_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";

    private final JWTService jwtService;
    private final AccountAccessPolicy access;

    public JwtAuthenticationFilter(JWTService jwtService, AccountAccessPolicy access) {
        this.jwtService = jwtService;
        this.access = access;
    }

    private static boolean isAccessRequest(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return switch (request.getMethod()) {
            case "GET" -> path.equals("/account/status") || path.equals("/account/access");
            case "POST" -> path.equals("/account/claim-invite");
            default -> false;
        };
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String authHeader = request.getHeader(AUTH_HEADER);

        // Enforce unauthenticated channel isolation on anonymous credential & group routes:
        // reject accidental Authorization headers without parsing or logging them.
        if (isAnonymousOnlyRoute(request)) {
            if (authHeader != null && !authHeader.isBlank()) {
                response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"Authorization header is forbidden on anonymous endpoints\"}");
                return;
            }
            filterChain.doFilter(request, response);
            return;
        }

        if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
            String token = authHeader.substring(BEARER_PREFIX.length()).trim();

            AccountEntity account;
            try {
                account = jwtService.verifyAccount(token);
                if (account != null && !isAccessRequest(request)) {
                    access.requireUse(account);
                }
            } catch (DigitalException e) {
                Logger.logBackendException(e);
                ErrorResponse errorResponse = new ErrorResponse(e.getStatusCode(), e.getCode(), e.getMessage());
                response.setStatus(e.getStatusCode().value());
                response.setContentType("application/json");
                response.getWriter().write(errorResponse.toJsonString());
                return;
            }

            if (account == null) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"Authentication failed\"}");
                return;
            }

            AccountAuthentication authentication = new AccountAuthentication(account, Collections.emptyList());
            SecurityContextHolder.getContext().setAuthentication(authentication);
        }

        filterChain.doFilter(request, response);
    }

    private static boolean isAnonymousOnlyRoute(HttpServletRequest request) {
        String path = request.getServletPath();
        if (path == null) {
            return false;
        }
        if (path.equals("/groups") || path.startsWith("/groups/")) {
            return true;
        }
        return "POST".equalsIgnoreCase(request.getMethod()) && path.equals("/credentials/profile-key");
    }
}

