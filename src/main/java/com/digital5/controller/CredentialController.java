package com.digital5.controller;

import com.digital5.data.models.GroupWire.*;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.security.AnonymousRateLimiter;
import com.digital5.service.GroupCredentialService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/credentials")
@RequiredArgsConstructor
public class CredentialController {

    private final GroupCredentialService credentials;
    private final AnonymousRateLimiter rateLimiter;

    /** Unauthenticated: fetch server's KVAC issuer public parameters. */
    @GetMapping("/params")
    public ResponseEntity<ServerPublicParamsWire> publicParams() {
        return ResponseEntity.ok(credentials.publicParams());
    }

    /** Authenticated: issue a daily time-limited AuthCredential for the caller's UID. */
    @GetMapping("/auth")
    public ResponseEntity<AuthCredentialResponseWire> issueAuthCredential(
            @AuthenticationPrincipal AccountEntity account,
            @RequestParam(name = "day", required = false) Long day
    ) throws DigitalException {
        long targetDay = day == null ? credentials.currentEpochDay() : day;
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(credentials.issueAuthCredential(account.getUuid(), targetDay));
    }

    /** Authenticated: register caller's ProfileKeyCommitment. */
    @PutMapping("/profile-key-commitment")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void commitProfileKey(
            @AuthenticationPrincipal AccountEntity account,
            @Valid @RequestBody CommitProfileKeyRequest req
    ) throws DigitalException {
        credentials.commitProfileKey(account.getUuid(), req);
    }

    /** Unauthenticated: blind issuance of a ProfileKeyCredential for a target userId. */
    @PostMapping("/profile-key")
    public ResponseEntity<ProfileKeyResponseWire> issueProfileKeyCredential(
            HttpServletRequest httpReq,
            @Valid @RequestBody IssueProfileKeyCredentialRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(credentials.issueProfileKeyCredential(req));
    }
}
