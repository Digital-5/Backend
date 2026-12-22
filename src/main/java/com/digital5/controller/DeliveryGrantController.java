package com.digital5.controller;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.DeliveryGrantService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/delivery-grants")
@RequiredArgsConstructor
public class DeliveryGrantController {
    private final DeliveryGrantService grants;

    public record GrantStatus(boolean allowed) {}

    public record Settings(boolean protectedInbox) {}

    @GetMapping("/settings")
    public ResponseEntity<Settings> settings(@AuthenticationPrincipal AccountEntity recipient) throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new Settings(grants.protectedInbox(recipient)));
    }

    @PutMapping(value = "/settings", consumes = "application/json")
    public ResponseEntity<Settings> protect(@AuthenticationPrincipal AccountEntity recipient,
                                            @RequestBody tools.jackson.databind.JsonNode body) throws DigitalException {
        if (body.size() != 1 || !body.path("protectedInbox").isBoolean() || !body.path("protectedInbox").booleanValue()) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Expected protectedInbox: true.");
        }
        grants.protect(recipient);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new Settings(true));
    }

    @GetMapping("/{senderId}")
    public ResponseEntity<GrantStatus> get(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new GrantStatus(grants.allowed(recipient, senderId)));
    }

    @PutMapping("/{senderId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void grant(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId) throws DigitalException {
        grants.grant(recipient, senderId);
    }

    @DeleteMapping("/{senderId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId) throws DigitalException {
        grants.revoke(recipient, senderId);
    }
}
