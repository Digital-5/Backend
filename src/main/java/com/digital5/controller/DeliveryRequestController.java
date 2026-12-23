package com.digital5.controller;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.DeliveryGrantService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/delivery-requests")
@RequiredArgsConstructor
public class DeliveryRequestController {
    private final DeliveryGrantService grants;

    @GetMapping
    public ResponseEntity<List<DeliveryGrantService.Incoming>> incoming(@AuthenticationPrincipal AccountEntity recipient)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(grants.incoming(recipient));
    }

    @GetMapping("/blocked")
    public ResponseEntity<List<DeliveryGrantService.Blocked>> blocked(@AuthenticationPrincipal AccountEntity recipient)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(grants.blocked(recipient));
    }

    @PostMapping("/{recipientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void request(@AuthenticationPrincipal AccountEntity sender, @PathVariable String recipientId,
                        HttpServletRequest request) throws IOException, DigitalException {
        // Also reject chunked bodies; never deserialize or persist any sender-supplied content.
        if (request.getQueryString() != null || request.getInputStream().read() != -1) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Expected an empty contact request.");
        }
        grants.request(sender, recipientId);
    }

    @PutMapping("/{senderId}/accept/{requestId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void accept(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId,
                       @PathVariable String requestId) throws DigitalException {
        grants.accept(recipient, senderId, requestId);
    }

    @DeleteMapping("/{senderId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void decline(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId) throws DigitalException {
        grants.decline(recipient, senderId);
    }

    @PutMapping("/{senderId}/block")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void block(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId) throws DigitalException {
        grants.block(recipient, senderId);
    }

    @DeleteMapping("/{senderId}/block")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unblock(@AuthenticationPrincipal AccountEntity recipient, @PathVariable String senderId) throws DigitalException {
        grants.unblock(recipient, senderId);
    }
}
