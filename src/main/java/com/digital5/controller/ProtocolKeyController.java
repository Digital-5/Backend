package com.digital5.controller;

import com.digital5.data.models.ProtocolWire.*;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.ProtocolKeyService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/keys")
@RequiredArgsConstructor
public class ProtocolKeyController {
    private final ProtocolKeyService keys;

    @PutMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void upload(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody KeyUpload upload)
            throws DigitalException {
        keys.upload(account.getUuid(), upload);
    }

    @PostMapping("/one-time")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void addOneTimes(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody OneTimeUpload upload)
            throws DigitalException {
        keys.addOneTimes(account.getUuid(), upload);
    }

    @GetMapping("/count")
    public ResponseEntity<Counts> count(@AuthenticationPrincipal AccountEntity account) throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(keys.count(account.getUuid()));
    }

    @GetMapping("/{userId}/{deviceId}/bundle")
    public ResponseEntity<Bundle> bundle(@AuthenticationPrincipal AccountEntity account, @PathVariable String userId,
                                         @PathVariable int deviceId) throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(keys.bundle(account.getUuid(), userId, deviceId));
    }
}
