package com.digital5.controller;

import com.digital5.data.models.SendMessageModel;
import com.digital5.data.models.ProtocolWire.Envelope;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.data.models.ProtocolWire.SenderIdentity;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.ProtocolMessageService;
import com.digital5.service.TextRetry;
import com.digital5.data.models.ProtocolWire.MessageCapabilities;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RequiredArgsConstructor
@RestController
@RequestMapping("/messages")
public class MessageController {

    private final ProtocolMessageService messages;

    @GetMapping("/capabilities")
    public ResponseEntity<MessageCapabilities> capabilities() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new MessageCapabilities(true, TextRetry.WINDOW.toSeconds()));
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Envelope sendEnvelope(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody SendEnvelope envelope,
                                 @RequestHeader(name = "Idempotency-Key", required = false) String key,
                                 @RequestHeader(name = "X-Message-Created-At", required = false) String createdAt,
                                 @RequestHeader(name = "X-Photo-Transfer-Id", required = false) String photoTransfer)
            throws DigitalException {
        return messages.send(account, envelope, TextRetry.parse(key, createdAt),
                photoTransfer == null ? null : PhotoController.uuid(photoTransfer));
    }

    @GetMapping
    public ResponseEntity<List<Envelope>> pending(@AuthenticationPrincipal AccountEntity account) throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(messages.pending(account));
    }

    @GetMapping("/{id}/sender-identity")
    public ResponseEntity<SenderIdentity> senderIdentity(@AuthenticationPrincipal AccountEntity recipient, @PathVariable long id)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(messages.senderIdentity(recipient, id));
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void acknowledge(@AuthenticationPrincipal AccountEntity account, @PathVariable long id)
            throws DigitalException {
        messages.acknowledge(account, id);
    }

    @PostMapping("/send")
    public ResponseEntity<String> sendMessage(@RequestBody SendMessageModel sendMessageModel) throws DigitalException {
        throw new DigitalException(HttpStatus.NOT_IMPLEMENTED, "Not implemented yet.");
    }

    @PostMapping("/get")
    public void getMessages() throws DigitalException {
        throw new DigitalException(HttpStatus.NOT_IMPLEMENTED, "Not implemented yet.");
    }
}
