package com.digital5.controller;

import com.digital5.data.models.SendMessageModel;
import com.digital5.data.models.ProtocolWire.Envelope;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.ProtocolMessageService;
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

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Envelope sendEnvelope(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody SendEnvelope envelope)
            throws DigitalException {
        return messages.send(account.getUuid(), envelope);
    }

    @GetMapping
    public ResponseEntity<List<Envelope>> pending(@AuthenticationPrincipal AccountEntity account) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(messages.pending(account.getUuid()));
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void acknowledge(@AuthenticationPrincipal AccountEntity account, @PathVariable long id)
            throws DigitalException {
        messages.acknowledge(account.getUuid(), id);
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
