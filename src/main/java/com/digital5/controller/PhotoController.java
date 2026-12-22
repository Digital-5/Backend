package com.digital5.controller;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.PhotoQueueService;
import com.digital5.service.PhotoQueueService.Status;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.UUID;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/photos")
@RequiredArgsConstructor
public class PhotoController {
    private static final int MAX_CIPHERTEXT = 2 * 1024 * 1024;
    private static final int MAX_RECEIPT_JSON = 4096;
    private static final Pattern HEX_32_BYTES = Pattern.compile("[0-9a-f]{64}");

    private final PhotoQueueService photos;
    private final ObjectMapper json;

    @PutMapping("/capability")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void enable(@AuthenticationPrincipal AccountEntity account) throws DigitalException {
        // Any body is ignored: this takes no input and only ever enables the caller's own device.
        // Android's expo/fetch sends a body-less PUT as a single 0x00 byte, which used to be
        // rejected here, so no device could ever enable photos.
        photos.enable(account);
    }

    @PutMapping(value = "/{id}", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public Status upload(@AuthenticationPrincipal AccountEntity account, @PathVariable String id,
                         @RequestParam String recipient, @RequestHeader("X-Receipt-Hash") String hash,
                         @RequestHeader("X-Recipient-Identity-Key") String recipientIdentityKey,
                         @RequestHeader(name = "X-Photo-Staged", required = false) String staged,
                         HttpServletRequest request) throws IOException, DigitalException {
        if (request.getContentType() == null) {
            throw new DigitalException(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Expected application/octet-stream.");
        }
        UUID transfer = uuid(id);
        String recipientId = uuid(recipient).toString();
        if (!HEX_32_BYTES.matcher(hash).matches()) throw badRequest("Invalid receipt hash.");
        if (staged != null && !"true".equals(staged)) throw badRequest("Invalid photo staging header.");
        byte[] ciphertext = readBounded(request, MAX_CIPHERTEXT);
        if (ciphertext.length == 0) throw badRequest("Expected photo ciphertext.");
        return photos.upload(account, recipientId, recipientIdentityKey, transfer, ciphertext, hash, staged != null);
    }

    @GetMapping(value = "/{id}", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public ResponseEntity<byte[]> download(@AuthenticationPrincipal AccountEntity account, @PathVariable String id)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(photos.download(account, uuid(id)));
    }

    @GetMapping(value = "/{id}/status", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Status> status(@AuthenticationPrincipal AccountEntity account, @PathVariable String id)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(photos.status(account, uuid(id)));
    }

    @PutMapping(value = "/{id}/receipt", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void acknowledge(@AuthenticationPrincipal AccountEntity account, @PathVariable String id,
                            HttpServletRequest request) throws IOException, DigitalException {
        UUID transfer = uuid(id);
        byte[] body = readBounded(request, MAX_RECEIPT_JSON);
        JsonNode object;
        try {
            object = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                    DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY).readTree(body);
        } catch (JacksonException e) {
            throw badRequest("Invalid receipt JSON.");
        }
        if (object == null || object.size() != 1 || !object.path("receipt").isString()) {
            throw badRequest("Expected a receipt string.");
        }
        String receipt = object.get("receipt").asString();
        if (!HEX_32_BYTES.matcher(receipt).matches()) throw badRequest("Invalid receipt proof.");
        photos.acknowledge(account, transfer, receipt);
    }

    private static byte[] readBounded(HttpServletRequest request, int max) throws IOException, DigitalException {
        if (request.getContentLengthLong() > max) throw tooLarge();
        // Content-Length is optional. Probe one byte beyond the limit, never buffer the rest.
        byte[] body = request.getInputStream().readNBytes(max + 1);
        if (body.length > max) throw tooLarge();
        return body;
    }

    static UUID uuid(String value) throws DigitalException {
        try {
            UUID parsed = UUID.fromString(value);
            if (parsed.toString().equalsIgnoreCase(value)) return parsed; // Reject shortened UUID forms.
        } catch (IllegalArgumentException ignored) {
            // Do not echo client input.
        }
        throw badRequest("Invalid UUID.");
    }

    private static DigitalException badRequest(String message) {
        return new DigitalException(HttpStatus.BAD_REQUEST, message);
    }

    private static DigitalException tooLarge() {
        return new DigitalException(HttpStatus.PAYLOAD_TOO_LARGE, "Request body is too large.");
    }
}
