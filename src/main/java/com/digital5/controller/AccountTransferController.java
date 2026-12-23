package com.digital5.controller;

import com.digital5.data.models.ProtocolWire.*;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.AccountTransferService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.Validator;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;

import static com.digital5.data.models.ProtocolWire.MAX_HISTORY_BASE64;
import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

/** Moving an account to a new phone. See {@link AccountTransferService} for the protocol. */
@RestController
@RequestMapping("/account/transfer")
@RequiredArgsConstructor
public class AccountTransferController {
    private final AccountTransferService transfers;
    private final ObjectMapper json;
    private final Validator validator;

    /** Old phone, JWT: starts a transfer and locks the account. */
    @PostMapping("/challenge")
    public ResponseEntity<TransferChallenge> challenge(@AuthenticationPrincipal AccountEntity account)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(transfers.challenge(account.getUuid()));
    }

    /** Old phone, JWT: approves the new phone's identity key with a signature from the current one. */
    @PostMapping("/approve")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void approve(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody TransferApproval approval)
            throws DigitalException {
        transfers.approve(account.getUuid(), approval);
    }

    @PostMapping(value = "/approve-history", consumes = APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void approveHistory(@AuthenticationPrincipal AccountEntity account, HttpServletRequest request)
            throws IOException, DigitalException {
        transfers.approveHistory(account.getUuid(), body(request, MAX_HISTORY_BASE64 + 4096, HistoryApproval.class));
    }

    @PostMapping(value = "/history", consumes = APPLICATION_JSON_VALUE)
    public ResponseEntity<TransferHistory> history(HttpServletRequest request) throws IOException, DigitalException {
        var lookup = body(request, 4096, HistoryRequest.class);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(transfers.history(lookup.identityKey()));
    }

    @PostMapping(value = "/receipt", consumes = APPLICATION_JSON_VALUE)
    public ResponseEntity<TransferReceipt> receipt(HttpServletRequest request) throws IOException, DigitalException {
        var lookup = body(request, 4096, ReceiptRequest.class);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(transfers.receipt(lookup.transferId()));
    }

    @PostMapping(value = "/complete-history", consumes = APPLICATION_JSON_VALUE)
    public ResponseEntity<AccountName> completeHistory(HttpServletRequest request) throws IOException, DigitalException {
        var completion = body(request, 512 * 1024, HistoryCompletion.class);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(transfers.completeHistory(completion));
    }

    private <T> T body(HttpServletRequest request, int max, Class<T> type) throws IOException, DigitalException {
        byte[] bytes = BoundedBody.read(request, max);
        try {
            T value = json.readerFor(type).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).readValue(bytes);
            if (value != null && validator.validate(value).isEmpty()) return value;
        } catch (JacksonException ignored) {
            // Never include the request, receipt or Jackson's input excerpt in the error.
        }
        throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid account transfer request.");
    }

    /** New phone, no JWT yet: uploads keys for the approved identity key and takes over the account. */
    @PostMapping("/complete")
    public ResponseEntity<AccountName> complete(@Valid @RequestBody KeyUpload upload) throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(transfers.complete(upload));
    }

    /** Old phone, JWT: aborts the transfer and unlocks the account. */
    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void cancel(@AuthenticationPrincipal AccountEntity account) throws DigitalException {
        transfers.cancel(account.getUuid());
    }
}
