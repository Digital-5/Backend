package com.digital5.controller;

import com.digital5.data.models.ProtocolWire.AccountName;
import com.digital5.data.models.ProtocolWire.KeyUpload;
import com.digital5.data.models.ProtocolWire.TransferApproval;
import com.digital5.data.models.ProtocolWire.TransferChallenge;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.service.AccountTransferService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

/** Moving an account to a new phone. See {@link AccountTransferService} for the protocol. */
@RestController
@RequestMapping("/account/transfer")
@RequiredArgsConstructor
public class AccountTransferController {
    private final AccountTransferService transfers;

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
