package com.digital5.service;

import com.digital5.crypto.exception.SignatureVerificationException;
import com.digital5.crypto.xeddsa.XEdDsaVerifier;
import com.digital5.data.models.ProtocolWire.*;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.AccountTransfer;
import com.digital5.entity.PublicKeysEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.AccountTransferRepository;
import com.digital5.repository.KeysRepository;
import com.digital5.repository.ProtocolEnvelopeRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import static com.digital5.data.models.ProtocolWire.MAX_HISTORY_BYTES;
import static com.digital5.service.ProtocolEncoding.decode;
import static com.digital5.service.ProtocolEncoding.invalid;

/**
 * Moves an account to a new phone in three steps:
 * <ol>
 *   <li>{@link #challenge}: the old phone (JWT) gets a one-time nonce. The account is locked from now on.</li>
 *   <li>The old phone signs the nonce together with the new phone's public identity key
 *       using its current identity key. This proves possession of the private key, which a replayed JWT
 *       cannot. Requires an empty message queue.</li>
 *   <li>The new phone uploads keys for exactly the approved identity key. The prekey
 *       signatures prove it holds the matching private key. Old keys are replaced and the lock ends.</li>
 * </ol>
 * History approvals additionally bind the encrypted archive and require its receipt before rotation.
 * An unfinished transfer expires after {@link #TTL_MS} and nothing changes.
 */
@Service
@RequiredArgsConstructor
@Transactional(rollbackFor = DigitalException.class)
public class AccountTransferService {
    static final long TTL_MS = 10 * 60 * 1000;
    static final String SIGNATURE_CONTEXT = "D5-ACCOUNT-TRANSFER-v1";
    public static final String PENDING_MESSAGES = "PENDING_MESSAGES";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final AccountRepository accounts;
    private final AccountTransferRepository transfers;
    private final TransferHistoryStore history;
    private final KeysRepository authKeys;
    private final ProtocolEnvelopeRepository envelopes;
    private final ProtocolKeyService protocolKeys;
    private final XEdDsaVerifier verifier;
    private final PhotoQueueService photos;
    private final AccountAccessPolicy access;
    private final DeliveryGrantService grants;

    /** The exact bytes the old phone signs for legacy pairing without history. */
    public static byte[] approvalPayload(String userId, String transferId, String nonce, String newIdentityKey) {
        return String.join("\n", SIGNATURE_CONTEXT, userId, transferId, nonce, newIdentityKey)
                .getBytes(StandardCharsets.UTF_8);
    }

    public TransferChallenge challenge(String userId) throws DigitalException {
        lock(userId);
        byte[] nonce = new byte[32];
        RANDOM.nextBytes(nonce);
        // Starting again replaces any earlier, unfinished transfer of this account.
        transfers.discard(userId);
        AccountTransfer transfer = new AccountTransfer();
        transfer.setUserId(userId);
        transfer.setTransferId(UUID.randomUUID().toString());
        transfer.setNonce(Base64.getEncoder().encodeToString(nonce));
        transfer.setExpiresAt(System.currentTimeMillis() + TTL_MS);
        transfers.save(transfer);
        return new TransferChallenge(transfer.getTransferId(), transfer.getNonce(), transfer.getExpiresAt());
    }

    public void approve(String userId, TransferApproval approval) throws DigitalException {
        approve(userId, approval, null, null);
    }

    public void approveHistory(String userId, HistoryApproval approval) throws DigitalException {
        byte[] ciphertext = decode(approval.ciphertext(), "ciphertext");
        if (ciphertext.length < 73 || ciphertext.length > MAX_HISTORY_BYTES) throw invalid("ciphertext");
        approve(userId, new TransferApproval(approval.transferId(), approval.newIdentityKey(), approval.signature()),
                approval.receiptHash(), ciphertext);
    }

    private void approve(String userId, TransferApproval approval, String receiptHash, byte[] ciphertext)
            throws DigitalException {
        lock(userId);
        AccountTransfer transfer = transfers.findOneByUserId(userId).orElseThrow(AccountTransferService::noTransfer);
        long now = System.currentTimeMillis();
        if (!transfer.isActive(now) || !transfer.getTransferId().equals(approval.transferId())) throw noTransfer();
        if (transfer.isApproved()) {
            throw new DigitalException(HttpStatus.CONFLICT, "Transfer already approved.");
        }
        byte[] newIdentity = decode(approval.newIdentityKey(), 33, 5, "newIdentityKey");
        PublicKeysEntity current = authKeys.findById(userId).orElseThrow(AccountTransferService::noTransfer);
        String newIdentityHex = HexFormat.of().formatHex(newIdentity, 1, 33);
        if (authKeys.existsByIdentityKeyIgnoreCase(newIdentityHex)) {
            throw new DigitalException(HttpStatus.CONFLICT, "Identity key already registered.");
        }
        transfers.discardExpiredClaim(approval.newIdentityKey(), now);
        if (transfers.existsByNewIdentityKey(approval.newIdentityKey())) {
            throw new DigitalException(HttpStatus.CONFLICT, "Identity key is already part of a transfer.");
        }
        if (envelopes.existsByRecipientUserId(userId) || photos.hasPendingIncoming(userId)) {
            throw new DigitalException(HttpStatus.CONFLICT, PENDING_MESSAGES,
                    "Fetch and acknowledge all pending messages and photos before approving the transfer.");
        }

        byte[] signature = decode(approval.signature(), 64, -1, "signature");
        byte[] payload = ciphertext == null
                ? approvalPayload(userId, transfer.getTransferId(), transfer.getNonce(), approval.newIdentityKey())
                : String.join("\n", "D5-ACCOUNT-TRANSFER-v2", userId, transfer.getTransferId(), transfer.getNonce(),
                        approval.newIdentityKey(), receiptHash, HexFormat.of().formatHex(sha256(ciphertext)))
                        .getBytes(StandardCharsets.UTF_8);
        try {
            if (!verifier.verify(HexFormat.of().parseHex(current.getIdentityKey()), payload, signature)) {
                throw invalid("transfer signature");
            }
        } catch (SignatureVerificationException e) {
            throw new DigitalException(HttpStatus.INTERNAL_SERVER_ERROR, "Signature verification unavailable.");
        }
        transfer.setNewIdentityKey(approval.newIdentityKey());
        if (ciphertext != null) history.save(transfer.getTransferId(), receiptHash, ciphertext);
    }

    private AccountTransfer approved(String userId, String identityKey) throws DigitalException {
        // Re-read under the lock: the transfer may have been cancelled or restarted meanwhile.
        return transfers.findOneByUserId(userId)
                .filter(t -> t.isActive(System.currentTimeMillis()) && identityKey.equals(t.getNewIdentityKey()))
                .orElseThrow(AccountTransferService::noTransfer);
    }

    public TransferHistory history(String identityKey) throws DigitalException {
        String userId = transfers.findUserIdForCompletion(identityKey).orElseThrow(AccountTransferService::noTransfer);
        AccountEntity account = accounts.lockByUuid(userId).filter(access::canUseApp)
                .orElseThrow(AccountTransferService::noTransfer);
        String transferId = approved(userId, identityKey).getTransferId();
        return new TransferHistory(userId, account.getUsername(), transferId,
                history.ciphertext(transferId).orElseThrow(AccountTransferService::noTransfer));
    }

    public TransferReceipt receipt(String transferId) throws DigitalException {
        return new TransferReceipt(history.receipt(transferId).orElseThrow(AccountTransferService::noTransfer));
    }

    public AccountName complete(KeyUpload upload) throws DigitalException {
        return complete(upload, null);
    }

    public AccountName completeHistory(HistoryCompletion completion) throws DigitalException {
        return complete(completion.upload(), completion);
    }

    private AccountName complete(KeyUpload upload, HistoryCompletion completion) throws DigitalException {
        String userId = transfers.findUserIdForCompletion(upload.identityKey())
                .orElseThrow(AccountTransferService::noTransfer);
        AccountEntity account = lock(userId);
        AccountTransfer transfer = approved(userId, upload.identityKey());
        String transferId = transfer.getTransferId();
        var expected = history.expectedHash(transferId);
        if (completion == null) {
            if (expected.isPresent()) throw noTransfer();
        } else {
            if (expected.isEmpty() || !transferId.equals(completion.transferId())) throw noTransfer();
            if (!MessageDigest.isEqual(HexFormat.of().parseHex(expected.get()),
                    sha256(HexFormat.of().parseHex(completion.receipt())))) throw invalid("transfer receipt");
        }

        // Fail closed even if an older writer queued something after approval.
        if (envelopes.existsByRecipientUserId(userId) || photos.hasPendingIncoming(userId)) {
            throw new DigitalException(HttpStatus.CONFLICT, PENDING_MESSAGES, "Pending messages and photos must be drained.");
        }
        protocolKeys.replaceIdentity(userId, upload);
        grants.identityReplaced(userId);
        photos.expireStagedFor(userId);
        account.advancePhotoGeneration();

        if (completion != null) history.saveReceipt(transferId, completion.receipt());
        transfers.delete(transfer);
        return new AccountName(userId, account.getUsername());
    }

    public void cancel(String userId) throws DigitalException {
        lock(userId);
        transfers.discard(userId);
    }

    private AccountEntity lock(String userId) throws DigitalException {
        var account = accounts.lockByUuid(userId).orElseThrow(AccountTransferService::noTransfer);
        access.requireUse(account);
        return account;
    }

    private static DigitalException noTransfer() {
        return new DigitalException(HttpStatus.NOT_FOUND, "No matching account transfer.");
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
