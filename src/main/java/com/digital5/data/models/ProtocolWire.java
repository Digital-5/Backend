package com.digital5.data.models;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;

import java.util.List;

public final class ProtocolWire {
    public static final long MAX_KEY_ID = 0xffff_ffffL;
    public static final int MAX_CONTENT = 256 * 1024;
    public static final int MAX_HISTORY_BYTES = 8 * 1024 * 1024 + 72;
    public static final int MAX_HISTORY_BASE64 = ((MAX_HISTORY_BYTES + 2) / 3) * 4;
    public static final int DEVICE_ID = 1;

    private ProtocolWire() {}

    public record EcPreKey(@NotNull @PositiveOrZero @Max(MAX_KEY_ID) Long id,
                           @NotBlank @Size(max = 44) String publicKey) {}

    public record SignedEcPreKey(@NotNull @PositiveOrZero @Max(MAX_KEY_ID) Long id,
                                 @NotBlank @Size(max = 44) String publicKey,
                                 @NotBlank @Size(max = 88) String signature) {}

    public record SignedKemPreKey(@NotNull @PositiveOrZero @Max(MAX_KEY_ID) Long id,
                                  @NotBlank @Size(max = 2092) String publicKey,
                                  @NotBlank @Size(max = 88) String signature) {}

    public record KemPreKey(@NotNull @PositiveOrZero @Max(MAX_KEY_ID) Long id,
                            @NotBlank @Size(max = 2092) String publicKey,
                            @NotBlank @Size(max = 88) String signature,
                            @NotNull Boolean lastResort) {}

    public record KeyUpload(@NotBlank @Size(max = 44) String identityKey,
                            @NotNull @Valid SignedEcPreKey signedPreKey,
                            @NotNull @Valid KemPreKey kemPreKey,
                            @Size(max = 100) List<@NotNull @Valid EcPreKey> oneTimePreKeys,
                            @Size(max = 100) List<@NotNull @Valid SignedKemPreKey> oneTimeKemPreKeys) {}

    public record OneTimeUpload(@Size(max = 100) List<@NotNull @Valid EcPreKey> oneTimePreKeys,
                                @Size(max = 100) List<@NotNull @Valid SignedKemPreKey> oneTimeKemPreKeys) {}

    public record SenderIdentity(String identityKey) {}
    public record Counts(long oneTimePreKeys, long oneTimeKemPreKeys) {}
    public record Bundle(String identityKey, SignedEcPreKey signedPreKey, KemPreKey kemPreKey,
                         EcPreKey oneTimePreKey) {}

    public enum MessageType { INITIAL, RATCHET }

    public record MessageCapabilities(boolean idempotentText, long retryWindowSeconds) {}

    public record SendEnvelope(@NotBlank @Size(max = 36) String recipientUserId,
                               @NotNull @Min(DEVICE_ID) @Max(DEVICE_ID) Integer recipientDeviceId,
                               @NotNull MessageType type,
                               @NotBlank @Size(max = MAX_CONTENT) String content,
                               // The identity key the sender encrypted for; a mismatch means the
                               // recipient moved to a new phone and the sender needs a new session.
                               @NotBlank @Size(max = 44) String recipientIdentityKey) {}

    public record TransferChallenge(String transferId, String nonce, long expiresAt) {}

    public record TransferApproval(@NotBlank @Size(max = 36) String transferId,
                                   @NotBlank @Size(max = 44) String newIdentityKey,
                                   @NotBlank @Size(max = 88) String signature) {}

    public record HistoryApproval(@NotBlank @Size(max = 36) String transferId,
                                  @NotBlank @Size(max = 44) String newIdentityKey,
                                  @NotBlank @Size(max = 88) String signature,
                                  @NotNull @Size(max = MAX_HISTORY_BASE64) String ciphertext,
                                  @NotNull @Pattern(regexp = "[0-9a-f]{64}") String receiptHash) {
        @Override public String toString() { return "HistoryApproval[redacted]"; }
    }

    public record HistoryRequest(@NotBlank @Size(max = 44) String identityKey) {
        @Override public String toString() { return "HistoryRequest[redacted]"; }
    }

    public record TransferHistory(String userId, String username, String transferId, byte[] ciphertext) {}

    public record HistoryCompletion(@NotNull @Valid KeyUpload upload,
                                    @NotNull @Pattern(regexp = "[0-9a-f]{64}") String receipt,
                                    @NotBlank @Size(max = 36) String transferId) {
        @Override public String toString() { return "HistoryCompletion[redacted]"; }
    }

    public record ReceiptRequest(@NotBlank @Size(max = 36) String transferId) {}

    public record TransferReceipt(String receipt) {
        @Override public String toString() { return "TransferReceipt[redacted]"; }
    }

    public record AccountName(String userId, String username) {}

    public record Envelope(long id, String senderUserId, int senderDeviceId, String recipientUserId,
                           int recipientDeviceId, MessageType type, String content, String senderUsername) {}
}
