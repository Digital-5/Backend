package com.digital5.service;

import com.digital5.data.models.ProtocolWire.AccountName;
import com.digital5.data.AccountStatus;
import com.digital5.data.models.OneTimeKeyModel;
import com.digital5.data.models.ProtocolWire.KeyUpload;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.OneTimesEntity;
import com.digital5.exception.DigitalException;
import com.digital5.logger.LogLevel;
import com.digital5.logger.Logger;
import com.digital5.data.models.RegisterModel;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import org.jspecify.annotations.NonNull;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import com.digital5.repository.OneTimeKeyRepository;
import lombok.AllArgsConstructor;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;
import java.util.Locale;

@Service
@AllArgsConstructor
public class AccountService {

    private AccountRepository accountRepository;
    private OneTimeKeyRepository oneTimeKeyRepository;
    private PublicKeyService publicKeyService;
    private JWTService jwtService;
    private ProtocolKeyService protocolKeyService;
    private ProtocolDeviceRepository devices;
    private BootstrapService bootstrap;
    private MemberInvitations invitations;
    private RegistrationReceipts receipts;
    private AccountAccessPolicy access;

    private static String normalizeUsername(String username) throws DigitalException {
        String normalized = username.trim().toLowerCase(Locale.ROOT);
        if (!normalized.matches("[a-z0-9]{4,30}")) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Use 4-30 letters or numbers for a username.");
        }
        return normalized;
    }

    @Transactional(readOnly = true)
    public AccountName lookupUsername(String requesterId, String username) throws DigitalException {
        access.requireUse(accountRepository.findById(requesterId).orElseThrow(AccountAccessPolicy::denied));
        var matches = accountRepository.findAllByUsernameIgnoreCase(normalizeUsername(username))
                .stream().filter(access::canUseApp).toList();
        if (matches.size() > 1) {
            throw new DigitalException(HttpStatus.CONFLICT, "This username matches multiple legacy accounts.");
        }
        if (matches.isEmpty() || !devices.existsById(matches.getFirst().getUuid())) {
            throw new DigitalException(HttpStatus.NOT_FOUND, "No messaging account has that username.");
        }
        AccountEntity account = matches.getFirst();
        if (requesterId.equals(account.getUuid())) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "You cannot start a chat with yourself.");
        }
        return new AccountName(account.getUuid(), account.getUsername());
    }

    @Transactional(rollbackFor = DigitalException.class)
    public String registerNewUser(@NonNull RegisterModel registerModel) throws DigitalException {
        String codeDigest = InviteSecrets.codeDigest(registerModel.getInviteCode());
        String username = normalizeUsername(registerModel.getUsername());
        String uuid = UUID.randomUUID().toString();
        var previous = receipts.reserve(registerModel, username, uuid);
        if (previous.isPresent()) return previous.get();

        if (!bootstrap.redeem(codeDigest)) invitations.redeem(codeDigest);
        if (!accountRepository.findAllByUsernameIgnoreCase(username).isEmpty()) {
            throw new DigitalException(HttpStatus.CONFLICT, "Username already registered.");
        }

        try {
            if (registerModel.getSignedPreKey() != null || registerModel.getKemPreKey() != null
                    || registerModel.getOneTimePreKeys() != null || registerModel.getOneTimeKemPreKeys() != null) {
                protocolKeyService.register(uuid, new KeyUpload(registerModel.getIdentityKey(),
                        registerModel.getSignedPreKey(), registerModel.getKemPreKey(),
                        registerModel.getOneTimePreKeys(), registerModel.getOneTimeKemPreKeys()));
            } else {
                publicKeyService.registerPublicKeys(registerModel, uuid);
            }
            accountRepository.saveAndFlush(new AccountEntity(uuid, username, AccountStatus.VERIFIED.toShort(),
                    System.currentTimeMillis()));
            return uuid;
        } catch (DataIntegrityViolationException e) {
            throw new DigitalException(HttpStatus.CONFLICT, "Username or identity key already registered.");
        }
    }

    @Transactional(rollbackFor = DigitalException.class)
    public void claimInvite(String userId, String code) throws DigitalException {
        var account = accountRepository.lockByUuid(userId).orElseThrow(AccountAccessPolicy::denied);
        if (!access.describe(account).canClaimInvite()) throw AccountAccessPolicy.denied();
        invitations.redeem(InviteSecrets.codeDigest(code));
        account.setStatus(AccountStatus.VERIFIED.toShort());
        account.setLegacyPending(false);
    }

    public AccountEntity authenticateUser(@NonNull String jwt) throws DigitalException {
        return jwtService.verifyAccount(jwt);
    }

    public AccountEntity getUserFromUUID(String uuid) {
        AccountEntity account =  accountRepository.findById(uuid).orElse(null);
        if (account == null) {
            Logger.log(LogLevel.WARN, "Requested account not found.");
        }
        return account;
    }

    @Transactional
    public String addNewOneTimeKeys(AccountEntity account, OneTimeKeyModel oneTimeKeyModel) throws DigitalException {
        access.requireUse(accountRepository.lockByUuid(account.getUuid()).orElseThrow(AccountAccessPolicy::denied));
        publicKeyService.validateOneTimeKeys(account.getUuid(), oneTimeKeyModel);

        String uuid = UUID.randomUUID().toString();
        OneTimesEntity oneTimes = new OneTimesEntity(
                uuid,
                account.getUuid(),
                oneTimeKeyModel.getOneTimeCurveKey(),
                oneTimeKeyModel.getOneTimeKemKey(),
                oneTimeKeyModel.getOneTimeKemSignature()
        );
        oneTimeKeyRepository.save(oneTimes);
        return uuid;
    }
}
