package com.digital5.service;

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
import org.jspecify.annotations.NonNull;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import com.digital5.repository.OneTimeKeyRepository;
import lombok.AllArgsConstructor;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

@Service
@AllArgsConstructor
public class AccountService {

    private AccountRepository accountRepository;
    private OneTimeKeyRepository oneTimeKeyRepository;
    private PublicKeyService publicKeyService;
    private JWTService jwtService;
    private ProtocolKeyService protocolKeyService;

    @Transactional(rollbackFor = DigitalException.class)
    public String registerNewUser(@NonNull RegisterModel registerModel) throws DigitalException {

        if (!registerModel.getUsername().toLowerCase().matches("^[a-z0-9]{4,30}$")) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid Username, should be only alphanumeric between 4-30 characters.");
        }

        UUID uuid = UUID.randomUUID();
        try{
            AccountEntity user = new AccountEntity(
                uuid.toString(),
                registerModel.getUsername(),
                    AccountStatus.UNVERIFIED.toShort(),
                System.currentTimeMillis()
            );

            if (registerModel.getSignedPreKey() != null || registerModel.getKemPreKey() != null
                    || registerModel.getOneTimePreKeys() != null || registerModel.getOneTimeKemPreKeys() != null) {
                protocolKeyService.register(uuid.toString(), new KeyUpload(registerModel.getIdentityKey(),
                        registerModel.getSignedPreKey(), registerModel.getKemPreKey(),
                        registerModel.getOneTimePreKeys(), registerModel.getOneTimeKemPreKeys()));
            } else {
                publicKeyService.registerPublicKeys(registerModel, uuid.toString());
            }
            accountRepository.save(user);
            accountRepository.flush();
            return uuid.toString();
        }
        catch (DigitalException e) {
            throw e;
        }
        catch (DataIntegrityViolationException e) {
            throw new DigitalException(HttpStatus.CONFLICT, "Username or identity key already registered.");
        }
        catch (Exception e) { //catches db exceptions
            Logger.logError(e);
            throw new DigitalException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not register new account.");
        }
    }

    public AccountEntity authenticateUser(@NonNull String jwt) throws DigitalException {
        String uuid = jwtService.verifyJWT(jwt);
        return getUserFromUUID(uuid);
    }

    public AccountEntity getUserFromUUID(String uuid) {
        AccountEntity account =  accountRepository.findById(uuid).orElse(null);
        if (account == null) {
            Logger.log(LogLevel.WARN, "User with UUID: " + uuid + " was requested, but not found.");
        }
        return account;
    }

    @Transactional
    public String addNewOneTimeKeys(AccountEntity account, OneTimeKeyModel oneTimeKeyModel) throws DigitalException {
        if (publicKeyService.verifySignature(account.getUuid(), oneTimeKeyModel.getOneTimeKemKey(), oneTimeKeyModel.getOneTimeKemSignature())) {
            UUID uuid = UUID.randomUUID();
            OneTimesEntity oneTimes = new OneTimesEntity(
                uuid.toString(),
                account.getUuid(),
                oneTimeKeyModel.getOneTimeCurveKey(),
                oneTimeKeyModel.getOneTimeKemKey(),
                oneTimeKeyModel.getOneTimeKemSignature()
            );
            oneTimeKeyRepository.save(oneTimes);
            return uuid.toString();
        }else {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid signature for one time key.");
        }
    }
}
