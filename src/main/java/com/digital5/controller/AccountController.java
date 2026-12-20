package com.digital5.controller;

import com.digital5.data.models.OneTimeKeyModel;
import com.digital5.data.models.ProtocolWire.AccountName;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.data.models.RegisterModel;
import com.digital5.service.AccountService;
import com.digital5.service.PushNotifications;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

@AllArgsConstructor
@RestController
@RequestMapping("/account")
public class AccountController {

    private AccountService accountService;
    private PushNotifications pushes;

    public record PushToken(@NotBlank @Size(max = 512) @Pattern(regexp = "[A-Za-z0-9_:\\-]+") String token) {}

    @PutMapping("/push-token")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void registerPushToken(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody PushToken body)
            throws DigitalException {
        pushes.register(account.getUuid(), body.token());
    }

    @PostMapping("/register")
    public ResponseEntity<String> requestAccess(@Valid @RequestBody RegisterModel registerModel) throws DigitalException {
        String uuid = accountService.registerNewUser(registerModel);
        return ResponseEntity.ok(uuid);
    }

    @GetMapping("/lookup")
    public ResponseEntity<AccountName> lookup(@AuthenticationPrincipal AccountEntity account,
                                               @RequestParam(name = "username", defaultValue = "") String username)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(accountService.lookupUsername(account.getUuid(), username));
    }

    @GetMapping("/status")
    public ResponseEntity<String> viewStatus() throws DigitalException {
        AccountEntity account = (AccountEntity) SecurityContextHolder.getContext().getAuthentication().getPrincipal();

        if (account != null) {
            return ResponseEntity.ok(String.valueOf(account.getStatus()));
        }else {
            throw new DigitalException(HttpStatus.UNAUTHORIZED, "Unauthorized");
        }
    }

    @PostMapping("/add_onetimes")
    public ResponseEntity<String> addOneTimes(@RequestBody OneTimeKeyModel oneTimeKeyModel) throws DigitalException {
        AccountEntity account = (AccountEntity) SecurityContextHolder.getContext().getAuthentication().getPrincipal();

        if (account != null) {
            String responseUUID = accountService.addNewOneTimeKeys(account, oneTimeKeyModel);
            return ResponseEntity.ok(responseUUID);
        }else {
            throw new DigitalException(HttpStatus.UNAUTHORIZED, "Unauthorized");
        }
    }
}
