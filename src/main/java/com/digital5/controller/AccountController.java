package com.digital5.controller;

import com.digital5.data.models.AdmissionWire.Access;
import com.digital5.data.models.AdmissionWire.Claim;
import com.digital5.data.models.AdmissionWire.Invite;
import com.digital5.data.models.AdmissionWire.Revoke;
import com.digital5.data.models.OneTimeKeyModel;
import com.digital5.data.models.ProtocolWire.AccountName;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.data.models.RegisterModel;
import com.digital5.service.AccountAccessPolicy;
import com.digital5.service.AccountService;
import com.digital5.service.MemberInvitations;
import com.digital5.service.PushNotifications;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@AllArgsConstructor
@RestController
@RequestMapping("/account")
public class AccountController {

    private AccountService accountService;
    private AccountAccessPolicy access;
    private MemberInvitations invitations;
    private PushNotifications pushes;

    public record PushToken(@NotBlank @Size(max = 512) @Pattern(regexp = "[A-Za-z0-9_:\\-]+") String token) {}

    @PutMapping("/push-token")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void registerPushToken(@AuthenticationPrincipal AccountEntity account, @Valid @RequestBody PushToken body)
            throws DigitalException {
        pushes.register(account.getUuid(), body.token());
    }

    @PostMapping("/register")
    public ResponseEntity<String> requestAccess(@Valid @RequestBody RegisterModel registerModel,
                                                HttpServletRequest request) throws DigitalException {
        invitations.limitRedemption(request.getRemoteAddr());
        String uuid = accountService.registerNewUser(registerModel);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(uuid);
    }

    @PostMapping("/invites")
    public ResponseEntity<Invite> invite(@AuthenticationPrincipal AccountEntity account) throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(invitations.issue(account.getUuid()));
    }

    @PostMapping("/invites/revoke")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal AccountEntity account, @RequestBody Revoke body) throws DigitalException {
        invitations.revoke(account.getUuid(), body.revocationSecret());
    }

    @PostMapping("/claim-invite")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void claim(@AuthenticationPrincipal AccountEntity account, @RequestBody Claim body,
                      HttpServletRequest request) throws DigitalException {
        invitations.limitRedemption(request.getRemoteAddr());
        accountService.claimInvite(account.getUuid(), body.inviteCode());
    }

    @GetMapping("/lookup")
    public ResponseEntity<AccountName> lookup(@AuthenticationPrincipal AccountEntity account,
                                               @RequestParam(name = "username", defaultValue = "") String username)
            throws DigitalException {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(accountService.lookupUsername(account.getUuid(), username));
    }

    @GetMapping("/status")
    public ResponseEntity<String> viewStatus(@AuthenticationPrincipal AccountEntity account) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(Short.toString(access.describe(account).status()));
    }

    @GetMapping("/access")
    public ResponseEntity<Access> access(@AuthenticationPrincipal AccountEntity account) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(access.describe(account));
    }

    @PostMapping("/add_onetimes")
    public ResponseEntity<String> addOneTimes(@AuthenticationPrincipal AccountEntity account,
                                              @RequestBody OneTimeKeyModel oneTimeKeyModel) throws DigitalException {
        return ResponseEntity.ok(accountService.addNewOneTimeKeys(account, oneTimeKeyModel));
    }
}
