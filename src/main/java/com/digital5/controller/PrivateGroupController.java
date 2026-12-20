package com.digital5.controller;

import com.digital5.data.models.GroupWire.*;
import com.digital5.exception.DigitalException;
import com.digital5.security.AnonymousRateLimiter;
import com.digital5.service.PrivateGroupService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Unauthenticated Private Group endpoints. Requests MUST NOT include a JWT
 * Authorization header; callers authenticate anonymously via context-bound
 * KVAC AuthCredentialPresentations.
 */
@RestController
@RequestMapping("/groups")
@RequiredArgsConstructor
public class PrivateGroupController {

    private final PrivateGroupService groups;
    private final AnonymousRateLimiter rateLimiter;

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public CreateGroupResponse createGroup(
            HttpServletRequest httpReq,
            @Valid @RequestBody CreateGroupRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return groups.createGroup(req);
    }

    @PostMapping("/{groupId}/members/fetch")
    public ResponseEntity<GroupRosterResponse> fetchMembers(
            HttpServletRequest httpReq,
            @PathVariable String groupId,
            @Valid @RequestBody FetchMembersRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(groups.fetchMembers(groupId, req));
    }

    @PostMapping("/{groupId}/members")
    public RevisionResponse addMember(
            HttpServletRequest httpReq,
            @PathVariable String groupId,
            @Valid @RequestBody AddMemberRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return groups.addMember(groupId, req);
    }

    @PostMapping("/{groupId}/invites")
    public RevisionResponse inviteMember(
            HttpServletRequest httpReq,
            @PathVariable String groupId,
            @Valid @RequestBody InviteMemberRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return groups.inviteMember(groupId, req);
    }

    @PutMapping("/{groupId}/profile-key")
    public RevisionResponse updateProfileKey(
            HttpServletRequest httpReq,
            @PathVariable String groupId,
            @Valid @RequestBody UpdateProfileKeyRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return groups.updateProfileKey(groupId, req);
    }

    @DeleteMapping("/{groupId}/members")
    public RevisionResponse deleteMember(
            HttpServletRequest httpReq,
            @PathVariable String groupId,
            @Valid @RequestBody DeleteMemberRequest req
    ) throws DigitalException {
        rateLimiter.check(httpReq);
        return groups.deleteMember(groupId, req);
    }
}
