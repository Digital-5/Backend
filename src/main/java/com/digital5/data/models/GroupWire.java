package com.digital5.data.models;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;

/**
 * Wire DTOs for Private Groups and Anonymous Credentials (base64 binary fields).
 */
public final class GroupWire {

    private GroupWire() {}

    public record IssuerPublicParamsWire(String cw, String i) {}

    public record ServerPublicParamsWire(int v, IssuerPublicParamsWire auth, IssuerPublicParamsWire profileKey) {}

    public record AuthCredentialResponseWire(long redemptionDay, String t, String u, String v, String proof) {}

    public record CommitProfileKeyRequest(
            @NotBlank @Size(max = 64) String version,
            @NotBlank String commitment
    ) {}

    public record ProfileKeyRequestBody(
            @NotBlank String publicKeyY,
            @NotBlank String d1,
            @NotBlank String d2,
            @NotBlank String e1,
            @NotBlank String e2,
            @NotBlank String f1,
            @NotBlank String f2,
            @NotBlank String k1,
            @NotBlank String k2,
            @NotBlank String proof
    ) {}

    public record IssueProfileKeyCredentialRequest(
            @NotBlank String userId,
            @NotBlank @Size(max = 64) String version,
            @NotNull @Valid ProfileKeyRequestBody request
    ) {}

    public record ProfileKeyResponseWire(String s1, String s2, String t, String u, String proof) {}

    public record AuthPresentationWire(
            long redemptionDay,
            @NotBlank String uidCiphertext,
            @NotBlank String cx0,
            @NotBlank String cx1,
            @NotBlank String cy1,
            @NotBlank String cy2,
            @NotBlank String cy3,
            @NotBlank String cy4,
            @NotBlank String cv,
            @NotBlank String cy2Prime,
            @NotBlank String proof
    ) {}

    public record ProfileKeyPresentationWire(
            @NotBlank String uidCiphertext,
            @NotBlank String profileKeyCiphertext,
            @NotBlank String cx0,
            @NotBlank String cx1,
            @NotBlank String cy1,
            @NotBlank String cy2,
            @NotBlank String cy3,
            @NotBlank String cy4,
            @NotBlank String cy5,
            @NotBlank String cy6,
            @NotBlank String cy7,
            @NotBlank String cv,
            @NotBlank String cy2Prime,
            @NotBlank String cy6Prime,
            @NotBlank String proof
    ) {}

    public record InitialMemberWire(
            @NotNull @Valid ProfileKeyPresentationWire presentation,
            @NotBlank String role
    ) {}

    public record CreateGroupRequest(
            @NotBlank String groupPublicParams,
            @NotNull @Valid AuthPresentationWire auth,
            @NotEmpty @Size(max = 100) List<@Valid InitialMemberWire> members
    ) {}

    public record CreateGroupResponse(String groupId, long revision) {}

    public record FetchMembersRequest(
            @NotNull @Valid AuthPresentationWire auth
    ) {}

    public record GroupMemberWire(String uidCiphertext, String profileKeyCiphertext, String role) {}

    public record GroupRosterResponse(String groupId, long revision, List<GroupMemberWire> members) {}

    public record AddMemberRequest(
            long expectedRevision,
            @NotNull @Valid AuthPresentationWire auth,
            @NotNull @Valid ProfileKeyPresentationWire member,
            @NotBlank String role
    ) {}

    public record InviteMemberRequest(
            long expectedRevision,
            @NotNull @Valid AuthPresentationWire auth,
            @NotBlank String uidCiphertext,
            @NotBlank String role
    ) {}

    public record UpdateProfileKeyRequest(
            long expectedRevision,
            @NotNull @Valid AuthPresentationWire auth,
            @NotNull @Valid ProfileKeyPresentationWire profileKey
    ) {}

    public record DeleteMemberRequest(
            long expectedRevision,
            @NotNull @Valid AuthPresentationWire auth,
            @NotBlank String targetUidCiphertext
    ) {}

    public record RevisionResponse(String groupId, long revision, boolean deleted) {}
}
