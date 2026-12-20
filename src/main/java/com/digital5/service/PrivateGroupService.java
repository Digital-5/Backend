package com.digital5.service;

import com.digital5.crypto.groups.GroupCrypto;
import com.digital5.crypto.groups.KvacCrypto;
import com.digital5.crypto.groups.Ristretto255;
import com.digital5.data.models.GroupWire.*;
import com.digital5.entity.PrivateGroupEntity;
import com.digital5.entity.PrivateGroupMemberEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.PrivateGroupMemberRepository;
import com.digital5.repository.PrivateGroupRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static com.digital5.service.GroupCredentialService.decodeExact;
import static com.digital5.service.GroupCredentialService.decodePoint;

/**
 * Unauthenticated Private Group management service implementing the Signal
 * Private Group System operations with context-bound KVAC presentations and
 * strict invited-vs-full role enforcement.
 */
@Service
@RequiredArgsConstructor
@Transactional(rollbackFor = DigitalException.class)
public class PrivateGroupService {

    private static final String ROLE_ADMIN = "ADMIN";
    private static final String ROLE_MEMBER = "MEMBER";

    private final GroupCredentialService credentials;
    private final PrivateGroupRepository groups;
    private final PrivateGroupMemberRepository members;

    public CreateGroupResponse createGroup(CreateGroupRequest req) throws DigitalException {
        byte[] groupPubBytes = decodeExact(req.groupPublicParams(), 32, "groupPublicParams");
        Ristretto255 groupPub;
        try {
            groupPub = Ristretto255.decode(groupPubBytes);
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid groupPublicParams.");
        }
        String groupId = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(GroupCrypto.sha256(groupPubBytes));

        if (groups.existsById(groupId)) {
            throw new DigitalException(HttpStatus.CONFLICT, "Group already exists.");
        }

        byte[] ctx = GroupCrypto.buildRequestContext("CREATE_GROUP", groupId, 0, null);
        byte[] creatorUidCt = verifyAuthPresentation(groupPub, req.auth(), ctx);

        boolean creatorFoundAsAdmin = false;
        Set<String> seenUids = new HashSet<>();
        List<PrivateGroupMemberEntity> initialMembers = new java.util.ArrayList<>();

        for (InitialMemberWire m : req.members()) {
            String role = validateRole(m.role());
            ParsedPkPresentation parsed = verifyProfileKeyPresentation(groupPub, m.presentation(), ctx);
            String uidKey = Base64.getEncoder().encodeToString(parsed.uidCtBytes());
            if (!seenUids.add(uidKey)) {
                throw new DigitalException(HttpStatus.BAD_REQUEST, "Duplicate member entry.");
            }
            if (Arrays.equals(parsed.uidCtBytes(), creatorUidCt)) {
                if (!ROLE_ADMIN.equals(role)) {
                    throw new DigitalException(HttpStatus.BAD_REQUEST, "Group creator must have ADMIN role.");
                }
                creatorFoundAsAdmin = true;
            }
            initialMembers.add(new PrivateGroupMemberEntity(
                    groupId, parsed.uidCtBytes(), parsed.pkCtBytes(), role
            ));
        }

        if (!creatorFoundAsAdmin) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Creator must be included in initial members.");
        }

        groups.save(new PrivateGroupEntity(groupId, groupPubBytes, 0L, System.currentTimeMillis()));
        members.saveAll(initialMembers);
        return new CreateGroupResponse(groupId, 0L);
    }

    @Transactional(readOnly = true)
    public GroupRosterResponse fetchMembers(String groupId, FetchMembersRequest req) throws DigitalException {
        PrivateGroupEntity group = groups.findById(groupId)
                .orElseThrow(() -> new DigitalException(HttpStatus.NOT_FOUND, "Group not found."));
        Ristretto255 groupPub = Ristretto255.decode(group.getPublicParams());
        byte[] ctx = GroupCrypto.buildRequestContext("FETCH_MEMBERS", groupId, 0, null);
        authenticateMember(groupId, groupPub, req.auth(), ctx);

        Base64.Encoder enc = Base64.getEncoder();
        List<GroupMemberWire> roster = members.findByGroupId(groupId).stream()
                .map(m -> new GroupMemberWire(
                        enc.encodeToString(m.getUidCiphertext()),
                        m.getProfileKeyCiphertext() == null ? null : enc.encodeToString(m.getProfileKeyCiphertext()),
                        m.getRole()
                ))
                .toList();
        return new GroupRosterResponse(groupId, group.getRevision(), roster);
    }

    public RevisionResponse addMember(String groupId, AddMemberRequest req) throws DigitalException {
        PrivateGroupEntity group = lockGroup(groupId, req.expectedRevision());
        Ristretto255 groupPub = Ristretto255.decode(group.getPublicParams());
        String role = validateRole(req.role());

        byte[] targetUidCt = decodeExact(req.member().uidCiphertext(), 64, "uidCiphertext");
        byte[] ctx = GroupCrypto.buildRequestContext(
                "ADD_MEMBER", groupId, req.expectedRevision(),
                GroupCrypto.concat(targetUidCt, role.getBytes(StandardCharsets.UTF_8))
        );
        PrivateGroupMemberEntity caller = authenticateMember(groupId, groupPub, req.auth(), ctx);
        requireFullAdmin(caller);

        ParsedPkPresentation parsed = verifyProfileKeyPresentation(groupPub, req.member(), ctx);

        PrivateGroupMemberEntity existing = members
                .findById(new PrivateGroupMemberEntity.Key(groupId, parsed.uidCtBytes()))
                .orElse(null);
        if (existing != null && !existing.isInvited()) {
            throw new DigitalException(HttpStatus.CONFLICT, "Member already in group.");
        }
        if (existing != null) {
            existing.setProfileKeyCiphertext(parsed.pkCtBytes());
            existing.setRole(role);
            members.save(existing);
        } else {
            members.save(new PrivateGroupMemberEntity(groupId, parsed.uidCtBytes(), parsed.pkCtBytes(), role));
        }

        group.setRevision(group.getRevision() + 1);
        groups.save(group);
        return new RevisionResponse(groupId, group.getRevision(), false);
    }

    public RevisionResponse inviteMember(String groupId, InviteMemberRequest req) throws DigitalException {
        PrivateGroupEntity group = lockGroup(groupId, req.expectedRevision());
        Ristretto255 groupPub = Ristretto255.decode(group.getPublicParams());
        String role = validateRole(req.role());

        byte[] targetUidCt = decodeExact(req.uidCiphertext(), 64, "uidCiphertext");
        validateUidCiphertextPoints(targetUidCt);

        byte[] ctx = GroupCrypto.buildRequestContext(
                "INVITE_MEMBER", groupId, req.expectedRevision(),
                GroupCrypto.concat(targetUidCt, role.getBytes(StandardCharsets.UTF_8))
        );
        PrivateGroupMemberEntity caller = authenticateMember(groupId, groupPub, req.auth(), ctx);
        requireFullAdmin(caller);

        if (members.existsById(new PrivateGroupMemberEntity.Key(groupId, targetUidCt))) {
            throw new DigitalException(HttpStatus.CONFLICT, "Member or invite already exists in group.");
        }
        members.save(new PrivateGroupMemberEntity(groupId, targetUidCt, null, role));

        group.setRevision(group.getRevision() + 1);
        groups.save(group);
        return new RevisionResponse(groupId, group.getRevision(), false);
    }

    public RevisionResponse updateProfileKey(String groupId, UpdateProfileKeyRequest req) throws DigitalException {
        PrivateGroupEntity group = lockGroup(groupId, req.expectedRevision());
        Ristretto255 groupPub = Ristretto255.decode(group.getPublicParams());

        byte[] selfUidCt = decodeExact(req.auth().uidCiphertext(), 64, "uidCiphertext");
        byte[] ctx = GroupCrypto.buildRequestContext(
                "UPDATE_PROFILE_KEY", groupId, req.expectedRevision(), selfUidCt
        );
        PrivateGroupMemberEntity caller = authenticateMember(groupId, groupPub, req.auth(), ctx);

        ParsedPkPresentation parsed = verifyProfileKeyPresentation(groupPub, req.profileKey(), ctx);
        if (!Arrays.equals(parsed.uidCtBytes(), caller.getUidCiphertext())) {
            throw new DigitalException(HttpStatus.FORBIDDEN, "Profile key presentation does not match authenticated member.");
        }
        caller.setProfileKeyCiphertext(parsed.pkCtBytes());
        members.save(caller);

        group.setRevision(group.getRevision() + 1);
        groups.save(group);
        return new RevisionResponse(groupId, group.getRevision(), false);
    }

    public RevisionResponse deleteMember(String groupId, DeleteMemberRequest req) throws DigitalException {
        PrivateGroupEntity group = lockGroup(groupId, req.expectedRevision());
        Ristretto255 groupPub = Ristretto255.decode(group.getPublicParams());

        byte[] targetUidCt = decodeExact(req.targetUidCiphertext(), 64, "targetUidCiphertext");
        byte[] ctx = GroupCrypto.buildRequestContext(
                "DELETE_MEMBER", groupId, req.expectedRevision(), targetUidCt
        );
        PrivateGroupMemberEntity caller = authenticateMember(groupId, groupPub, req.auth(), ctx);

        boolean selfDelete = Arrays.equals(caller.getUidCiphertext(), targetUidCt);
        if (!selfDelete) {
            requireFullAdmin(caller);
        }

        PrivateGroupMemberEntity.Key targetKey = new PrivateGroupMemberEntity.Key(groupId, targetUidCt);
        if (!members.existsById(targetKey)) {
            throw new DigitalException(HttpStatus.NOT_FOUND, "Target member not found.");
        }
        members.deleteById(targetKey);
        members.flush();

        if (members.countByGroupId(groupId) == 0) {
            groups.delete(group);
            return new RevisionResponse(groupId, group.getRevision() + 1, true);
        }
        group.setRevision(group.getRevision() + 1);
        groups.save(group);
        return new RevisionResponse(groupId, group.getRevision(), false);
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private PrivateGroupEntity lockGroup(String groupId, long expectedRevision) throws DigitalException {
        PrivateGroupEntity group = groups.findByIdForUpdate(groupId)
                .orElseThrow(() -> new DigitalException(HttpStatus.NOT_FOUND, "Group not found."));
        if (group.getRevision() != expectedRevision) {
            throw new DigitalException(HttpStatus.CONFLICT, "Group revision conflict.");
        }
        return group;
    }

    private PrivateGroupMemberEntity authenticateMember(
            String groupId, Ristretto255 groupPub, AuthPresentationWire auth, byte[] ctx
    ) throws DigitalException {
        byte[] uidCt = verifyAuthPresentation(groupPub, auth, ctx);
        return members.findById(new PrivateGroupMemberEntity.Key(groupId, uidCt))
                .orElseThrow(() -> new DigitalException(HttpStatus.FORBIDDEN, "Not a group member."));
    }

    private void requireFullAdmin(PrivateGroupMemberEntity caller) throws DigitalException {
        if (caller.isInvited() || !ROLE_ADMIN.equals(caller.getRole())) {
            throw new DigitalException(HttpStatus.FORBIDDEN, "Full ADMIN role required.");
        }
    }

    private byte[] verifyAuthPresentation(
            Ristretto255 groupPub, AuthPresentationWire auth, byte[] ctx
    ) throws DigitalException {
        if (!credentials.isRedemptionDayValid(auth.redemptionDay())) {
            throw new DigitalException(HttpStatus.UNAUTHORIZED, "Credential redemption day invalid or expired.");
        }
        byte[] uidCt = decodeExact(auth.uidCiphertext(), 64, "uidCiphertext");
        Ristretto255 ea1 = decodeSlicePoint(uidCt, 0, "ea1");
        Ristretto255 ea2 = decodeSlicePoint(uidCt, 32, "ea2");
        if (ea1.isIdentity()) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid uidCiphertext.");
        }
        var data = new KvacCrypto.AuthPresentationData(
                auth.redemptionDay(),
                ea1, ea2,
                decodePoint(auth.cx0(), "cx0"), decodePoint(auth.cx1(), "cx1"),
                decodePoint(auth.cy1(), "cy1"), decodePoint(auth.cy2(), "cy2"),
                decodePoint(auth.cy3(), "cy3"), decodePoint(auth.cy4(), "cy4"),
                decodePoint(auth.cv(), "cv"), decodePoint(auth.cy2Prime(), "cy2Prime"),
                decodeExact(auth.proof(), 32 * 13, "proof")
        );
        if (!KvacCrypto.verifyAuthPresentation(credentials.serverSecret(), groupPub, data, ctx)) {
            throw new DigitalException(HttpStatus.UNAUTHORIZED, "Invalid authentication credential presentation.");
        }
        return uidCt;
    }

    private record ParsedPkPresentation(byte[] uidCtBytes, byte[] pkCtBytes) {}

    private ParsedPkPresentation verifyProfileKeyPresentation(
            Ristretto255 groupPub, ProfileKeyPresentationWire p, byte[] ctx
    ) throws DigitalException {
        byte[] uidCt = decodeExact(p.uidCiphertext(), 64, "uidCiphertext");
        byte[] pkCt = decodeExact(p.profileKeyCiphertext(), 96, "profileKeyCiphertext");
        Ristretto255 ea1 = decodeSlicePoint(uidCt, 0, "ea1");
        Ristretto255 ea2 = decodeSlicePoint(uidCt, 32, "ea2");
        Ristretto255 eb1 = decodeSlicePoint(pkCt, 0, "eb1");
        Ristretto255 eb2 = decodeSlicePoint(pkCt, 32, "eb2");
        Ristretto255 eb3 = decodeSlicePoint(pkCt, 64, "eb3");
        if (ea1.isIdentity() || eb1.isIdentity()) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid ciphertext identity point.");
        }
        var data = new KvacCrypto.ProfileKeyPresentationData(
                ea1, ea2, eb1, eb2, eb3,
                decodePoint(p.cx0(), "cx0"), decodePoint(p.cx1(), "cx1"),
                decodePoint(p.cy1(), "cy1"), decodePoint(p.cy2(), "cy2"),
                decodePoint(p.cy3(), "cy3"), decodePoint(p.cy4(), "cy4"),
                decodePoint(p.cy5(), "cy5"), decodePoint(p.cy6(), "cy6"), decodePoint(p.cy7(), "cy7"),
                decodePoint(p.cv(), "cv"), decodePoint(p.cy2Prime(), "cy2Prime"), decodePoint(p.cy6Prime(), "cy6Prime"),
                decodeExact(p.proof(), 32 * 15, "proof")
        );
        if (!KvacCrypto.verifyProfileKeyPresentation(credentials.serverSecret(), groupPub, data, ctx)) {
            throw new DigitalException(HttpStatus.FORBIDDEN, "Invalid profile key credential presentation.");
        }
        return new ParsedPkPresentation(uidCt, pkCt);
    }

    private static void validateUidCiphertextPoints(byte[] uidCt) throws DigitalException {
        Ristretto255 ea1 = decodeSlicePoint(uidCt, 0, "ea1");
        decodeSlicePoint(uidCt, 32, "ea2");
        if (ea1.isIdentity()) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid uidCiphertext.");
        }
    }

    private static Ristretto255 decodeSlicePoint(byte[] src, int off, String field) throws DigitalException {
        try {
            return Ristretto255.decode(Arrays.copyOfRange(src, off, off + 32));
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid " + field + ".");
        }
    }

    private static String validateRole(String role) throws DigitalException {
        if (ROLE_ADMIN.equals(role) || ROLE_MEMBER.equals(role)) {
            return role;
        }
        throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid role.");
    }
}
