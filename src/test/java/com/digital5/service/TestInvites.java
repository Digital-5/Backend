package com.digital5.service;

import com.digital5.data.AccountStatus;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import lombok.RequiredArgsConstructor;

import java.net.URI;
import java.util.UUID;

@RequiredArgsConstructor
public class TestInvites {
    private final BootstrapService bootstrap;
    private final MemberInvitations invitations;
    private final AccountRepository accounts;

    public String next() throws DigitalException {
        var starter = bootstrap.issue(false);
        if (starter.isPresent()) return starter.get().code();

        // The shared test DB stays sealed even after a test deletes its registered accounts.
        String id = UUID.randomUUID().toString();
        accounts.saveAndFlush(new AccountEntity(id, id, AccountStatus.VERIFIED.toShort(), 1));
        try {
            String url = invitations.issue(id).inviteUrl();
            return URI.create(url).getRawFragment().substring("invite=".length());
        } finally {
            accounts.deleteById(id);
        }
    }
}
