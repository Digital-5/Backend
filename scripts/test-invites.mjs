import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';

// JUnit supplies only the first invitation on stdin. The remaining clients use the signed API.
export async function registrationFields(invitation) {
    const inviteCode = invitation
        ? new URLSearchParams(new URL((await invitation.json()).inviteUrl).hash.slice(1)).get('invite')
        : readFileSync(0, 'utf8').trim();
    assert(inviteCode, 'Expected a single-use invitation');
    return {inviteCode, registrationId: randomUUID()};
}
