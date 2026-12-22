import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';

// JUnit supplies only the first invitation on stdin. The remaining clients use the signed API.
export async function registrationFields(invitation) {
    // JSON parse errors can quote a response containing the code or revocation secret.
    const inviteCode = invitation ? (await invitation.json().catch(() => null))?.inviteCode
        : readFileSync(0, 'utf8').trim();
    assert(typeof inviteCode === 'string' && inviteCode.length > 0, 'Expected a single-use invitation');
    return {inviteCode, registrationId: randomUUID()};
}
