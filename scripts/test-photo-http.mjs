// Called by ProtocolInteropTest against its own loopback Spring/H2 instance only.
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {mkdtemp, open, readFile, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {registrationFields} from './test-invites.mjs';

const port = Number(process.argv[2]);
assert(Number.isInteger(port) && port > 0 && port <= 65535, 'Expected a test server port, not a URL');
const base = `http://127.0.0.1:${port}/api/v1`;
const lib = await import(pathToFileURL(resolve(process.env.SIGNAL_LIB_DIR, 'dist/index.js')).href);
assert(process.env.D5_PHOTO_CODEC, 'Build the frontend photo codec as described in scripts/photo-http.md');
const codec = createRequire(import.meta.url)(resolve(process.env.D5_PHOTO_CODEC));

async function request(method, path, user, {json, body, headers, status = 200} = {}) {
    const response = await fetch(base + path, {
        method, redirect: 'error', signal: AbortSignal.timeout(10_000),
        headers: {...(user && {Authorization: `Bearer ${lib.createAuthToken(user.identity, user.id, undefined, 300)}`}),
            ...(json && {'Content-Type': 'application/json'}), ...headers},
        body: json ? JSON.stringify(json) : body,
    });
    // Do not dump bodies, tokens, proofs or keys on failure.
    const allowed = [status].flat();
    assert(allowed.includes(response.status), `${method} ${path}: expected ${allowed.join('/')}, got ${response.status}`);
    return response;
}

async function register(inviter) {
    const identity = lib.generateIdentity();
    const signedPreKey = lib.generateSignedPreKey(identity, 1);
    const kemPreKey = await lib.generateLastResortKemPreKey(identity, 1);
    const username = `photo${randomBytes(8).toString('hex')}`;
    const invite = inviter && await request('POST', '/account/invites', inviter);
    const fields = await registrationFields(invite);
    const response = await request('POST', '/account/register', null, {json: {
        username, ...fields, ...lib.toPublicUpload(identity, signedPreKey, kemPreKey, [], []),
    }});
    const id = response.headers.get('content-type')?.includes('application/json')
        ? await response.json() : (await response.text()).trim();
    assert.match(id, /^[a-f0-9-]{36}$/);
    return {id, identity, signedPreKey, kemPreKey};
}

// Synthetic 1x1 grey JPEG generated locally, not a user's image.
const jpeg = Buffer.from('/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAAAP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AP//Z', 'base64');
const hexHash = bytes => createHash('sha256').update(bytes).digest('hex');

const followingText = 'Text queued after the synthetic photo.';
const binary = 'application/octet-stream';

async function saveValidated(dir, downloaded, descriptor, sender, recipient) {
    const plain = Buffer.from(codec.openPhoto(downloaded, descriptor, sender, recipient), 'base64');
    assert(plain.equals(jpeg), 'Decrypted file differs from the known JPEG');
    const path = resolve(dir, 'received.jpg');
    const handle = await open(path, 'wx', 0o600);
    try {
        await handle.writeFile(plain);
        await handle.sync();
    } finally {
        await handle.close();
    }
    assert((await readFile(path)).equals(jpeg), 'Saved file failed recipient read-back');
}

function envelopeFor(recipient, recipientIdentityKey, message) {
    return {recipientUserId: recipient.id, recipientDeviceId: 1, recipientIdentityKey,
        type: lib.messageType(message), content: lib.serializeMessage(message)};
}

function assertOpaque(envelope, descriptor) {
    // Also inspect decoded v1 protocol JSON: base64 alone is not encryption.
    const surfaces = [JSON.stringify(envelope), Buffer.from(envelope.content, 'base64').toString('utf8')];
    const proof = Buffer.from(descriptor.proof, 'hex');
    for (const secret of [descriptor.proof, proof.toString('base64'), descriptor.key, codec.PHOTO_PREFIX, jpeg.toString('base64')]) {
        assert(surfaces.every(s => !s.includes(secret)), 'Private descriptor data exposed on the relay');
    }
}

async function enqueueConversation(alice, bob, descriptor, bundle) {
    const initial = await lib.pqxdhInitiate(alice.identity, bundle, Buffer.from(codec.encodePhoto(descriptor)));
    const body = envelopeFor(bob, bundle.identityKey, initial.initialMessage);
    assert.equal(body.type, 'INITIAL');
    assertOpaque(body, descriptor);
    const headers = {'X-Photo-Transfer-Id': descriptor.transfer};
    const post = status => request('POST', '/messages', alice, {json: body, status, headers});
    const grant = `/delivery-grants/${alice.id}`;
    await request('DELETE', grant, bob, {status: 204});
    await post(403);
    assert.deepEqual(await inbox(bob), []);
    await request('GET', `/photos/${descriptor.transfer}`, bob, {status: 404});
    await request('PUT', grant, bob, {status: 204});
    const sent = await (await post(201)).json();
    assertOpaque(sent, descriptor);
    // Lost response: resend exactly the same ciphertext, without another encrypt.
    const replay = await (await post(201)).json();
    assert(replay.content === sent.content, 'Replay changed ciphertext');
    const next = await lib.encrypt(initial.session, Buffer.from(followingText));
    const text = await (await request('POST', '/messages', alice, {
        json: envelopeFor(bob, bundle.identityKey, next.message), status: 201,
    })).json();
    return {photoId: sent.id, replayId: replay.id, textId: text.id};
}

const inbox = async user => (await request('GET', '/messages', user)).json();
const ackEnvelope = (user, id) => request('DELETE', `/messages/${id}`, user, {status: 204});

async function lifecycle(dir) {
    const alice = await register();
    const [bob, other] = await Promise.all([register(alice), register(alice)]);
    for (const user of [alice, bob, other]) {
        // Android's expo/fetch sends a body-less PUT as one zero byte. Exercise it for the recipient.
        await request('PUT', '/photos/capability', user, {body: user === bob ? Uint8Array.of(0) : undefined, status: 204});
    }
    const id = codec.newPhotoId(), transfer = codec.newPhotoId();
    const path = `/photos/${transfer}`;
    const state = async () => (await request('GET', path + '/status', alice)).json();
    const receipt = (user, value, status) => request('PUT', path + '/receipt', user, {json: {receipt: value}, status});
    const {proof, key, ciphertext, receiptHash} = codec.sealPhoto(jpeg.toString('base64'), id, transfer, alice.id, bob.id);
    assert(/^[0-9a-f]{64}$/.test(proof) && hexHash(Buffer.from(proof, 'hex')) === receiptHash, 'Wrong proof commitment');
    const bundle = await (await request('GET', `/keys/${bob.id}/1/bundle`, alice)).json();
    const grant = `/delivery-grants/${alice.id}`;
    const upload = (transferPath, status) => request('PUT', `${transferPath}?recipient=${bob.id}`, alice, {
        body: ciphertext, headers: {'Content-Type': binary, 'X-Receipt-Hash': receiptHash,
            'X-Recipient-Identity-Key': bundle.identityKey, 'X-Photo-Staged': 'true'}, status,
    });
    await request('PUT', '/delivery-grants/settings', bob, {json: {protectedInbox: true}});
    assert.deepEqual(await (await request('GET', grant, bob)).json(), {allowed: false});
    await request('PUT', grant, other, {status: 204}); // Not Bob's permission.
    await upload(path, 403);
    await request('GET', path + '/status', alice, {status: 404});
    await request('PUT', grant, bob, {status: 204});
    const queued = await (await upload(path, 200)).json();
    assert.equal(queued.state, 'QUEUED');
    assert(Number.isSafeInteger(queued.expiresAt) && queued.expiresAt > Date.now(), 'Missing future expiry in ms');
    assert(queued.receipt === null, 'Proof present before ACK');

    async function assertQueued() {
        const s = await state();
        assert(s.state === 'QUEUED' && s.expiresAt === queued.expiresAt && s.receipt === null, 'Expected unacknowledged transfer');
    }
    await assertQueued();
    await request('GET', path, bob, {status: 404});
    const descriptor = {v: 1, kind: 'photo', id, transfer, key, proof, expiresAt: queued.expiresAt};
    const {photoId, replayId, textId} = await enqueueConversation(alice, bob, descriptor, bundle);
    await request('DELETE', grant, bob, {status: 204});
    assert.deepEqual(await (await upload(path, 200)).json(), queued);
    await upload(`/photos/${codec.newPhotoId()}`, 403);
    // No recipient reads until both envelopes and the retry have been posted.
    for (const user of [alice, other]) await request('GET', path, user, {status: 404});
    for (const user of [bob, other]) await request('GET', path + '/status', user, {status: 404});
    assert.equal((await inbox(other)).length, 0);
    const pending = await inbox(bob);
    assert.deepEqual(pending.map(e => e.id), [...new Set([photoId, replayId]), textId], 'Unexpected inbox contents');
    const photo = pending[0];
    assert.equal(photo.senderUserId, alice.id);
    assert.equal(photo.recipientUserId, bob.id);
    assertOpaque(photo, descriptor);
    const received = await lib.pqxdhRespond(bob.identity, {signedPreKey: bob.signedPreKey, kemPreKey: bob.kemPreKey}, lib.deserializeMessage(photo.content));
    const wire = Buffer.from(received.plaintext).toString('utf8');
    const local = codec.decodePhoto(wire);
    assert(local && wire === codec.encodePhoto(descriptor), 'Encrypted descriptor did not round-trip');
    const download = await request('GET', `/photos/${local.transfer}`, bob);
    assert.equal(download.headers.get('content-type')?.split(';')[0], binary);
    assert.match(download.headers.get('cache-control') ?? '', /no-store/);
    const downloaded = Buffer.from(await download.arrayBuffer());
    assert(downloaded.equals(ciphertext), 'Recipient downloaded different ciphertext');
    await assertQueued(); // GET alone must not deliver.
    const damaged = Buffer.from(downloaded);
    damaged[damaged.length - 1] ^= 1;
    await assert.rejects(saveValidated(dir, damaged, local, alice.id, bob.id));
    await assert.rejects(readFile(resolve(dir, 'received.jpg')), {code: 'ENOENT'});
    await assertQueued();
    await saveValidated(dir, downloaded, local, alice.id, bob.id); // fsync and read back before releasing proof.
    const wrong = Buffer.from(local.proof, 'hex');
    wrong[0] ^= 1;
    for (const user of [alice, other]) await receipt(user, wrong.toString('hex'), 404);
    await receipt(bob, wrong.toString('hex'), 400);
    await assertQueued();
    await receipt(bob, local.proof, 204);
    const delivered = await state();
    assert.equal(delivered.state, 'DELIVERED');
    assert.equal(delivered.expiresAt, queued.expiresAt);
    assert(delivered.receipt === descriptor.proof, 'Sender cannot verify delivered proof');
    await request('GET', path, bob, {status: 410}); // No live blob after ACK.
    await ackEnvelope(bob, photoId);
    // /messages is an at-least-once relay. If the retry queued a second row,
    // recognize the exact peer+ciphertext, not merely a public logical ID. Do
    // not save a second file, re-run PQXDH, or rewind the established session.
    if (replayId !== photoId) {
        const [duplicate] = await inbox(bob);
        assert.equal(duplicate.id, replayId);
        assert(duplicate.senderUserId === photo.senderUserId && duplicate.content === photo.content, 'Unrecognized replay');
        await assert.rejects(lib.decrypt(received.session, lib.deserializeMessage(duplicate.content)));
        await ackEnvelope(bob, replayId);
    }
    const outstanding = await inbox(bob);
    assert.deepEqual(outstanding.map(e => e.id), [textId]);
    const [remaining] = outstanding;
    const next = await lib.decrypt(received.session, lib.deserializeMessage(remaining.content));
    assert.equal(Buffer.from(next.plaintext).toString('utf8'), followingText);
    await ackEnvelope(bob, textId);
    assert.equal((await inbox(bob)).length, 0);
}

const dir = await mkdtemp(resolve(tmpdir(), 'd5-photo-interop-'));
try {
    await lifecycle(dir);
    console.log('PASS: staged HTTP photo, POST replay, receipt after verified disk save, cleanup and subsequent text');
} finally {
    await rm(dir, {recursive: true, force: true});
}
