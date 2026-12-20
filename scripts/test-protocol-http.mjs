import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

// Relay fixture from SignalProtocolReactLib e241545/scripts/test-backend.mjs.
// Select the real client library, but keep server-specific fixture policy here.
const {
    createAuthToken, decrypt, deserializeMessage, deserializeSession, encrypt,
    generateIdentity, generateLastResortKemPreKey, generateOneTimeKemPreKeys,
    generateOneTimePreKeys, generateSignedPreKey, isInitialMessage, messageType,
    pqxdhInitiate, pqxdhRespond, serializeMessage, serializeSession, toPublicUpload,
} = await import(pathToFileURL(resolve(process.env.SIGNAL_LIB_DIR, 'dist/index.js')).href);

const port = Number(process.argv[2]);
assert(Number.isInteger(port) && port > 0 && port <= 65535, 'Expected a test server port');
const url = `http://127.0.0.1:${port}/api/v1`;

const bytes = s => new TextEncoder().encode(s);
const strings = b => new TextDecoder().decode(b);
const deviceId = 1;
// Match Messenger's ten-minute tokens; the library default exceeds the backend's 15-minute cap.
const tokenFor = user => createAuthToken(user.identity, user.id, undefined, 600);

async function request(path, {method = 'GET', body, user, status = 200} = {}) {
    const response = await fetch(url + path, {
        method,
        headers: {
            ...(user ? {Authorization: `Bearer ${tokenFor(user)}`} : {}),
            ...(body ? {'Content-Type': 'application/json'} : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(10_000),
    });
    assert.equal(response.status, status, `${method} ${path}`);
    return response;
}

async function register(prekeyCount) {
    const username = `interop${randomBytes(8).toString('hex')}`;
    const identity = generateIdentity();
    const signedPreKey = generateSignedPreKey(identity, 1);
    const lastResort = await generateLastResortKemPreKey(identity, 1);
    const ecKeys = generateOneTimePreKeys(0xffff_ff00, prekeyCount);
    const kemKeys = await generateOneTimeKemPreKeys(identity, 2, prekeyCount);
    const publicUpload = toPublicUpload(identity, signedPreKey, lastResort, ecKeys, kemKeys);
    const response = await request('/account/register', {method: 'POST', body: {username, ...publicUpload}});
    const id = response.headers.get('Content-Type')?.includes('application/json')
        ? await response.json()
        : (await response.text()).trim();
    assert.match(id, /^[a-f0-9-]{36}$/);
    return {id, identity, signedPreKey, lastResort, ecKeys, kemKeys, publicUpload};
}

async function send(from, to, message) {
    const body = {
        recipientUserId: to.id,
        recipientDeviceId: deviceId,
        recipientIdentityKey: to.publicUpload.identityKey,
        type: messageType(message),
        content: serializeMessage(message),
    };
    const reply = await request('/messages', {method: 'POST', body, user: from, status: 201});
    const envelope = await reply.json();
    assert.equal(envelope.senderUserId, from.id);
    assert.equal(envelope.recipientUserId, to.id);
    assert.equal(envelope.content, body.content);
    assert.equal(envelope.type, body.type);
    return envelope;
}

const count = async user => (await request('/keys/count', {user})).json();
const pending = async user => (await request('/messages', {user})).json();
const ack = async (user, id, status = 204) => request(`/messages/${id}`, {method: 'DELETE', user, status});
const bundlePath = user => `/keys/${user.id}/${deviceId}/bundle`;
const bundle = async (from, to) => {
    const response = await request(bundlePath(to), {user: from});
    assert.match(response.headers.get('Cache-Control'), /no-store/);
    return response.json();
};

const [alice, bob, charlie] = await Promise.all([register(0), register(2), register(0)]);
assert.deepEqual(await count(bob), {oneTimePreKeys: 2, oneTimeKemPreKeys: 2});
assert.deepEqual(await count(alice), {oneTimePreKeys: 0, oneTimeKemPreKeys: 0});
const anonymous = await fetch(url + bundlePath(bob), {signal: AbortSignal.timeout(10_000)});
assert([401, 403].includes(anonymous.status));

const [selected, concurrent] = await Promise.all([bundle(alice, bob), bundle(charlie, bob)]);
assert.notEqual(selected.oneTimePreKey.id, concurrent.oneTimePreKey.id);
assert.notEqual(selected.kemPreKey.id, concurrent.kemPreKey.id);
assert.equal(selected.kemPreKey.lastResort, false);
assert.equal(concurrent.kemPreKey.lastResort, false);
assert.deepEqual(await count(bob), {oneTimePreKeys: 0, oneTimeKemPreKeys: 0});

const fallback = await bundle(alice, bob);
assert.equal(fallback.oneTimePreKey, null);
assert.equal(fallback.kemPreKey.lastResort, true);
assert.equal(fallback.kemPreKey.id, bob.lastResort.id);
assert.deepEqual(await bundle(alice, bob), fallback);
const pool = {oneTimePreKeys: bob.publicUpload.oneTimePreKeys, oneTimeKemPreKeys: []};
await request('/keys/one-time', {method: 'POST', body: pool, user: bob, status: 409});
await request('/keys', {method: 'PUT', body: alice.publicUpload, user: bob, status: 409});
const rollbackBatch = toPublicUpload(alice.identity, alice.signedPreKey, alice.lastResort,
    generateOneTimePreKeys(2, 1), await generateOneTimeKemPreKeys(alice.identity, 2, 1));
const duplicateKem = rollbackBatch.oneTimeKemPreKeys[0];
await request('/keys/one-time', {method: 'POST', user: alice, status: 409, body: {
    oneTimePreKeys: rollbackBatch.oneTimePreKeys, oneTimeKemPreKeys: [duplicateKem, duplicateKem],
}});
assert.deepEqual(await count(alice), {oneTimePreKeys: 0, oneTimeKemPreKeys: 0});

const ecBatch = toPublicUpload(bob.identity, bob.signedPreKey, bob.lastResort,
    generateOneTimePreKeys(0xffff_ffff, 1), []);
const ecKey = ecBatch.oneTimePreKeys[0];
await request('/keys/one-time', {
    method: 'POST', user: bob, status: 400, body: {oneTimePreKeys: [{...ecKey, publicKey: 'AA=='}]},
});
await request('/keys/one-time', {
    method: 'POST', user: bob, status: 400, body: {oneTimePreKeys: [{...ecKey, id: ecKey.id + 1}]},
});
await request('/keys/one-time', {
    method: 'POST', user: bob, status: 400, body: {oneTimePreKeys: [{...ecKey, id: 1.5}]},
});
await request('/keys/one-time', {
    method: 'POST', user: bob, status: 204, body: {oneTimePreKeys: [ecKey]},
});
assert.deepEqual(await count(bob), {oneTimePreKeys: 1, oneTimeKemPreKeys: 0});
const mixed = await bundle(alice, bob);
assert.equal(mixed.oneTimePreKey.id, ecKey.id);
assert.equal(mixed.kemPreKey.lastResort, true);
await request('/keys', {method: 'PUT', user: bob, status: 204, body: {
    ...bob.publicUpload, oneTimePreKeys: [], oneTimeKemPreKeys: [],
}});

const initial = await pqxdhInitiate(alice.identity, selected, bytes('hello Bob'));
// Opt in after both clients have already consumed bundles. Existing sessions confer no permission.
for (const user of [alice, bob]) await request('/delivery-grants/settings', {method: 'PUT', user, body: {protectedInbox: true}});
const permit = (recipient, sender, method = 'PUT') =>
    request(`/delivery-grants/${sender.id}`, {method, user: recipient, status: 204});
const expectDenied = (sender, recipient, message) => request('/messages', {method: 'POST', user: sender,
    body: {recipientUserId: recipient.id, recipientDeviceId: deviceId, recipientIdentityKey: recipient.publicUpload.identityKey, type: messageType(message), content: serializeMessage(message)}, status: 403});
await expectDenied(alice, bob, initial.initialMessage);
assert.deepEqual(await pending(bob), []);
await permit(bob, alice);
const sentInitial = await send(alice, bob, initial.initialMessage);
assert.deepEqual(await pending(alice), []);
await ack(alice, sentInitial.id, 404);
const [receivedInitial] = await pending(bob);
assert.deepEqual(receivedInitial, sentInitial);
const decoded = deserializeMessage(receivedInitial.content);
assert(isInitialMessage(decoded));
const bobInitial = await pqxdhRespond(bob.identity, {
    signedPreKey: bob.signedPreKey,
    kemPreKey: bob.kemKeys.find(key => key.id === decoded.kemPreKeyId),
    oneTimePreKey: bob.ecKeys.find(key => key.id === decoded.oneTimePreKeyId),
}, decoded);
assert.equal(strings(bobInitial.plaintext), 'hello Bob');
assert.equal(bobInitial.usedOneTimePreKeyId, selected.oneTimePreKey.id);
assert.equal(bobInitial.usedOneTimeKemPreKeyId, selected.kemPreKey.id);
await ack(bob, receivedInitial.id);
assert.deepEqual(await pending(bob), []);

const replied = await encrypt(deserializeSession(serializeSession(bobInitial.session)), bytes('hello Alice'));
assert.equal(messageType(replied.message), 'RATCHET');
await expectDenied(bob, alice, replied.message); // A grant does not authorize replies.
await permit(alice, bob);
await send(bob, alice, replied.message);
const [receivedReply] = await pending(alice);
assert.equal(receivedReply.type, 'RATCHET');
await request(`/messages/${receivedReply.id}/sender-identity`, {user: alice, status: 404});
const reply = await decrypt(deserializeSession(serializeSession(initial.session)), deserializeMessage(receivedReply.content));
assert.equal(strings(reply.plaintext), 'hello Alice');
await ack(alice, receivedReply.id);

const followup = await encrypt(reply.session, bytes('ratchet established'));
assert.equal(messageType(followup.message), 'RATCHET');
await permit(bob, alice, 'DELETE');
await expectDenied(alice, bob, followup.message);
assert.deepEqual(await pending(bob), []);
await permit(bob, alice); // The exact encrypted message can now be admitted; no skipped handshake.
await request('/messages', {method: 'POST', user: alice, status: 400, body: {
    recipientUserId: bob.id, recipientDeviceId: deviceId, recipientIdentityKey: bob.publicUpload.identityKey, type: 'INITIAL', content: serializeMessage(followup.message),
}});
await send(alice, bob, followup.message);
const [receivedFollowup] = await pending(bob);
const final = await decrypt(replied.session, deserializeMessage(receivedFollowup.content));
assert.equal(strings(final.plaintext), 'ratchet established');
await ack(bob, receivedFollowup.id);

const fallbackHandshake = await pqxdhInitiate(alice.identity, fallback, bytes('last-resort handshake'));
await send(alice, bob, fallbackHandshake.initialMessage);
const [lastEnvelope] = await pending(bob);
const lastInitial = deserializeMessage(lastEnvelope.content);
assert(isInitialMessage(lastInitial));
const last = await pqxdhRespond(bob.identity, {signedPreKey: bob.signedPreKey, kemPreKey: bob.lastResort}, lastInitial);
assert.equal(strings(last.plaintext), 'last-resort handshake');
assert.equal(last.usedOneTimePreKeyId, undefined);
assert.equal(last.usedOneTimeKemPreKeyId, undefined);
await ack(bob, lastEnvelope.id);

const auth = {Authorization: `Bearer ${tokenFor(alice)}`};
let rateLimited = false;
for (let i = 0; i < 61 && !rateLimited; i++) {
    const r = await fetch(url + bundlePath(i % 2 === 0 ? bob : charlie), {
        headers: auth, signal: AbortSignal.timeout(10_000),
    });
    assert([200, 429].includes(r.status));
    rateLimited = r.status === 429;
    await r.arrayBuffer();
}
assert(rateLimited, 'Expected the requester limit across different targets');

const target = await register(0);
const requesters = await Promise.all(Array.from({length: 5}, () => register(0)));
const headers = requesters.map(user => ({Authorization: `Bearer ${tokenFor(user)}`}));
rateLimited = false;
for (let i = 0; i < 121 && !rateLimited; i++) {
    const r = await fetch(url + bundlePath(target), {
        headers: headers[i % headers.length], signal: AbortSignal.timeout(10_000),
    });
    assert([200, 429].includes(r.status));
    rateLimited = r.status === 429;
    await r.arrayBuffer();
}
assert(rateLimited, 'Expected the target limit across different requesters');

console.log('HTTP interop passed: authenticated registration, atomic prekeys, PQXDH, ratchet, and acknowledgement.');
