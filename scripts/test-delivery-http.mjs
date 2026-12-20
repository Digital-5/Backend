// Run via run-delivery-smoke.py (ProtocolInteropTest's own random-port H2), or --crypto-only.
import assert from 'node:assert/strict';
import {randomBytes, randomUUID} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {isAbsolute, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

let lib, base, phase = 'setup', httpStatus;
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const first = Buffer.from('synthetic first text'), second = Buffer.from('accepted before revoke');

async function device(n) {
    const identity = lib.generateIdentity(), signedPreKey = lib.generateSignedPreKey(identity, 1);
    const fallback = await lib.generateLastResortKemPreKey(identity, 1);
    const ec = lib.generateOneTimePreKeys(1, n), kem = await lib.generateOneTimeKemPreKeys(identity, 2, n);
    return {identity, signedPreKey, ec, kem, upload: lib.toPublicUpload(identity, signedPreKey, fallback, ec, kem)};
}
function prepared(b, msg) {
    // Freeze the exact wire bytes and the original creation time *before* the first POST.
    return {body: JSON.stringify({recipientUserId: b.id, recipientDeviceId: 1,
        recipientIdentityKey: b.upload.identityKey, type: lib.messageType(msg), content: lib.serializeMessage(msg)}),
        headers: {'Idempotency-Key': randomUUID(), 'X-Message-Created-At': String(Date.now())}};
}
async function openFirst(b, content) {
    const msg = lib.deserializeMessage(content);
    const opened = await lib.pqxdhRespond(b.identity, {signedPreKey: b.signedPreKey,
        oneTimePreKey: b.ec.find(k => k.id === msg.oneTimePreKeyId), kemPreKey: b.kem.find(k => k.id === msg.kemPreKeyId)}, msg);
    assert(Buffer.from(opened.plaintext).equals(first));
    return opened.session;
}
async function openSecond(session, content) {
    const opened = await lib.decrypt(session, lib.deserializeMessage(content));
    assert(Buffer.from(opened.plaintext).equals(second));
}
async function cryptoOnly() {
    const a = await device(0), b = await device(1); b.id = randomUUID();
    const bundle = {...b.upload, oneTimePreKey: b.upload.oneTimePreKeys[0], kemPreKey: {...b.upload.oneTimeKemPreKeys[0], lastResort: false}};
    const init = await lib.pqxdhInitiate(a.identity, bundle, first);
    const session = await openFirst(b, JSON.parse(prepared(b, init.initialMessage).body).content);
    const next = await lib.encrypt(init.session, second);
    await openSecond(session, JSON.parse(prepared(b, next.message).body).content);
}
async function req(method, path, user, status = 200, {body, headers} = {}) {
    const r = await fetch(base + path, {method, redirect: 'error', signal: AbortSignal.timeout(10_000), body,
        headers: {...headers, ...(body && {'Content-Type': 'application/json'}),
            ...(user && {Authorization: `Bearer ${lib.createAuthToken(user.identity, user.id, undefined, 600)}`})}});
    if (![status].flat().includes(r.status)) { httpStatus = r.status; throw Error(); }
    return r;
}
async function register(n) {
    const u = await device(n);
    const r = await req('POST', '/account/register', null, 200, {body: JSON.stringify({username: `smoke${randomBytes(8).toString('hex')}`, ...u.upload})});
    u.id = r.headers.get('content-type')?.includes('application/json') ? await r.json() : (await r.text()).trim();
    assert(uuid.test(u.id)); return u;
}
async function smoke() {
    phase = 'accounts';
    const a = await register(1), b = await register(2); assert.notEqual(a.id, b.id);
    const get = async (p, u) => (await req('GET', p, u)).json();
    const list = async p => { const rows = await get(p, b); assert(Array.isArray(rows)); return rows; };
    const count = async (n, user = b) => { const c = await get('/keys/count', user); assert(c.oneTimePreKeys === n && c.oneTimeKemPreKeys === n); };
    const settings = '/delivery-grants/settings', requests = '/delivery-requests', grant = `/delivery-grants/${a.id}`;
    const bundlePath = `/keys/${b.id}/1/bundle`, mail = '/messages';
    const post = (item, status) => req('POST', mail, a, status, item);
    const one = async item => {
        const rows = await list(mail); assert.equal(rows.length, 1);
        const [e] = rows, wire = JSON.parse(item.body);
        assert(Number.isSafeInteger(e.id) && e.id > 0 && e.senderUserId === a.id && e.recipientUserId === b.id);
        assert(e.content === wire.content && e.type === wire.type); return e;
    };
    phase = 'opt-in';
    const caps = await get('/messages/capabilities', a); assert(caps && typeof caps === 'object' && !Array.isArray(caps));
    assert.equal((await get(settings, b)).protectedInbox, false);
    await req('PUT', settings, b, 200, {body: '{"protectedInbox":true}'});
    await req('PUT', settings, a, 200, {body: '{"protectedInbox":true}'}); // No reverse grant.
    await req('PUT', settings, b, 400, {body: '{"protectedInbox":false}'});
    assert.equal((await get(settings, b)).protectedInbox, true);

    phase = 'pending-request';
    await req('POST', `${requests}/${b.id}`, a, 204);
    const pending = await list(requests); assert(pending.length === 1 && pending[0].senderId === a.id);
    await req('GET', bundlePath, a, 403); await count(2); // A request is not consent.
    // A sender may already know Bob's public fallback bundle. Lack of a fresh prekey is not a text gate.
    const cached = await lib.pqxdhInitiate(a.identity, {...b.upload, oneTimePreKey: null}, first);
    await post(prepared(b, cached.initialMessage), 403); assert.equal((await list(mail)).length, 0);

    phase = 'grant';
    await req('PUT', grant, b, 204); assert.equal((await list(requests)).length, 0);
    const bundle = await get(bundlePath, a); assert.equal(bundle.identityKey, b.upload.identityKey);
    assert(bundle.oneTimePreKey && bundle.kemPreKey.lastResort === false); await count(1);

    phase = 'enqueue-ack';
    const init = await lib.pqxdhInitiate(a.identity, bundle, first), saved = prepared(b, init.initialMessage);
    await (await post(saved, 201)).arrayBuffer(); // Ignore the first reply; derive the original ID from Bob's inbox.
    const original = await one(saved);
    const identityPath = `${mail}/${original.id}/sender-identity`;
    const reverseBundle = `/keys/${a.id}/1/bundle`;
    await req('GET', reverseBundle, b, 403); await count(1, a);
    await req('GET', identityPath, a, 404);
    const identity = await req('GET', identityPath, b);
    assert.match(identity.headers.get('cache-control') ?? '', /\bno-store\b/);
    assert.deepEqual(await identity.json(), {identityKey: a.upload.identityKey});
    await req('GET', reverseBundle, b, 403); await count(1, a);
    const session = await openFirst(b, original.content);
    await req('DELETE', `${mail}/${original.id}`, b, 204); assert.equal((await list(mail)).length, 0);
    await req('GET', identityPath, b, 404);

    phase = 'authorized-replay';
    const replay = await (await post(saved, [200, 201])).json();
    assert.deepEqual(replay, original); assert.equal((await list(mail)).length, 0);

    phase = 'revoke';
    const next = await lib.encrypt(init.session, second), queued = prepared(b, next.message);
    const accepted = await (await post(queued, 201)).json();
    await req('DELETE', grant, b, 204);
    await req('GET', bundlePath, a, 403); await count(1);
    await post(saved, 403); // Cached success must not bypass current consent.
    const fresh = await lib.encrypt(next.session, Buffer.from('not admitted'));
    const blocked = prepared(b, fresh.message);
    await post(blocked, 403); await post({body: blocked.body}, 403); // Legacy (no retry headers) also barred.

    phase = 'drain-after-revoke';
    const remaining = await one(queued); assert.notEqual(remaining.id, original.id); assert.equal(remaining.id, accepted.id);
    // Without a reply the real library still wraps this follow-up as INITIAL.
    assert.equal(remaining.type, 'INITIAL');
    assert.deepEqual(await get(`${mail}/${remaining.id}/sender-identity`, b), {identityKey: a.upload.identityKey});
    await req('GET', reverseBundle, b, 403); await count(1, a);
    await openSecond(session, remaining.content);
    await req('DELETE', `${mail}/${remaining.id}`, b, 204); assert.equal((await list(mail)).length, 0);
}

const [arg, ...extra] = process.argv.slice(2), offline = arg === '--crypto-only';
let verdict;
try {
    assert(!extra.length && isAbsolute(process.env.SIGNAL_LIB_DIR ?? ''));
    if (!offline) {
        assert(process.env.D5_QA_RESULT && /^\d{1,5}$/.test(arg) && +arg > 0 && +arg <= 65535);
        base = `http://127.0.0.1:${+arg}/api/v1`;
    }
    lib = await import(pathToFileURL(resolve(process.env.SIGNAL_LIB_DIR, 'dist/index.js')).href);
    if (offline) { phase = 'crypto-only'; await cryptoOnly(); verdict = 'PASS crypto-only (no HTTP)'; }
    else { await smoke(); verdict = 'PASS delivery-smoke'; }
} catch {
    // No thrown object, response bodies, request paths, assertion operands, or stack traces in diagnostics.
    verdict = `FAIL ${phase}${httpStatus ? ` HTTP ${httpStatus}` : ''}`; process.exitCode = 1;
}
if (!offline && process.env.D5_QA_RESULT) writeFileSync(process.env.D5_QA_RESULT, verdict, {flag: 'wx', mode: 0o600});
console.log(verdict);
