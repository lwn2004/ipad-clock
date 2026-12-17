import assert from 'node:assert/strict';
import { beforeEach, describe, test } from 'node:test';

import { hashPassword, randomPairingCode, timingSafeEqual, verifyPassword } from '../src/crypto.js';
import worker, { handleRequest, refreshWeather, scheduled } from '../src/index.js';
import { FakeD1 } from './fake-d1.js';

const BASE = 'https://clock.example.com';
const SETUP_TOKEN = 'test-setup-token';
const PASSWORD = 'correct horse battery';

let env;

function makeEnv() {
  return { DB: new FakeD1(), SETUP_TOKEN, ALLOWED_ORIGIN: 'https://example.github.io' };
}

async function call(method, path, { body, headers = {}, cookie, now } = {}) {
  const finalHeaders = { ...headers };
  if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
  if (cookie) finalHeaders.Cookie = cookie;
  const response = await handleRequest(new Request(BASE + path, {
    method,
    headers: finalHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
  }), env, now ?? null);
  const text = await response.text();
  return {
    status: response.status,
    headers: response.headers,
    data: text ? JSON.parse(text) : null,
  };
}

function sessionCookieFrom(response) {
  const setCookie = response.headers.get('Set-Cookie') || '';
  const match = /ipad_clock_session=([^;]+)/.exec(setCookie);
  return match ? `ipad_clock_session=${match[1]}` : null;
}

async function bootstrapAndLogin() {
  const boot = await call('POST', '/api/admin/bootstrap', {
    body: { password: PASSWORD },
    headers: { 'X-Setup-Token': SETUP_TOKEN },
  });
  assert.equal(boot.status, 201);
  const login = await call('POST', '/api/admin/login', {
    body: { username: 'admin', password: PASSWORD },
  });
  assert.equal(login.status, 200);
  return sessionCookieFrom(login);
}

beforeEach(() => {
  env = makeEnv();
});

describe('crypto helpers', () => {
  test('password hash round-trip and wrong password', async () => {
    const stored = await hashPassword('secret-password', 1000);
    assert.equal(await verifyPassword('secret-password', stored), true);
    assert.equal(await verifyPassword('wrong-password', stored), false);
    const again = await hashPassword('secret-password', 1000);
    assert.notEqual(stored.salt, again.salt);
  });

  test('timingSafeEqual and pairing code shape', () => {
    assert.equal(timingSafeEqual('abc', 'abc'), true);
    assert.equal(timingSafeEqual('abc', 'abd'), false);
    assert.equal(timingSafeEqual('abc', 'abcd'), false);
    assert.match(randomPairingCode(), /^[A-HJ-KM-NP-Z2-9]{8}$/);
  });
});

describe('health and routing', () => {
  test('health ok, unknown route 404 with unified error shape', async () => {
    const health = await call('GET', '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);

    const missing = await call('GET', '/api/nope');
    assert.equal(missing.status, 404);
    assert.equal(missing.data.error.code, 'not_found');
  });

  test('default export fetch ignores runtime ctx (not treated as nowOverride)', async () => {
    const res = await worker.fetch(
      new Request(`${BASE}/api/health`), env, { tracing: {}, props: {} },
    );
    const data = await res.json();
    assert.equal(typeof data.server_time, 'number');
  });

  test('admin endpoints reject unauthenticated requests', async () => {
    assert.equal((await call('GET', '/api/admin/me')).status, 401);
    assert.equal((await call('GET', '/api/admin/devices')).status, 401);
    assert.equal((await call('GET', '/api/device/state')).status, 401);
  });
});

describe('bootstrap and login', () => {
  test('bootstrap requires setup token and only runs once', async () => {
    const noToken = await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
    });
    assert.equal(noToken.status, 403);

    const cookie = await bootstrapAndLogin();
    assert.ok(cookie);

    const again = await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
      headers: { 'X-Setup-Token': SETUP_TOKEN },
    });
    assert.equal(again.status, 409);

    const me = await call('GET', '/api/admin/me', { cookie });
    assert.equal(me.status, 200);
    assert.equal(me.data.username, 'admin');
    assert.match(me.headers.get('Set-Cookie'), /HttpOnly/);
  });

  test('login locks after 5 failures for same IP+username', async () => {
    await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
      headers: { 'X-Setup-Token': SETUP_TOKEN },
    });
    for (let i = 0; i < 5; i += 1) {
      const attempt = await call('POST', '/api/admin/login', {
        body: { username: 'admin', password: 'wrong-password' },
        headers: { 'CF-Connecting-IP': '203.0.113.9' },
      });
      assert.equal(attempt.status, 401);
    }
    const locked = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD },
      headers: { 'CF-Connecting-IP': '203.0.113.9' },
    });
    assert.equal(locked.status, 429);
    assert.equal(locked.data.error.code, 'login_locked');

    // 换一个 IP 不受影响（防他人把管理员锁在外面）。
    const otherIp = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD },
      headers: { 'CF-Connecting-IP': '203.0.113.10' },
    });
    assert.equal(otherIp.status, 200);
  });

  test('change password revokes other sessions, CSRF header required', async () => {
    const cookieA = await bootstrapAndLogin();
    const loginB = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD },
    });
    const cookieB = sessionCookieFrom(loginB);

    const noCsrf = await call('POST', '/api/admin/change-password', {
      cookie: cookieA,
      body: { current_password: PASSWORD, new_password: 'new-password-123' },
    });
    assert.equal(noCsrf.status, 403);

    const changed = await call('POST', '/api/admin/change-password', {
      cookie: cookieA,
      headers: { 'X-Requested-With': 'fetch' },
      body: { current_password: PASSWORD, new_password: 'new-password-123' },
    });
    assert.equal(changed.status, 200);
    assert.equal((await call('GET', '/api/admin/me', { cookie: cookieA })).status, 200);
    assert.equal((await call('GET', '/api/admin/me', { cookie: cookieB })).status, 401);

    const logout = await call('POST', '/api/admin/logout', {
      cookie: cookieA,
      headers: { 'X-Requested-With': 'fetch' },
    });
    assert.equal(logout.status, 200);
    assert.equal((await call('GET', '/api/admin/me', { cookie: cookieA })).status, 401);
  });
});

describe('device pairing flow', () => {
  test('pair, claim, one-time token, state, disable/enable', async () => {
    const cookie = await bootstrapAndLogin();
    const csrf = { 'X-Requested-With': 'fetch' };

    const pairing = await call('POST', '/api/device/pairings', { body: {} });
    assert.equal(pairing.status, 201);
    assert.match(pairing.data.code, /^[A-HJ-KM-NP-Z2-9]{8}$/);
    const { pairing_id: pairingId, code, provisional_secret: secret } = pairing.data;

    const pending = await call('GET', `/api/device/pairings/${pairingId}`, {
      headers: { 'X-Provisional-Secret': secret },
    });
    assert.equal(pending.data.status, 'pending');

    const wrongSecret = await call('GET', `/api/device/pairings/${pairingId}`, {
      headers: { 'X-Provisional-Secret': 'nope' },
    });
    assert.equal(wrongSecret.status, 403);

    const claim = await call('POST', '/api/admin/devices/claim', {
      cookie,
      headers: csrf,
      body: { code: code.toLowerCase(), device_name: '客厅 iPad' },
    });
    assert.equal(claim.status, 200);

    const claimed = await call('GET', `/api/device/pairings/${pairingId}`, {
      headers: { 'X-Provisional-Secret': secret },
    });
    assert.equal(claimed.data.status, 'claimed');
    assert.ok(claimed.data.device_token);
    assert.equal(claimed.data.device.name, '客厅 iPad');
    const deviceId = claimed.data.device.id;
    const deviceToken = claimed.data.device_token;

    // 令牌只能领取一次。
    const again = await call('GET', `/api/device/pairings/${pairingId}`, {
      headers: { 'X-Provisional-Secret': secret },
    });
    assert.equal(again.status, 410);

    const state = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(state.status, 200);
    assert.equal(state.data.changed, true);
    assert.deepEqual(state.data.messages, []);
    assert.equal(state.data.settings.city_name, '广州');

    const devices = await call('GET', '/api/admin/devices', { cookie });
    assert.equal(devices.data.devices.length, 1);
    assert.equal(devices.data.devices[0].online, true);

    const disabled = await call('POST', `/api/admin/devices/${deviceId}/disable`, {
      cookie, headers: csrf,
    });
    assert.equal(disabled.data.device.status, 'disabled');
    const blocked = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(blocked.status, 403);

    await call('POST', `/api/admin/devices/${deviceId}/enable`, { cookie, headers: csrf });
    const restored = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${deviceToken}` },
    });
    assert.equal(restored.status, 200);
  });

  test('pairing creation is rate limited per IP', async () => {
    for (let i = 0; i < 10; i += 1) {
      const created = await call('POST', '/api/device/pairings', {
        body: {},
        headers: { 'CF-Connecting-IP': '203.0.113.20' },
      });
      assert.equal(created.status, 201);
    }
    const limited = await call('POST', '/api/device/pairings', {
      body: {},
      headers: { 'CF-Connecting-IP': '203.0.113.20' },
    });
    assert.equal(limited.status, 429);
  });
});

describe('CORS for device API', () => {
  test('preflight and actual request allow GitHub Pages origin only', async () => {
    const preflight = await call('OPTIONS', '/api/device/state', {
      headers: {
        Origin: 'https://example.github.io',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'authorization',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(
      preflight.headers.get('Access-Control-Allow-Origin'),
      'https://example.github.io',
    );
    assert.match(preflight.headers.get('Access-Control-Allow-Headers'), /Authorization/);

    const evil = await call('OPTIONS', '/api/device/state', {
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(evil.status, 403);
    assert.equal(evil.headers.get('Access-Control-Allow-Origin'), null);
  });
});

describe('m1 review fixes', () => {
  test('bootstrap locks after 10 bad setup tokens from same IP', async () => {
    for (let i = 0; i < 10; i += 1) {
      const res = await call('POST', '/api/admin/bootstrap', {
        body: { password: PASSWORD },
        headers: { 'X-Setup-Token': 'wrong-token', 'CF-Connecting-IP': '203.0.113.9' },
      });
      assert.equal(res.status, 403);
    }
    const locked = await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
      headers: { 'X-Setup-Token': SETUP_TOKEN, 'CF-Connecting-IP': '203.0.113.9' },
    });
    assert.equal(locked.status, 429);
    // 换 IP 不受影响
    const other = await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
      headers: { 'X-Setup-Token': SETUP_TOKEN, 'CF-Connecting-IP': '203.0.113.10' },
    });
    assert.equal(other.status, 201);
  });

  test('claim extends pairing expiry', async () => {
    const cookie = await bootstrapAndLogin();
    const pairing = await call('POST', '/api/device/pairings', { body: {} });
    assert.equal(pairing.status, 201);
    const before = Date.now();
    const claim = await call('POST', '/api/admin/devices/claim', {
      body: { code: pairing.data.code, device_name: '客厅 iPad' },
      headers: { 'X-Requested-With': 'fetch' },
      cookie,
    });
    assert.equal(claim.status, 200);
    const row = env.DB.tables.device_pairings[0];
    assert.ok(row.expires_at >= before + 10 * 60 * 1000 - 1000);
    assert.ok(row.claimed_at >= before);
  });
});

describe('messages (m2)', () => {
  const csrf = { 'X-Requested-With': 'fetch' };

  async function pairDevice(cookie) {
    const pairing = await call('POST', '/api/device/pairings', { body: {} });
    await call('POST', '/api/admin/devices/claim', {
      cookie, headers: csrf,
      body: { code: pairing.data.code, device_name: '客厅 iPad' },
    });
    const claimed = await call('GET', `/api/device/pairings/${pairing.data.pairing_id}`, {
      headers: { 'X-Provisional-Secret': pairing.data.provisional_secret },
    });
    return claimed.data.device_token;
  }

  async function createMsg(cookie, body) {
    return call('POST', '/api/admin/messages', { cookie, headers: csrf, body });
  }

  async function stateOf(token, since) {
    const path = since ? `/api/device/state?since=${encodeURIComponent(since)}` : '/api/device/state';
    return call('GET', path, { headers: { Authorization: `Bearer ${token}` } });
  }

  test('create validation rejects bad input', async () => {
    const cookie = await bootstrapAndLogin();
    const bad = [
      { title: 'x'.repeat(41) },
      { body: 'x'.repeat(201) },
      { title: '  ', body: '' },
      {},
      { title: 'hi', color: '#123456' },
      { title: 'hi', font_size: 'xxl' },
      { title: 'hi', align: 'justify' },
      { title: 'hi', bold: 'yes' },
      { title: 'hi', publish_at: Date.now() - 1000 },
      { title: 'hi', publish_at: Date.now() + 60000, expires_at: Date.now() + 30000 },
      { title: 'hi', expires_at: Date.now() - 1000 },
      { title: 'hi', duration_minutes: 0 },
      { title: 'hi', duration_minutes: 43201 },
      { title: 'hi', duration_minutes: 60, expires_at: Date.now() + 3600000 },
    ];
    for (const body of bad) {
      const res = await createMsg(cookie, body);
      assert.equal(res.status, 400, JSON.stringify(body));
    }
    const ok = await createMsg(cookie, {
      title: '记得吃药', body: '晚饭后\n一片', color: '#FFD60A',
      font_size: 'l', align: 'left', bold: true, duration_minutes: 120,
    });
    assert.equal(ok.status, 201);
    assert.equal(ok.data.publication.status, 'active');
    assert.equal(ok.data.publication.color, '#ffd60a');
    assert.equal(ok.data.publication.bold, true);
    assert.ok(ok.data.publication.expires_at > ok.data.publication.publish_at);
  });

  test('unauthenticated and missing CSRF are rejected', async () => {
    const cookie = await bootstrapAndLogin();
    assert.equal((await call('POST', '/api/admin/messages', { headers: csrf, body: { title: 'x' } })).status, 401);
    assert.equal((await call('POST', '/api/admin/messages', { cookie, body: { title: 'x' } })).status, 403);
    assert.equal((await call('GET', '/api/admin/messages')).status, 401);
    assert.equal((await call('POST', '/api/device/messages/abc/read', {
      headers: { Authorization: 'Bearer nope' },
    })).status, 401);
  });

  test('immediate message in state, signature unchanged returns changed:false', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const created = await createMsg(cookie, { title: '开饭了' });
    const id = created.data.publication.id;

    const state = await stateOf(token);
    assert.equal(state.data.changed, true);
    assert.equal(state.data.messages.length, 1);
    assert.equal(state.data.messages[0].publication_id, id);
    assert.equal(state.data.messages[0].title, '开饭了');
    assert.ok(state.data.signature);

    const again = await stateOf(token, state.data.signature);
    assert.equal(again.data.changed, false);
    assert.equal(again.data.signature, state.data.signature);
    assert.equal(again.data.messages, undefined);
  });

  test('scheduled not in state until due; expired leaves state', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const future = Date.now() + 3600000;
    const scheduled = await createMsg(cookie, {
      title: '预约消息', publish_at: future, duration_minutes: 30,
    });
    assert.equal(scheduled.data.publication.status, 'scheduled');
    assert.equal((await stateOf(token)).data.messages.length, 0);

    // 模拟时间流逝：把发布时间拨到过去
    const pubRow = env.DB.tables.message_publications
      .find((r) => r.id === scheduled.data.publication.id);
    pubRow.publish_at = Date.now() - 1000;
    pubRow.expires_at = Date.now() + 60000;
    const due = await stateOf(token);
    assert.equal(due.data.messages.length, 1);

    // 过期后离开 state，签名随之变化
    pubRow.expires_at = Date.now() - 1000;
    const after = await stateOf(token, due.data.signature);
    assert.equal(after.data.changed, true);
    assert.equal(after.data.messages.length, 0);
    const detail = await call('GET', `/api/admin/messages/${pubRow.id}`, { cookie });
    assert.equal(detail.data.publication.status, 'expired');
  });

  test('read removes from state and is idempotent', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const created = await createMsg(cookie, { title: '看完点已读' });
    const id = created.data.publication.id;
    const auth = { Authorization: `Bearer ${token}` };

    const read = await call('POST', `/api/device/messages/${id}/read`, { headers: auth });
    assert.equal(read.status, 200);
    assert.equal(read.data.already_read, false);
    assert.equal((await stateOf(token)).data.messages.length, 0);

    const again = await call('POST', `/api/device/messages/${id}/read`, { headers: auth });
    assert.equal(again.status, 200);
    assert.equal(again.data.already_read, true);
    assert.equal(again.data.read_at, read.data.read_at);

    const detail = await call('GET', `/api/admin/messages/${id}`, { cookie });
    assert.equal(detail.data.publication.status, 'read');
    assert.equal(detail.data.publication.read_at, read.data.read_at);

    assert.equal((await call('POST', '/api/device/messages/nope/read', { headers: auth })).status, 404);
  });

  test('read rules: cancelled/scheduled 409, expired allowed', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const auth = { Authorization: `Bearer ${token}` };

    const cancelled = await createMsg(cookie, { title: '取消的' });
    await call('POST', `/api/admin/messages/${cancelled.data.publication.id}/cancel`, {
      cookie, headers: csrf,
    });
    assert.equal((await call('POST',
      `/api/device/messages/${cancelled.data.publication.id}/read`, { headers: auth })).status, 409);
    assert.equal((await stateOf(token)).data.messages.length, 0);

    const scheduled = await createMsg(cookie, {
      title: '还没到', publish_at: Date.now() + 3600000,
    });
    assert.equal((await call('POST',
      `/api/device/messages/${scheduled.data.publication.id}/read`, { headers: auth })).status, 409);

    const expiring = await createMsg(cookie, { title: '刚过期', duration_minutes: 5 });
    const row = env.DB.tables.message_publications
      .find((r) => r.id === expiring.data.publication.id);
    row.expires_at = Date.now() - 1000;
    const readExpired = await call('POST',
      `/api/device/messages/${row.id}/read`, { headers: auth });
    assert.equal(readExpired.status, 200);
  });

  test('cancel is idempotent and wins over read in derived status', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const created = await createMsg(cookie, { title: '先读后取消' });
    const id = created.data.publication.id;
    await call('POST', `/api/device/messages/${id}/read`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const cancelled = await call('POST', `/api/admin/messages/${id}/cancel`, {
      cookie, headers: csrf,
    });
    assert.equal(cancelled.data.publication.status, 'cancelled');
    const again = await call('POST', `/api/admin/messages/${id}/cancel`, {
      cookie, headers: csrf,
    });
    assert.equal(again.status, 200);
    assert.equal(again.data.publication.cancelled_at, cancelled.data.publication.cancelled_at);
  });

  test('republish creates fresh unread batch; editing it does not rewrite history', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const created = await createMsg(cookie, { title: '原消息' });
    const oldId = created.data.publication.id;
    await call('POST', `/api/device/messages/${oldId}/read`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal((await stateOf(token)).data.messages.length, 0);

    const republished = await call('POST', `/api/admin/messages/${oldId}/republish`, {
      cookie, headers: csrf, body: {},
    });
    assert.equal(republished.status, 201);
    assert.notEqual(republished.data.publication.id, oldId);
    assert.equal(republished.data.publication.status, 'active');
    const state = await stateOf(token);
    assert.equal(state.data.messages.length, 1);
    assert.equal(state.data.messages[0].publication_id, republished.data.publication.id);

    // 编辑新批次：写时复制，旧批次内容不变
    const patched = await call('PATCH', `/api/admin/messages/${republished.data.publication.id}`, {
      cookie, headers: csrf, body: { title: '改过的' },
    });
    assert.equal(patched.status, 200);
    const oldDetail = await call('GET', `/api/admin/messages/${oldId}`, { cookie });
    assert.equal(oldDetail.data.publication.title, '原消息');
    assert.equal(oldDetail.data.publication.status, 'read');
  });

  test('patch active changes signature; read/expired/cancelled not editable', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const created = await createMsg(cookie, { title: '编辑前' });
    const id = created.data.publication.id;
    const before = await stateOf(token);

    const patched = await call('PATCH', `/api/admin/messages/${id}`, {
      cookie, headers: csrf, body: { title: '编辑后', font_size: 'xl' },
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.data.publication.title, '编辑后');
    const after = await stateOf(token, before.data.signature);
    assert.equal(after.data.changed, true);
    assert.equal(after.data.messages[0].title, '编辑后');
    assert.equal(after.data.messages[0].font_size, 'xl');

    await call('POST', `/api/device/messages/${id}/read`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal((await call('PATCH', `/api/admin/messages/${id}`, {
      cookie, headers: csrf, body: { title: '再改' },
    })).status, 409);

    const cancelled = await createMsg(cookie, { title: '取消后' });
    await call('POST', `/api/admin/messages/${cancelled.data.publication.id}/cancel`, {
      cookie, headers: csrf,
    });
    assert.equal((await call('PATCH', `/api/admin/messages/${cancelled.data.publication.id}`, {
      cookie, headers: csrf, body: { title: '再改' },
    })).status, 409);
  });

  test('patch scheduled with publish_at null publishes immediately', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const created = await createMsg(cookie, {
      title: '预约改立即', publish_at: Date.now() + 3600000,
      expires_at: Date.now() + 7200000,
    });
    const id = created.data.publication.id;
    assert.equal(created.data.publication.status, 'scheduled');
    assert.equal((await stateOf(token)).data.messages.length, 0);

    const patched = await call('PATCH', `/api/admin/messages/${id}`, {
      cookie, headers: csrf, body: { publish_at: null },
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.data.publication.status, 'active');
    assert.ok(Math.abs(patched.data.publication.publish_at - Date.now()) < 5000);
    // 原过期时间保留且仍晚于新的发布时间
    assert.equal(patched.data.publication.expires_at, created.data.publication.expires_at);
    const state = await stateOf(token);
    assert.equal(state.data.messages.length, 1);
    assert.equal(state.data.messages[0].publication_id, id);

    // 显示中消息再传 publish_at: null 不再允许（发布时间不可改）
    assert.equal((await call('PATCH', `/api/admin/messages/${id}`, {
      cookie, headers: csrf, body: { publish_at: null },
    })).status, 400);

    // 改成立即时若过期时间已不晚于现在，拒绝且保持预约
    const bad = await createMsg(cookie, {
      title: '过期太早', publish_at: Date.now() + 3600000,
      expires_at: Date.now() + 7200000,
    });
    const badId = bad.data.publication.id;
    assert.equal((await call('PATCH', `/api/admin/messages/${badId}`, {
      cookie, headers: csrf,
      body: { publish_at: null, expires_at: Date.now() - 1000 },
    })).status, 400);
    const still = await call('GET', `/api/admin/messages/${badId}`, { cookie });
    assert.equal(still.data.publication.status, 'scheduled');

    // 创建时 publish_at: null 不合法（立即发布请不传）
    assert.equal((await createMsg(cookie, { title: 'x', publish_at: null })).status, 400);
  });

  test('list filters by derived status and paginates with cursor', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);
    const a = await createMsg(cookie, { title: 'A' });
    const b = await createMsg(cookie, { title: 'B' });
    await createMsg(cookie, { title: 'C 预约', publish_at: Date.now() + 3600000 });
    const d = await createMsg(cookie, { title: 'D 取消' });
    await call('POST', `/api/admin/messages/${d.data.publication.id}/cancel`, {
      cookie, headers: csrf,
    });
    await call('POST', `/api/device/messages/${a.data.publication.id}/read`, {
      headers: { Authorization: `Bearer ${token}` },
    });

    const all = await call('GET', '/api/admin/messages', { cookie });
    assert.equal(all.data.publications.length, 4);
    assert.equal(all.data.next_cursor, null);

    const active = await call('GET', '/api/admin/messages?status=active', { cookie });
    assert.deepEqual(active.data.publications.map((p) => p.title), ['B']);
    const read = await call('GET', '/api/admin/messages?status=read', { cookie });
    assert.deepEqual(read.data.publications.map((p) => p.title), ['A']);
    const scheduled = await call('GET', '/api/admin/messages?status=scheduled', { cookie });
    assert.equal(scheduled.data.publications.length, 1);
    const cancelledList = await call('GET', '/api/admin/messages?status=cancelled', { cookie });
    assert.equal(cancelledList.data.publications.length, 1);
    assert.equal((await call('GET', '/api/admin/messages?status=bogus', { cookie })).status, 400);

    const page1 = await call('GET', '/api/admin/messages?limit=3', { cookie });
    assert.equal(page1.data.publications.length, 3);
    assert.ok(page1.data.next_cursor);
    const page2 = await call('GET',
      `/api/admin/messages?limit=3&cursor=${encodeURIComponent(page1.data.next_cursor)}`, { cookie });
    assert.equal(page2.data.publications.length, 1);
    assert.equal(page2.data.next_cursor, null);
    const ids = [...page1.data.publications, ...page2.data.publications].map((p) => p.id);
    assert.equal(new Set(ids).size, 4);
    assert.ok(b.data.publication.id);
  });
});

describe('admin ui support (m4)', () => {
  test('bootstrap-status flips after bootstrap', async () => {
    const before = await call('GET', '/api/admin/bootstrap-status');
    assert.equal(before.status, 200);
    assert.deepEqual(before.data, { initialized: false });
    await bootstrapAndLogin();
    const after = await call('GET', '/api/admin/bootstrap-status');
    assert.deepEqual(after.data, { initialized: true });
  });

  test('settings city_name read/write with validation and auth', async () => {
    assert.equal((await call('GET', '/api/admin/settings')).status, 401);
    const cookie = await bootstrapAndLogin();
    const csrf = { 'X-Requested-With': 'fetch' };

    const initial = await call('GET', '/api/admin/settings', { cookie });
    assert.equal(initial.data.city_name, '广州');

    // 无 CSRF 头拒绝
    assert.equal((await call('PUT', '/api/admin/settings', {
      cookie, body: { city_name: '深圳' },
    })).status, 403);
    // 空/超长拒绝
    assert.equal((await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, body: { city_name: '  ' },
    })).status, 400);
    assert.equal((await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, body: { city_name: '城'.repeat(51) },
    })).status, 400);

    const put = await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, body: { city_name: ' 深圳 ' },
    });
    assert.equal(put.status, 200);
    assert.equal(put.data.city_name, '深圳');
    const reread = await call('GET', '/api/admin/settings', { cookie });
    assert.equal(reread.data.city_name, '深圳');

    // 再次写入走更新分支
    const put2 = await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, body: { city_name: '广州' },
    });
    assert.equal(put2.data.city_name, '广州');
  });

  test('non-api GET falls back to ASSETS, 404 JSON without it', async () => {
    const noAssets = await call('GET', '/');
    assert.equal(noAssets.status, 404);
    assert.equal(noAssets.data.error.code, 'not_found');

    env.ASSETS = {
      fetch: async (request) => new Response(`asset:${new URL(request.url).pathname}`, {
        status: 200,
        headers: { 'Content-Type': 'text/html' },
      }),
    };
    const response = await handleRequest(new Request(`${BASE}/messages`), env);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), 'asset:/messages');

    // API 路径不进 assets
    const api404 = await call('GET', '/api/nope');
    assert.equal(api404.status, 404);
    assert.equal(api404.data.error.code, 'not_found');
  });
});

describe('weather (m5)', () => {
  const csrf = { 'X-Requested-With': 'fetch' };

  function forecastPayload(temp = 28.4) {
    // hourly 降雨概率值=小时数，断言可验证取的是北京时间当前小时
    const beijingDate = new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
    return {
      current: {
        temperature_2m: temp, relative_humidity_2m: 71,
        apparent_temperature: 31.2, is_day: 1, weather_code: 2, uv_index: 5.6,
      },
      hourly: {
        time: Array.from({ length: 24 }, (_, h) => `${beijingDate}T${String(h).padStart(2, '0')}:00`),
        precipitation_probability: Array.from({ length: 24 }, (_, h) => h),
      },
      daily: {
        temperature_2m_max: [30.1], temperature_2m_min: [24.3],
      },
    };
  }

  // 假上游：按 URL 分发，记录调用；fail* 开关模拟上游故障。
  function fakeUpstream({ failForecast = false, failAir = false, failGeo = false, geoEmptyUnlessShi = false, temp = 28.4 } = {}) {
    const calls = [];
    const impl = async (url) => {
      calls.push(String(url));
      const respond = (ok, data) => ({ ok, status: ok ? 200 : 503, json: async () => data });
      if (String(url).includes('geocoding-api')) {
        if (failGeo) return respond(false, {});
        // 模拟 GeoNames 别名缺失：如「汕头」无结果、补「市」才有
        if (geoEmptyUnlessShi && !decodeURIComponent(String(url)).includes('市')) {
          return respond(true, {});
        }
        return respond(true, {
          results: [
            { name: '深圳', admin1: '广东', country: '中国', latitude: 22.5455, longitude: 114.0683, population: 123 },
            { name: '坏数据', latitude: 'x', longitude: 1 },
          ],
        });
      }
      if (String(url).includes('air-quality')) {
        if (failAir) throw new Error('air upstream down');
        return respond(true, { current: { us_aqi: 87 } });
      }
      if (failForecast) return respond(false, {});
      return respond(true, forecastPayload(temp));
    };
    impl.calls = calls;
    return impl;
  }

  async function pairDevice(cookie) {
    const pairing = await call('POST', '/api/device/pairings', { body: {} });
    await call('POST', '/api/admin/devices/claim', {
      cookie, headers: csrf,
      body: { code: pairing.data.code, device_name: '客厅 iPad' },
    });
    const claimed = await call('GET', `/api/device/pairings/${pairing.data.pairing_id}`, {
      headers: { 'X-Provisional-Secret': pairing.data.provisional_secret },
    });
    return claimed.data.device_token;
  }

  test('settings default Guangzhou trio, write/read lat-lon with validation', async () => {
    const cookie = await bootstrapAndLogin();
    const initial = await call('GET', '/api/admin/settings', { cookie });
    assert.deepEqual(initial.data, {
      city_name: '广州', latitude: 23.1291, longitude: 113.2644,
      paused_until: null, paused: false,
    });

    const put = await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf,
      body: { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 },
    });
    assert.equal(put.status, 200);
    assert.deepEqual(put.data, {
      city_name: '深圳', latitude: 22.5455, longitude: 114.0683,
      paused_until: null, paused: false,
    });
    const reread = await call('GET', '/api/admin/settings', { cookie });
    assert.deepEqual(reread.data, put.data);

    for (const bad of [
      { latitude: 91 }, { latitude: -90.1 }, { longitude: 181 },
      { latitude: '22.5' }, { longitude: null }, {},
    ]) {
      const res = await call('PUT', '/api/admin/settings', { cookie, headers: csrf, body: bad });
      assert.equal(res.status, 400, JSON.stringify(bad));
    }
    // 校验失败不改已存设置
    const after = await call('GET', '/api/admin/settings', { cookie });
    assert.deepEqual(after.data, put.data);
  });

  test('cities proxy: auth, param validation, field filtering, upstream 502', async () => {
    assert.equal((await call('GET', '/api/admin/cities?q=深圳')).status, 401);
    const cookie = await bootstrapAndLogin();
    assert.equal((await call('GET', '/api/admin/cities', { cookie })).status, 400);
    assert.equal((await call('GET', '/api/admin/cities?q=%20', { cookie })).status, 400);
    assert.equal((await call('GET', `/api/admin/cities?q=${'城'.repeat(51)}`, { cookie })).status, 400);

    env.WEATHER_FETCH = fakeUpstream();
    const ok = await call('GET', '/api/admin/cities?q=深圳', { cookie });
    assert.equal(ok.status, 200);
    assert.deepEqual(ok.data, [{
      name: '深圳', admin1: '广东', country: '中国',
      latitude: 22.5455, longitude: 114.0683,
    }]);
    assert.match(env.WEATHER_FETCH.calls[0], /geocoding-api\.open-meteo\.com/);
    assert.match(env.WEATHER_FETCH.calls[0], /language=zh/);

    // 原词无结果时自动补「市」重试
    env.WEATHER_FETCH = fakeUpstream({ geoEmptyUnlessShi: true });
    const retried = await call('GET', '/api/admin/cities?q=汕头', { cookie });
    assert.equal(retried.status, 200);
    assert.equal(retried.data.length, 1);
    assert.equal(env.WEATHER_FETCH.calls.length, 2);
    assert.match(decodeURIComponent(env.WEATHER_FETCH.calls[1]), /name=汕头市/);

    env.WEATHER_FETCH = fakeUpstream({ failGeo: true });
    const bad = await call('GET', '/api/admin/cities?q=深圳', { cookie });
    assert.equal(bad.status, 502);
    assert.equal(bad.data.error.code, 'upstream_error');
  });

  test('refresh stores normalized cache; get weather; state carries weather and signature follows fetched_at', async () => {
    const cookie = await bootstrapAndLogin();
    const token = await pairDevice(cookie);

    const empty = await call('GET', '/api/admin/weather', { cookie });
    assert.equal(empty.status, 200);
    assert.equal(empty.data.weather, null);

    const before = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(before.data.weather, null);
    assert.deepEqual(before.data.settings, { city_name: '广州', latitude: 23.1291, longitude: 113.2644 });

    env.WEATHER_FETCH = fakeUpstream();
    // 无 CSRF 头拒绝
    assert.equal((await call('POST', '/api/admin/weather/refresh', { cookie })).status, 403);
    const refreshed = await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.data.refreshed, true);
    assert.equal(refreshed.data.weather.city_name, '广州');
    assert.equal(refreshed.data.weather.temperature, 28.4);
    assert.equal(refreshed.data.weather.weather_code, 2);
    assert.equal(refreshed.data.weather.humidity, 71);
    assert.equal(refreshed.data.weather.temp_max, 30.1);
    // 降雨概率=北京时间当前小时值（假数据值=小时数）
    assert.equal(refreshed.data.weather.precipitation_probability,
      new Date(Date.now() + 8 * 3600 * 1000).getUTCHours());
    assert.equal(refreshed.data.weather.us_aqi, 87);
    assert.ok(refreshed.data.weather.fetched_at > 0);
    // 上游参数口径
    assert.match(env.WEATHER_FETCH.calls[0], /api\.open-meteo\.com\/v1\/forecast/);
    assert.match(env.WEATHER_FETCH.calls[0], /timezone=Asia%2FShanghai/);
    assert.match(env.WEATHER_FETCH.calls[1], /air-quality-api\.open-meteo\.com/);
    assert.match(env.WEATHER_FETCH.calls[1], /current=us_aqi/);

    const after = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(after.data.weather.temperature, 28.4);
    assert.notEqual(after.data.signature, before.data.signature);
    const unchanged = await call(
      'GET', `/api/device/state?since=${encodeURIComponent(after.data.signature)}`,
      { headers: { Authorization: `Bearer ${token}` } },
    );
    assert.equal(unchanged.data.changed, false);

    // fetched_at 变化（模拟下一小时 cron）→ 签名变化
    await refreshWeather(env, Date.now() + 60 * 60 * 1000, fakeUpstream({ temp: 29 }));
    const next = await call(
      'GET', `/api/device/state?since=${encodeURIComponent(after.data.signature)}`,
      { headers: { Authorization: `Bearer ${token}` } },
    );
    assert.equal(next.data.changed, true);
    assert.equal(next.data.weather.temperature, 29);
  });

  test('manual refresh rate limited within 5 minutes, bypassed after city change', async () => {
    const cookie = await bootstrapAndLogin();
    env.WEATHER_FETCH = fakeUpstream();
    const first = await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });
    assert.equal(first.data.refreshed, true);
    const callsAfterFirst = env.WEATHER_FETCH.calls.length;

    const second = await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });
    assert.equal(second.status, 200);
    assert.equal(second.data.refreshed, false);
    assert.equal(second.data.reason, 'rate_limited');
    assert.equal(second.data.weather.temperature, 28.4);
    assert.equal(env.WEATHER_FETCH.calls.length, callsAfterFirst);

    // 换城市后缓存坐标不一致，不受限流，立即抓新城市
    await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf,
      body: { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 },
    });
    const third = await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });
    assert.equal(third.data.refreshed, true);
    assert.equal(third.data.weather.city_name, '深圳');
    assert.ok(env.WEATHER_FETCH.calls.length > callsAfterFirst);
  });

  test('forecast failure keeps old cache; AQI failure stores weather with null aqi', async () => {
    const cookie = await bootstrapAndLogin();
    env.WEATHER_FETCH = fakeUpstream();
    await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });

    // forecast 挂：手动刷新 502，旧缓存保留、status=error
    // （先把 fetched_at 拨旧绕过限流）
    env.DB.table('weather_cache')[0].fetched_at = Date.now() - 10 * 60 * 1000;
    env.WEATHER_FETCH = fakeUpstream({ failForecast: true });
    const failed = await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });
    assert.equal(failed.status, 502);
    const kept = await call('GET', '/api/admin/weather', { cookie });
    assert.equal(kept.data.weather.temperature, 28.4);
    assert.equal(kept.data.status, 'error');
    assert.ok(kept.data.error);

    // AQI 挂：新天气照存，us_aqi=null，status 回 ok
    env.WEATHER_FETCH = fakeUpstream({ failAir: true, temp: 27 });
    const partial = await call('POST', '/api/admin/weather/refresh', { cookie, headers: csrf });
    assert.equal(partial.status, 200);
    assert.equal(partial.data.weather.temperature, 27);
    assert.equal(partial.data.weather.us_aqi, null);
    assert.equal(partial.data.status, 'ok');
  });

  test('scheduled handler refreshes cache and swallows upstream failure', async () => {
    env.WEATHER_FETCH = fakeUpstream();
    await scheduled({}, env, {});
    assert.equal(env.DB.table('weather_cache').length, 1);
    assert.equal(env.DB.table('weather_cache')[0].status, 'ok');

    env.WEATHER_FETCH = fakeUpstream({ failForecast: true });
    await scheduled({}, env, {}); // 不抛错
    const row = env.DB.table('weather_cache')[0];
    assert.equal(row.status, 'error');
    assert.match(row.payload_json, /28\.4/);
  });
});

describe('reminders (phase 2)', () => {
  const csrf = { 'X-Requested-With': 'fetch' };
  // 北京时间某日中午的 epoch ms（UTC+8，UTC 04:00 = 北京 12:00）
  const bj = (y, m, d) => Date.UTC(y, m - 1, d, 4, 0, 0);

  async function loginAt(now) {
    const boot = await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
      headers: { 'X-Setup-Token': SETUP_TOKEN },
      now,
    });
    assert.equal(boot.status, 201);
    const login = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD }, now,
    });
    assert.equal(login.status, 200);
    return sessionCookieFrom(login);
  }

  async function pairDeviceAt(cookie, now) {
    const pairing = await call('POST', '/api/device/pairings', { body: {}, now });
    assert.equal(pairing.status, 201);
    await call('POST', '/api/admin/devices/claim', {
      cookie, headers: csrf, now,
      body: { code: pairing.data.code, device_name: '客厅 iPad' },
    });
    const status = await call(
      'GET', `/api/device/pairings/${pairing.data.pairing_id}`,
      { headers: { 'X-Provisional-Secret': pairing.data.provisional_secret }, now },
    );
    assert.equal(status.data.status, 'claimed');
    return status.data.device_token;
  }

  test('lunar conversion matches known dates and qingming formula', async () => {
    const { lunarToSolar, solarToLunar, qingmingDay } = await import('../src/lunar.js');
    const fmt = (s) => `${s.y}-${String(s.m).padStart(2, '0')}-${String(s.d).padStart(2, '0')}`;
    assert.equal(fmt(lunarToSolar(2026, 1, 1)), '2026-02-17'); // 2026 春节
    assert.equal(fmt(lunarToSolar(2025, 1, 1)), '2025-01-29'); // 2025 春节
    assert.equal(fmt(lunarToSolar(2024, 1, 1)), '2024-02-10'); // 2024 春节
    assert.equal(fmt(lunarToSolar(2026, 8, 15)), '2026-09-25'); // 2026 中秋
    assert.equal(fmt(lunarToSolar(2025, 8, 15)), '2025-10-06'); // 2025 中秋
    assert.equal(fmt(lunarToSolar(2023, 2, 1, true)), '2023-03-22'); // 2023 闰二月初一
    assert.equal(fmt(lunarToSolar(2025, 6, 1, true)), '2025-07-25'); // 2025 闰六月初一
    assert.deepEqual(solarToLunar({ y: 2026, m: 2, d: 17 }),
      { year: 2026, month: 1, day: 1, isLeap: false });
    assert.deepEqual(solarToLunar({ y: 2025, m: 7, d: 25 }),
      { year: 2025, month: 6, day: 1, isLeap: true });
    assert.equal(qingmingDay(2025), 4);
    assert.equal(qingmingDay(2026), 5);
  });

  test('occurrence rules: feb29, lunar month-end, leap month fallback, nth weekday, once past', async () => {
    const now = bj(2026, 1, 1);
    const cookie = await loginAt(now);
    const create = async (body) => {
      const res = await call('POST', '/api/admin/reminders', {
        cookie, headers: csrf, body, now,
      });
      assert.equal(res.status, 201, JSON.stringify(res.data));
      return res.data;
    };
    // 腊月三十：2025 腊月小月（29 天）-> 除夕 2026-02-16
    const laba30 = await create({
      title: '腊月三十生日', kind: 'birthday', calendar_type: 'lunar_yearly',
      month: 12, day: 30, start_year: 1990,
    });
    assert.equal(laba30.next_occurrence_date, '2026-02-16');
    assert.equal(laba30.age_text, '满 35 岁'); // 农历 2025 年，2025-1990
    // 闰六月初一：2026 无闰六月 -> 按正六月初一 2026-07-14
    const leapBirthday = await create({
      title: '闰六月生日', kind: 'birthday', calendar_type: 'lunar_yearly',
      month: 6, day: 1, is_leap_month: true,
    });
    assert.equal(leapBirthday.next_occurrence_date, '2026-07-14');
    // 母亲节 2026-05-10
    const mothers = await create({
      title: '母亲节', kind: 'festival', calendar_type: 'nth_weekday',
      month: 5, nth: 2, weekday: 0,
    });
    assert.equal(mothers.next_occurrence_date, '2026-05-10');
    // once 已过 -> 无下一次
    const past = await create({
      title: '已过的一次性', calendar_type: 'once', once_date: '2025-12-31',
    });
    assert.equal(past.next_occurrence_date, null);
    assert.equal(past.days_until, null);

    // 2/29 生日：2027 非闰年按 2/28（在 2027-02-01 看）
    const feb29 = await create({
      title: '闰日生日', kind: 'birthday', calendar_type: 'solar_yearly',
      month: 2, day: 29, start_year: 2000,
    });
    const relogin = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD }, now: bj(2027, 2, 1),
    });
    const list2027 = await call('GET', '/api/admin/reminders', {
      cookie: sessionCookieFrom(relogin), now: bj(2027, 2, 1),
    });
    const feb29Next = list2027.data.reminders.find((r) => r.id === feb29.id);
    assert.equal(feb29Next.next_occurrence_date, '2027-02-28');
    assert.equal(feb29Next.age_text, '满 27 岁');
    // 纪念日文案
    const anniversary = await create({
      title: '结婚纪念日', kind: 'anniversary', calendar_type: 'solar_yearly',
      month: 6, day: 1, start_year: 2020,
    });
    assert.equal(anniversary.next_occurrence_date, '2026-06-01');
    assert.equal(anniversary.age_text, '第 6 年');
  });

  test('crud validation, patch, delete', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    assert.equal((await call('GET', '/api/admin/reminders')).status, 401);
    const badBodies = [
      { title: '', calendar_type: 'solar_yearly', month: 1, day: 1 },
      { title: 'x'.repeat(41), calendar_type: 'solar_yearly', month: 1, day: 1 },
      { title: 'a', calendar_type: 'solar_yearly', month: 2, day: 30 },
      { title: 'a', calendar_type: 'solar_yearly', month: 4, day: 31 },
      { title: 'a', calendar_type: 'lunar_yearly', month: 13, day: 1 },
      { title: 'a', calendar_type: 'lunar_yearly', month: 1, day: 31 },
      { title: 'a', calendar_type: 'once', once_date: '2026-02-30' },
      { title: 'a', calendar_type: 'once', once_date: '2026/01/01' },
      { title: 'a', calendar_type: 'nth_weekday', month: 5, nth: 6, weekday: 0 },
      { title: 'a', calendar_type: 'nth_weekday', month: 5, nth: 2, weekday: 7 },
      { title: 'a', calendar_type: 'solar_yearly', month: 1, day: 1, advance_days: 31 },
      { title: 'a', calendar_type: 'solar_yearly', month: 1, day: 1, start_year: 1800 },
      { title: 'a', calendar_type: 'qingming' },
      { title: 'a', calendar_type: 'weekly' },
      { title: 'a', kind: 'party', calendar_type: 'solar_yearly', month: 1, day: 1 },
    ];
    for (const body of badBodies) {
      const res = await call('POST', '/api/admin/reminders', {
        cookie, headers: csrf, body, now,
      });
      assert.equal(res.status, 400, JSON.stringify(body));
    }
    // 无 CSRF 头拒绝
    assert.equal((await call('POST', '/api/admin/reminders', {
      cookie, now,
      body: { title: 'a', calendar_type: 'solar_yearly', month: 1, day: 1 },
    })).status, 403);

    const created = await call('POST', '/api/admin/reminders', {
      cookie, headers: csrf, now,
      body: {
        title: '妈妈生日', kind: 'birthday', calendar_type: 'solar_yearly',
        month: 12, day: 20, start_year: 1960, advance_days: 7,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.next_occurrence_date, '2026-12-20');
    assert.equal(created.data.days_until, 4);
    assert.equal(created.data.age_text, '满 66 岁');

    const patched = await call('PATCH', `/api/admin/reminders/${created.data.id}`, {
      cookie, headers: csrf, now, body: { advance_days: 3 },
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.data.advance_days, 3);
    assert.equal(patched.data.title, '妈妈生日');

    assert.equal((await call('PATCH', '/api/admin/reminders/nope', {
      cookie, headers: csrf, now, body: { advance_days: 1 },
    })).status, 404);

    const deleted = await call('DELETE', `/api/admin/reminders/${created.data.id}`, {
      cookie, headers: csrf, now,
    });
    assert.equal(deleted.status, 200);
    const list = await call('GET', '/api/admin/reminders', { cookie, now });
    assert.equal(list.data.reminders.length, 0);
  });

  test('advance window, state signature, read idempotent and next year reappears', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    const token = await pairDeviceAt(cookie, now);
    const auth = { Authorization: `Bearer ${token}` };
    const stateAt = (at, since) => call(
      'GET', `/api/device/state${since ? `?since=${since}` : ''}`,
      { headers: auth, now: at },
    );

    const created = await call('POST', '/api/admin/reminders', {
      cookie, headers: csrf, now,
      body: {
        title: '妈妈生日', kind: 'birthday', calendar_type: 'solar_yearly',
        month: 12, day: 20, start_year: 1960, advance_days: 3,
      },
    });
    const id = created.data.id;

    // 12-16：还有 4 天，超出 advance 3，不进 state
    let state = await stateAt(now);
    assert.deepEqual(state.data.reminders, []);
    const sigBefore = state.data.signature;
    // 同一天无变化：changed:false
    state = await stateAt(now, sigBefore);
    assert.equal(state.data.changed, false);

    // 12-17：进入提前窗口，签名变化
    state = await stateAt(bj(2026, 12, 17), sigBefore);
    assert.equal(state.data.changed, true);
    assert.equal(state.data.reminders.length, 1);
    assert.deepEqual(state.data.reminders[0], {
      id, title: '妈妈生日', kind: 'birthday',
      occurrence_date: '2026-12-20', days_until: 3,
      age_text: '满 66 岁', is_today: false,
    });
    const sigInWindow = state.data.signature;

    // 当天 is_today，跨天签名变化
    state = await stateAt(bj(2026, 12, 20), sigInWindow);
    assert.equal(state.data.changed, true);
    assert.equal(state.data.reminders[0].is_today, true);
    assert.equal(state.data.reminders[0].days_until, 0);

    // 已读后消失，重复已读幂等
    const read = await call('POST', `/api/device/reminders/${id}/read`, {
      headers: auth, now: bj(2026, 12, 20),
      body: { occurrence_date: '2026-12-20' },
    });
    assert.equal(read.status, 200);
    assert.equal(read.data.already_read, false);
    const readAgain = await call('POST', `/api/device/reminders/${id}/read`, {
      headers: auth, now: bj(2026, 12, 20),
      body: { occurrence_date: '2026-12-20' },
    });
    assert.equal(readAgain.data.already_read, true);
    assert.equal(readAgain.data.read_at, read.data.read_at);
    state = await stateAt(bj(2026, 12, 20));
    assert.deepEqual(state.data.reminders, []);

    // 下一年同一窗口照常出现
    state = await stateAt(bj(2027, 12, 18));
    assert.equal(state.data.reminders.length, 1);
    assert.equal(state.data.reminders[0].occurrence_date, '2027-12-20');
    assert.equal(state.data.reminders[0].age_text, '满 67 岁');

    // 已读校验：坏日期 400、提醒不存在 404、无令牌 401
    assert.equal((await call('POST', `/api/device/reminders/${id}/read`, {
      headers: auth, now, body: { occurrence_date: '20/12/2026' },
    })).status, 400);
    assert.equal((await call('POST', '/api/device/reminders/nope/read', {
      headers: auth, now, body: { occurrence_date: '2026-12-20' },
    })).status, 404);
    assert.equal((await call('POST', `/api/device/reminders/${id}/read`, {
      now, body: { occurrence_date: '2026-12-20' },
    })).status, 401);

    // enabled=false 不进 state（跨年后会话已过期，先重新登录）
    const relogin = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD }, now: bj(2027, 12, 18),
    });
    const cookie2027 = sessionCookieFrom(relogin);
    const patchedOff = await call('PATCH', `/api/admin/reminders/${id}`, {
      cookie: cookie2027, headers: csrf, now: bj(2027, 12, 18),
      body: { enabled: false },
    });
    assert.equal(patchedOff.status, 200);
    state = await stateAt(bj(2027, 12, 18));
    assert.deepEqual(state.data.reminders, []);
  });

  test('presets: list, enable dedupes, disable, eve and qingming dates', async () => {
    const now = bj(2026, 1, 1);
    const cookie = await loginAt(now);
    const token = await pairDeviceAt(cookie, now);

    let presets = await call('GET', '/api/admin/reminders/presets', { cookie, now });
    assert.equal(presets.status, 200);
    assert.equal(presets.data.presets.length, 19);
    const eve = presets.data.presets.find((p) => p.key === 'new_year_eve');
    assert.equal(eve.enabled, false);
    assert.equal(eve.next_occurrence_date, '2026-02-16'); // 2025 腊月廿九
    const qingming = presets.data.presets.find((p) => p.key === 'qingming');
    assert.equal(qingming.next_occurrence_date, '2026-04-05');
    const spring = presets.data.presets.find((p) => p.key === 'spring_festival');
    assert.equal(spring.next_occurrence_date, '2026-02-17');

    const enabled = await call(
      'POST', '/api/admin/reminders/presets/spring_festival/enable',
      { cookie, headers: csrf, now, body: { advance_days: 7 } },
    );
    assert.equal(enabled.status, 200);
    assert.equal(enabled.data.preset_key, 'spring_festival');
    assert.equal(enabled.data.advance_days, 7);
    // 重复启用不产生第二行
    const again = await call(
      'POST', '/api/admin/reminders/presets/spring_festival/enable',
      { cookie, headers: csrf, now, body: {} },
    );
    assert.equal(again.data.id, enabled.data.id);
    assert.equal(env.DB.table('reminders').length, 1);

    // 春节提前窗口内进 state（2026-02-15，还有 2 天）
    let state = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${token}` }, now: bj(2026, 2, 15),
    });
    assert.equal(state.data.reminders.length, 1);
    assert.equal(state.data.reminders[0].title, '春节');
    assert.equal(state.data.reminders[0].days_until, 2);

    // 停用后不进 state，预置列表显示未启用；未知预置 404
    const disabled = await call(
      'POST', '/api/admin/reminders/presets/spring_festival/disable',
      { cookie, headers: csrf, now },
    );
    assert.equal(disabled.data.enabled, false);
    state = await call('GET', '/api/device/state', {
      headers: { Authorization: `Bearer ${token}` }, now: bj(2026, 2, 15),
    });
    assert.deepEqual(state.data.reminders, []);
    presets = await call('GET', '/api/admin/reminders/presets', { cookie, now });
    assert.equal(
      presets.data.presets.find((p) => p.key === 'spring_festival').enabled, false,
    );
    assert.equal((await call(
      'POST', '/api/admin/reminders/presets/nope/enable',
      { cookie, headers: csrf, now, body: {} },
    )).status, 404);
    // 从未启用过的预置停用幂等成功
    assert.equal((await call(
      'POST', '/api/admin/reminders/presets/christmas/disable',
      { cookie, headers: csrf, now },
    )).status, 200);
  });
});

describe('pause, backup, logs (phase 3)', () => {
  const csrf = { 'X-Requested-With': 'fetch' };
  const bj = (y, m, d, h = 4) => Date.UTC(y, m - 1, d, h, 0, 0);

  async function loginAt(now) {
    const boot = await call('POST', '/api/admin/bootstrap', {
      body: { password: PASSWORD },
      headers: { 'X-Setup-Token': SETUP_TOKEN },
      now,
    });
    assert.equal(boot.status, 201);
    const login = await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: PASSWORD }, now,
    });
    assert.equal(login.status, 200);
    return sessionCookieFrom(login);
  }

  async function pairDeviceAt(cookie, now) {
    const pairing = await call('POST', '/api/device/pairings', { body: {}, now });
    assert.equal(pairing.status, 201);
    await call('POST', '/api/admin/devices/claim', {
      cookie, headers: csrf, now,
      body: { code: pairing.data.code, device_name: '客厅 iPad' },
    });
    const status = await call(
      'GET', `/api/device/pairings/${pairing.data.pairing_id}`,
      { headers: { 'X-Provisional-Secret': pairing.data.provisional_secret }, now },
    );
    assert.equal(status.data.status, 'claimed');
    return status.data.device_token;
  }

  const stateAt = (token, now, since) => call(
    'GET',
    since ? `/api/device/state?since=${encodeURIComponent(since)}` : '/api/device/state',
    { headers: { Authorization: `Bearer ${token}` }, now },
  );

  test('pause hides messages/reminders, signature changes, read still works, expiry auto-resumes', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    const token = await pairDeviceAt(cookie, now);
    const msg = await call('POST', '/api/admin/messages', {
      cookie, headers: csrf, now, body: { title: '暂停测试' },
    });
    assert.equal(msg.status, 201);
    const reminder = await call('POST', '/api/admin/reminders', {
      cookie, headers: csrf, now,
      body: { title: '今天提醒', calendar_type: 'once', once_date: '2026-12-16' },
    });
    assert.equal(reminder.status, 201);

    const before = await stateAt(token, now);
    assert.equal(before.data.paused, false);
    assert.equal(before.data.messages.length, 1);
    assert.equal(before.data.reminders.length, 1);

    // 恢复时间必须是未来
    assert.equal((await call('POST', '/api/admin/pause', {
      cookie, headers: csrf, now, body: { until: now - 1000 },
    })).status, 400);
    assert.equal((await call('POST', '/api/admin/pause', {
      cookie, headers: csrf, now, body: { until: 'tomorrow' },
    })).status, 400);

    const until = now + 60 * 60 * 1000;
    const paused = await call('POST', '/api/admin/pause', {
      cookie, headers: csrf, now, body: { until },
    });
    assert.deepEqual(paused.data, { paused: true, paused_until: until });
    const settings = await call('GET', '/api/admin/settings', { cookie, now });
    assert.equal(settings.data.paused, true);
    assert.equal(settings.data.paused_until, until);

    const during = await stateAt(token, now, before.data.signature);
    assert.equal(during.data.changed, true);
    assert.equal(during.data.paused, true);
    assert.equal(during.data.paused_until, until);
    assert.deepEqual(during.data.messages, []);
    assert.deepEqual(during.data.reminders, []);
    assert.ok('weather' in during.data);

    // 暂停期间已读仍可执行
    const read = await call(
      'POST', `/api/device/messages/${msg.data.publication.id}/read`,
      { headers: { Authorization: `Bearer ${token}` }, now },
    );
    assert.equal(read.status, 200);

    // 到期自动恢复：消息已读不再显示，提醒回来
    const after = await stateAt(token, until + 1000, during.data.signature);
    assert.equal(after.data.changed, true);
    assert.equal(after.data.paused, false);
    assert.equal(after.data.paused_until, null);
    assert.deepEqual(after.data.messages, []);
    assert.equal(after.data.reminders.length, 1);

    // 无限期暂停 + 手动恢复
    const indefinite = await call('POST', '/api/admin/pause', {
      cookie, headers: csrf, now, body: { until: null },
    });
    assert.equal(indefinite.data.paused, true);
    assert.ok(indefinite.data.paused_until > now + 365 * 24 * 3600 * 1000);
    const resumed = await call('POST', '/api/admin/resume', {
      cookie, headers: csrf, now, body: {},
    });
    assert.deepEqual(resumed.data, { paused: false, paused_until: null });
    const finalState = await stateAt(token, now);
    assert.equal(finalState.data.paused, false);
    assert.equal(finalState.data.reminders.length, 1);
  });

  test('backup export has no sensitive fields; restore round-trip; device token invalidated', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    const token = await pairDeviceAt(cookie, now);
    await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, now,
      body: { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 },
    });
    const msg = await call('POST', '/api/admin/messages', {
      cookie, headers: csrf, now, body: { title: '备份消息', body: '正文' },
    });
    await call('POST', '/api/admin/reminders/presets/spring_festival/enable', {
      cookie, headers: csrf, now, body: { advance_days: 3 },
    });
    const reminder = await call('POST', '/api/admin/reminders', {
      cookie, headers: csrf, now,
      body: {
        title: '妈妈生日', kind: 'birthday', calendar_type: 'lunar_yearly',
        month: 8, day: 15, start_year: 1960, advance_days: 7,
      },
    });
    assert.equal(reminder.status, 201);

    const exported = await call('GET', '/api/admin/backup', { cookie, now });
    assert.equal(exported.status, 200);
    assert.match(exported.headers.get('Content-Disposition'), /attachment; filename="ipad-clock-backup-\d{8}-\d{4}\.json"/);
    const backup = exported.data;
    assert.equal(backup.version, 1);
    assert.equal(backup.settings.city_name, '深圳');
    assert.equal(backup.message_publications.length, 1);
    assert.equal(backup.reminders.length, 2);
    assert.equal(backup.devices.length, 1);
    assert.deepEqual(Object.keys(backup.devices[0]).sort(),
      ['created_at', 'id', 'last_seen_at', 'name', 'status']);
    const serialized = JSON.stringify(backup);
    for (const secret of ['token_hash', 'password_hash', 'password_salt', 'provisional_secret', SETUP_TOKEN]) {
      assert.ok(!serialized.includes(secret), `backup must not contain ${secret}`);
    }

    // 改动数据后恢复，数据应回来
    await call('DELETE', `/api/admin/reminders/${reminder.data.id}`, {
      cookie, headers: csrf, now,
    });
    await call('POST', `/api/admin/messages/${msg.data.publication.id}/cancel`, {
      cookie, headers: csrf, now, body: {},
    });
    await call('POST', '/api/admin/messages', {
      cookie, headers: csrf, now, body: { title: '恢复前的新消息' },
    });
    await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, now,
      body: { city_name: '北京', latitude: 39.9, longitude: 116.4 },
    });

    const restored = await call('POST', '/api/admin/restore', {
      cookie, headers: csrf, now, body: backup,
    });
    assert.equal(restored.status, 200, JSON.stringify(restored.data));
    assert.deepEqual(restored.data.counts, { messages: 1, reminders: 2, devices: 1 });

    const messages = await call('GET', '/api/admin/messages', { cookie, now });
    assert.equal(messages.data.publications.length, 1);
    assert.equal(messages.data.publications[0].title, '备份消息');
    assert.equal(messages.data.publications[0].status, 'active');
    const reminders = await call('GET', '/api/admin/reminders', { cookie, now });
    assert.equal(reminders.data.reminders.length, 2);
    const settings = await call('GET', '/api/admin/settings', { cookie, now });
    assert.equal(settings.data.city_name, '深圳');
    // 管理员会话不受恢复影响；旧设备令牌失效
    assert.equal((await call('GET', '/api/admin/me', { cookie, now })).status, 200);
    assert.equal((await stateAt(token, now)).status, 401);
    const devices = await call('GET', '/api/admin/devices', { cookie, now });
    assert.equal(devices.data.devices.length, 1);
    assert.equal(devices.data.devices[0].name, '客厅 iPad');
  });

  test('invalid backup rejected and existing data untouched', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    await call('POST', '/api/admin/messages', {
      cookie, headers: csrf, now, body: { title: '原有消息' },
    });
    const exported = await call('GET', '/api/admin/backup', { cookie, now });
    const good = exported.data;

    const variants = [
      { ...good, version: 2 },
      { ...good, messages: null },
      { ...good, settings: { ...good.settings, latitude: 999 } },
      {
        ...good,
        message_publications: good.message_publications.map(
          (row) => ({ ...row, message_id: 'missing' }),
        ),
      },
      {
        ...good,
        reminders: [
          ...good.reminders,
          {
            id: 'r1', title: '春节', kind: 'festival', calendar_type: 'lunar_yearly',
            month: 1, day: 1, is_leap_month: 0, nth: null, weekday: null,
            once_date: null, start_year: null, advance_days: 0,
            preset_key: 'spring_festival', enabled: 1,
            created_at: now, updated_at: now,
          },
          {
            id: 'r2', title: '春节2', kind: 'festival', calendar_type: 'lunar_yearly',
            month: 1, day: 1, is_leap_month: 0, nth: null, weekday: null,
            once_date: null, start_year: null, advance_days: 0,
            preset_key: 'spring_festival', enabled: 1,
            created_at: now, updated_at: now,
          },
        ],
      },
      { ...good, messages: Array.from({ length: 10001 }, (_, i) => ({ id: `m${i}` })) },
      { version: 1 },
    ];
    for (const body of variants) {
      const res = await call('POST', '/api/admin/restore', {
        cookie, headers: csrf, now, body,
      });
      assert.equal(res.status, 400, JSON.stringify(res.data));
      assert.equal(res.data.error.code, 'invalid_backup');
    }
    const messages = await call('GET', '/api/admin/messages', { cookie, now });
    assert.equal(messages.data.publications.length, 1);
    assert.equal(messages.data.publications[0].title, '原有消息');
  });

  test('audit logs record actions, filter and paginate', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    // 登录失败
    await call('POST', '/api/admin/login', {
      body: { username: 'admin', password: 'wrong-password' }, now,
    });
    const token = await pairDeviceAt(cookie, now);
    assert.ok(token);
    const devices = await call('GET', '/api/admin/devices', { cookie, now });
    const deviceId = devices.data.devices[0].id;
    await call('POST', `/api/admin/devices/${deviceId}/disable`, { cookie, headers: csrf, now, body: {} });
    await call('POST', `/api/admin/devices/${deviceId}/enable`, { cookie, headers: csrf, now, body: {} });

    const msg = await call('POST', '/api/admin/messages', {
      cookie, headers: csrf, now, body: { title: '日志消息' },
    });
    const pubId = msg.data.publication.id;
    await call('PATCH', `/api/admin/messages/${pubId}`, {
      cookie, headers: csrf, now, body: { title: '日志消息改' },
    });
    await call('POST', `/api/admin/messages/${pubId}/republish`, {
      cookie, headers: csrf, now, body: {},
    });
    await call('POST', `/api/admin/messages/${pubId}/cancel`, {
      cookie, headers: csrf, now, body: {},
    });

    const reminder = await call('POST', '/api/admin/reminders', {
      cookie, headers: csrf, now,
      body: { title: '日志提醒', calendar_type: 'solar_yearly', month: 1, day: 1 },
    });
    await call('PATCH', `/api/admin/reminders/${reminder.data.id}`, {
      cookie, headers: csrf, now, body: { advance_days: 5 },
    });
    await call('DELETE', `/api/admin/reminders/${reminder.data.id}`, {
      cookie, headers: csrf, now,
    });
    await call('POST', '/api/admin/reminders/presets/christmas/enable', {
      cookie, headers: csrf, now, body: {},
    });
    await call('POST', '/api/admin/reminders/presets/christmas/disable', {
      cookie, headers: csrf, now, body: {},
    });

    await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, now,
      body: { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 },
    });
    await call('POST', '/api/admin/pause', { cookie, headers: csrf, now, body: {} });
    await call('POST', '/api/admin/resume', { cookie, headers: csrf, now, body: {} });
    const exported = await call('GET', '/api/admin/backup', { cookie, now });
    await call('POST', '/api/admin/restore', {
      cookie, headers: csrf, now, body: exported.data,
    });
    await call('POST', '/api/admin/change-password', {
      cookie, headers: csrf, now,
      body: { current_password: PASSWORD, new_password: 'new-password-123' },
    });
    env.WEATHER_FETCH = async () => ({ ok: false, status: 503, json: async () => ({}) });
    await assert.rejects(() => refreshWeather(env, now));

    const logs = await call('GET', '/api/admin/logs?limit=100', { cookie, now });
    assert.equal(logs.status, 200);
    const types = new Set(logs.data.logs.map((log) => log.type));
    for (const type of [
      'login_success', 'login_failure', 'password_change',
      'message_create', 'message_update', 'message_cancel', 'message_republish',
      'reminder_create', 'reminder_update', 'reminder_delete',
      'preset_enable', 'preset_disable',
      'device_claim', 'device_disable', 'device_enable',
      'settings_update', 'pause', 'resume',
      'backup_export', 'restore', 'weather_refresh_failed',
    ]) {
      assert.ok(types.has(type), `missing log type ${type}`);
    }
    // 详情不含密码
    assert.ok(!JSON.stringify(logs.data).includes(PASSWORD));
    assert.ok(!JSON.stringify(logs.data).includes('new-password-123'));

    // 类型筛选 + 分页
    const filtered = await call('GET', '/api/admin/logs?type=pause', { cookie, now });
    assert.ok(filtered.data.logs.length >= 1);
    assert.ok(filtered.data.logs.every((log) => log.type === 'pause'));
    assert.equal((await call('GET', '/api/admin/logs?type=nope', { cookie, now })).status, 400);

    const page1 = await call('GET', '/api/admin/logs?limit=2', { cookie, now });
    assert.equal(page1.data.logs.length, 2);
    assert.ok(page1.data.next_cursor);
    const page2 = await call(
      'GET', `/api/admin/logs?limit=2&cursor=${encodeURIComponent(page1.data.next_cursor)}`,
      { cookie, now },
    );
    assert.equal(page2.data.logs.length, 2);
    const ids = new Set([...page1.data.logs, ...page2.data.logs].map((log) => log.id));
    assert.equal(ids.size, 4);
    // 倒序：id 递减（同毫秒内）
    assert.ok(page1.data.logs[0].id > page1.data.logs[1].id);
  });

  test('login failure audit is rate limited per IP, attempts still recorded', async () => {
    const now = bj(2026, 12, 16);
    await loginAt(now);
    // 轮换用户名绕过 IP+用户名锁定：25 次失败只记 20 条审计，
    // login_attempts 原始记录 25 条全在。
    for (let i = 0; i < 25; i += 1) {
      const res = await call('POST', '/api/admin/login', {
        body: { username: `user${i}`, password: 'wrong-password' },
        headers: { 'CF-Connecting-IP': '9.9.9.9' },
        now,
      });
      assert.equal(res.status, 401);
    }
    const auditCount = () => env.DB.table('audit_logs')
      .filter((row) => row.type === 'login_failure').length;
    assert.equal(auditCount(), 20);
    assert.equal(env.DB.table('login_attempts')
      .filter((row) => row.kind === 'login' && row.ip === '9.9.9.9' && !row.success)
      .length, 25);
    // 窗口过后恢复记录
    await call('POST', '/api/admin/login', {
      body: { username: 'userx', password: 'wrong-password' },
      headers: { 'CF-Connecting-IP': '9.9.9.9' },
      now: now + 11 * 60 * 1000,
    });
    assert.equal(auditCount(), 21);
  });

  test('logs paginate in SQL with type filter and cursor', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    for (let i = 0; i < 250; i += 1) {
      env.DB.table('audit_logs').push({
        id: 1000 + i, created_at: now + i,
        type: i % 5 === 0 ? 'resume' : 'pause', detail: `行${i}`,
      });
    }
    // 捕获 SQL，确认分页下推（LIMIT 绑定 + 行值 cursor），非整表读内存
    const sqlSeen = [];
    const originalPrepare = env.DB.prepare.bind(env.DB);
    env.DB.prepare = (sql) => { sqlSeen.push(sql); return originalPrepare(sql); };
    const seen = [];
    let cursor = null;
    for (let page = 0; page < 3; page += 1) {
      const query = `/api/admin/logs?type=pause&limit=100`
        + (cursor ? `&cursor=${encodeURIComponent(cursor)}` : '');
      const res = await call('GET', query, { cookie, now });
      assert.equal(res.status, 200);
      assert.ok(res.data.logs.every((log) => log.type === 'pause'));
      seen.push(...res.data.logs.map((log) => log.id));
      cursor = res.data.next_cursor;
      if (!cursor) break;
    }
    env.DB.prepare = originalPrepare;
    assert.equal(seen.length, 200); // 250 行中 pause 占 4/5
    assert.equal(new Set(seen).size, 200);
    assert.equal(cursor, null);
    assert.ok(seen.every((id, i) => i === 0 || seen[i - 1] > id), 'id 倒序');
    const logSql = sqlSeen.filter((sql) => sql.includes('audit_logs'));
    assert.ok(logSql.length >= 2);
    assert.ok(logSql.every((sql) => sql.includes('LIMIT ?')));
    assert.ok(logSql.some((sql) => sql.includes('(created_at, id) < (?, ?)')));
  });

  test('backup export uses one batch snapshot and warns when oversized', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    await call('POST', '/api/admin/messages', {
      cookie, headers: csrf, now, body: { title: '快照消息' },
    });
    let batchCalls = 0;
    let batchSql = [];
    const originalBatch = env.DB.batch.bind(env.DB);
    env.DB.batch = async (statements) => {
      batchCalls += 1;
      batchSql = statements.map((statement) => statement.sql);
      return originalBatch(statements);
    };
    const exported = await call('GET', '/api/admin/backup', { cookie, now });
    env.DB.batch = originalBatch;
    assert.equal(exported.status, 200);
    assert.equal(batchCalls, 1);
    assert.equal(batchSql.length, 7);
    assert.equal(exported.data.message_publications.length, 1);
    assert.equal(exported.headers.get('X-Backup-Warning'), null);

    // 任一表超过恢复上限：仍可下载，但响应头与日志警告
    for (let i = 0; i < 10001; i += 1) {
      env.DB.table('messages').push({ id: `bulk-${i}` });
    }
    const oversized = await call('GET', '/api/admin/backup', { cookie, now });
    assert.equal(oversized.status, 200);
    assert.match(oversized.headers.get('X-Backup-Warning'), /exceeds restore limits/);
    const exportLogs = env.DB.table('audit_logs')
      .filter((row) => row.type === 'backup_export');
    assert.match(exportLogs[exportLogs.length - 1].detail, /警告：超过恢复上限/);
  });

  test('preset date rules: patch change rejected, legacy mismatch repaired, restore corrected', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    const enabled = await call(
      'POST', '/api/admin/reminders/presets/spring_festival/enable',
      { cookie, headers: csrf, now, body: {} },
    );
    assert.equal(enabled.status, 200);
    // 改日期规则拒绝，改标题/提前天数允许
    assert.equal((await call('PATCH', `/api/admin/reminders/${enabled.data.id}`, {
      cookie, headers: csrf, now, body: { month: 2 },
    })).status, 400);
    assert.equal((await call('PATCH', `/api/admin/reminders/${enabled.data.id}`, {
      cookie, headers: csrf, now, body: { calendar_type: 'solar_yearly', month: 1, day: 1 },
    })).status, 400);
    const okPatch = await call('PATCH', `/api/admin/reminders/${enabled.data.id}`, {
      cookie, headers: csrf, now, body: { title: '春节（家）', advance_days: 5 },
    });
    assert.equal(okPatch.status, 200);
    assert.equal(okPatch.data.advance_days, 5);

    // 旧错配行（PR #11 前改过规则）：改标题放行并顺带纠正回预置定义
    const legacyRow = env.DB.table('reminders')
      .find((row) => row.preset_key === 'spring_festival');
    legacyRow.month = 2;
    legacyRow.day = 15;
    const repaired = await call('PATCH', `/api/admin/reminders/${enabled.data.id}`, {
      cookie, headers: csrf, now, body: { title: '春节（修复）' },
    });
    assert.equal(repaired.status, 200, JSON.stringify(repaired.data));
    assert.equal(repaired.data.title, '春节（修复）');
    assert.equal(repaired.data.month, 1);
    assert.equal(repaired.data.day, 1);

    // 错配备份：清明预置配公历 1/1、春节预置配公历，均纠正为
    // 预置定义并警告（不再整体拒绝，旧备份能恢复）
    const exported = await call('GET', '/api/admin/backup', { cookie, now });
    const good = exported.data;
    const mismatchedQingming = {
      ...good,
      reminders: [...good.reminders, {
        id: 'bad-qingming', title: '清明节', kind: 'festival',
        calendar_type: 'solar_yearly', month: 1, day: 1, is_leap_month: 0,
        nth: null, weekday: null, once_date: null, start_year: null,
        advance_days: 0, preset_key: 'qingming', enabled: 1,
        created_at: now, updated_at: now,
      }],
    };
    const mismatchedSpring = {
      ...good,
      reminders: good.reminders.map((row) => (row.preset_key === 'spring_festival'
        ? { ...row, calendar_type: 'solar_yearly' }
        : row)),
    };
    const restoredQingming = await call('POST', '/api/admin/restore', {
      cookie, headers: csrf, now, body: mismatchedQingming,
    });
    assert.equal(restoredQingming.status, 200, JSON.stringify(restoredQingming.data));
    assert.equal(restoredQingming.data.warnings.length, 1);
    assert.match(restoredQingming.data.warnings[0], /纠正为预置定义/);
    let reminders = await call('GET', '/api/admin/reminders', { cookie, now });
    const qingmingRow = reminders.data.reminders
      .find((row) => row.preset_key === 'qingming');
    assert.equal(qingmingRow.calendar_type, 'qingming');
    assert.equal(qingmingRow.month, null);
    assert.equal(qingmingRow.day, null);

    const restoredSpring = await call('POST', '/api/admin/restore', {
      cookie, headers: csrf, now, body: mismatchedSpring,
    });
    assert.equal(restoredSpring.status, 200, JSON.stringify(restoredSpring.data));
    assert.equal(restoredSpring.data.warnings.length, 1);
    reminders = await call('GET', '/api/admin/reminders', { cookie, now });
    assert.equal(reminders.data.reminders.length, 1);
    assert.equal(reminders.data.reminders[0].calendar_type, 'lunar_yearly');
    assert.equal(reminders.data.reminders[0].month, 1);
    assert.equal(reminders.data.reminders[0].day, 1);
    const restoreLogs = env.DB.table('audit_logs').filter((row) => row.type === 'restore');
    assert.match(restoreLogs[restoreLogs.length - 1].detail, /警告：.*纠正为预置定义/);
  });

  test('restore body size limit counted in UTF-8 bytes, not chars', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    const exported = await call('GET', '/api/admin/backup', { cookie, now });
    // 180 万个汉字：字符数 <5M，但 UTF-8 字节数 >5MB，应 413
    const padded = { ...exported.data, pad: '汉'.repeat(1800000) };
    const res = await call('POST', '/api/admin/restore', {
      cookie, headers: csrf, now, body: padded,
    });
    assert.equal(res.status, 413, JSON.stringify(res.data));
    assert.equal(res.data.error.code, 'body_too_large');
  });

  test('weather fetch discarded when city changes mid-fetch', async () => {
    const now = bj(2026, 12, 16);
    const cookie = await loginAt(now);
    await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf, now,
      body: { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 },
    });
    const setCity = (name, latitude, longitude) => {
      for (const row of env.DB.table('settings')) {
        if (row.key === 'city_name') row.value_json = JSON.stringify(name);
        if (row.key === 'latitude') row.value_json = JSON.stringify(latitude);
        if (row.key === 'longitude') row.value_json = JSON.stringify(longitude);
      }
    };
    const forecastPayload = {
      current: {
        temperature_2m: 20, weather_code: 0, is_day: 1,
        relative_humidity_2m: 50, apparent_temperature: 20, uv_index: 1,
      },
      daily: {
        temperature_2m_max: [25], temperature_2m_min: [15],
        precipitation_probability_max: [10],
      },
    };
    // 抓取在途时恢复备份把城市改成北京：旧城市天气不得写回缓存
    const changingFetch = async (url) => {
      if (String(url).includes('air-quality')) {
        return { ok: true, status: 200, json: async () => ({ current: { us_aqi: 50 } }) };
      }
      setCity('北京', 39.9, 116.4);
      return { ok: true, status: 200, json: async () => forecastPayload };
    };
    assert.equal(await refreshWeather(env, now, changingFetch), null);
    assert.equal(env.DB.table('weather_cache').length, 0);

    // 失败路径同样不写回旧城市缓存行
    setCity('深圳', 22.5455, 114.0683);
    const failingFetch = async () => {
      setCity('北京', 39.9, 116.4);
      return { ok: false, status: 503, json: async () => ({}) };
    };
    await assert.rejects(() => refreshWeather(env, now, failingFetch));
    assert.equal(env.DB.table('weather_cache').length, 0);

    // TOCTOU：写前复查通过、写入瞬间城市被改，写后复查应回滚删除
    setCity('深圳', 22.5455, 114.0683);
    const originalPrepare = env.DB.prepare.bind(env.DB);
    env.DB.prepare = (sql) => {
      if (String(sql).includes('UPDATE weather_cache')) {
        setCity('北京', 39.9, 116.4);
      }
      return originalPrepare(sql);
    };
    const okFetch = async (url) => (String(url).includes('air-quality')
      ? { ok: true, status: 200, json: async () => ({ current: { us_aqi: 50 } }) }
      : { ok: true, status: 200, json: async () => forecastPayload });
    try {
      assert.equal(await refreshWeather(env, now, okFetch), null);
    } finally {
      env.DB.prepare = originalPrepare;
    }
    assert.equal(env.DB.table('weather_cache').length, 0);
  });

  test('cleanup deletes expired logs, sessions, pairings, attempts', async () => {
    const now = bj(2026, 12, 16);
    const day = 24 * 3600 * 1000;
    env.DB.table('audit_logs').push(
      { id: 1, created_at: now - 366 * day, type: 'pause', detail: '旧' },
      { id: 2, created_at: now - 364 * day, type: 'pause', detail: '新' },
    );
    env.DB.table('admin_sessions').push(
      { token_hash: 'old', admin_id: 1, created_at: now - 8 * day, expires_at: now - 1, last_seen_at: now - 8 * day },
      { token_hash: 'new', admin_id: 1, created_at: now, expires_at: now + day, last_seen_at: now },
    );
    env.DB.table('device_pairings').push(
      { id: 'p1', code: 'OLDCODE1', status: 'pending', created_at: now - day, expires_at: now - 1 },
      { id: 'p2', code: 'NEWCODE2', status: 'pending', created_at: now, expires_at: now + day },
    );
    env.DB.table('login_attempts').push(
      { id: 1, kind: 'login', ip: '1.2.3.4', username: 'admin', success: 0, created_at: now - 31 * day },
      { id: 2, kind: 'login', ip: '1.2.3.4', username: 'admin', success: 1, created_at: now - 29 * day },
    );
    const { cleanupExpired } = await import('../src/index.js');
    await cleanupExpired(env, now);
    assert.deepEqual(env.DB.table('audit_logs').map((r) => r.id), [2]);
    assert.deepEqual(env.DB.table('admin_sessions').map((r) => r.token_hash), ['new']);
    assert.deepEqual(env.DB.table('device_pairings').map((r) => r.id), ['p2']);
    assert.deepEqual(env.DB.table('login_attempts').map((r) => r.id), [2]);
  });
});
