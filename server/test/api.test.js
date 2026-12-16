import assert from 'node:assert/strict';
import { beforeEach, describe, test } from 'node:test';

import { hashPassword, randomPairingCode, timingSafeEqual, verifyPassword } from '../src/crypto.js';
import { handleRequest, refreshWeather, scheduled } from '../src/index.js';
import { FakeD1 } from './fake-d1.js';

const BASE = 'https://clock.linwn.net';
const SETUP_TOKEN = 'test-setup-token';
const PASSWORD = 'correct horse battery';

let env;

function makeEnv() {
  return { DB: new FakeD1(), SETUP_TOKEN, ALLOWED_ORIGIN: 'https://lwn2004.github.io' };
}

async function call(method, path, { body, headers = {}, cookie } = {}) {
  const finalHeaders = { ...headers };
  if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
  if (cookie) finalHeaders.Cookie = cookie;
  const response = await handleRequest(new Request(BASE + path, {
    method,
    headers: finalHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
  }), env);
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
        Origin: 'https://lwn2004.github.io',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'authorization',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(
      preflight.headers.get('Access-Control-Allow-Origin'),
      'https://lwn2004.github.io',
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
    return {
      current: {
        temperature_2m: temp, relative_humidity_2m: 71,
        apparent_temperature: 31.2, is_day: 1, weather_code: 2, uv_index: 5.6,
      },
      daily: {
        temperature_2m_max: [30.1], temperature_2m_min: [24.3],
        precipitation_probability_max: [40],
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
    assert.deepEqual(initial.data, { city_name: '广州', latitude: 23.1291, longitude: 113.2644 });

    const put = await call('PUT', '/api/admin/settings', {
      cookie, headers: csrf,
      body: { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 },
    });
    assert.equal(put.status, 200);
    assert.deepEqual(put.data, { city_name: '深圳', latitude: 22.5455, longitude: 114.0683 });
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
    assert.equal(refreshed.data.weather.precipitation_probability, 40);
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
