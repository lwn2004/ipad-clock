import assert from 'node:assert/strict';
import { beforeEach, describe, test } from 'node:test';

import { hashPassword, randomPairingCode, timingSafeEqual, verifyPassword } from '../src/crypto.js';
import { handleRequest } from '../src/index.js';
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
