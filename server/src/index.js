// ipad-clock 一期 M1：Worker 入口与全部 API。
// 纯 JS、零运行时依赖，手写小路由器。所有 SQL 均参数绑定。

import {
  hashPassword,
  randomId,
  randomPairingCode,
  randomToken,
  sha256Base64Url,
  timingSafeEqual,
  verifyPassword,
} from './crypto.js';

const SESSION_COOKIE = 'ipad_clock_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PAIRING_TTL_MS = 10 * 60 * 1000;
const LOGIN_LOCK_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 5;
const PAIRING_RATE_WINDOW_MS = 10 * 60 * 1000;
const PAIRING_MAX_PER_WINDOW = 10;
const CLAIM_MAX_FAILURES = 10;
const ONLINE_THRESHOLD_MS = 60 * 1000;
const LAST_SEEN_WRITE_INTERVAL_MS = 30 * 1000;
const BOOTSTRAP_MAX_FAILURES = 10;
const BOOTSTRAP_LOCK_WINDOW_MS = 10 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const DEFAULT_ALLOWED_ORIGIN = 'https://lwn2004.github.io';

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function fail(status, code, message) {
  throw new HttpError(status, code, message);
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

function errorJson(error) {
  return json(
    { error: { code: error.code, message: error.message } },
    error.status,
  );
}

async function parseJsonBody(request) {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) fail(413, 'body_too_large', '请求体过大');
  if (!text) return {};
  try {
    const data = JSON.parse(text);
    if (typeof data !== 'object' || data === null || Array.isArray(data)) {
      fail(400, 'invalid_json', '请求体必须是 JSON 对象');
    }
    return data;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    fail(400, 'invalid_json', '请求体不是合法 JSON');
  }
}

function requireString(body, field, { min = 1, max = 200 } = {}) {
  const value = body[field];
  if (typeof value !== 'string' || value.length < min || value.length > max) {
    fail(400, 'invalid_field', `字段 ${field} 不合法`);
  }
  return value;
}

function clientIp(request) {
  // 只信任 Cloudflare 注入的头；X-Forwarded-For 可伪造，不用作限流依据。
  return request.headers.get('CF-Connecting-IP') || 'unknown';
}

function userAgent(request) {
  return (request.headers.get('User-Agent') || '').slice(0, 300) || null;
}

function parseCookies(request) {
  const header = request.headers.get('Cookie') || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim();
  }
  return cookies;
}

function sessionCookie(token, maxAgeSeconds) {
  return `${SESSION_COOKIE}=${token}; Path=/api; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Lax`;
}

// CSRF 防护：Cookie 鉴权的写操作必须带自定义头 X-Requested-With。
// 跨站表单发不出自定义头，跨站 fetch 带自定义头会被 CORS 预检挡下；
// 后台与 API 同源，正常请求不受影响。login/bootstrap 无 Cookie 鉴权，
// 改为校验 Origin 必须同源（无 Origin 的 curl 等客户端放行）。
function requireCsrfHeader(request) {
  if (!request.headers.get('X-Requested-With')) {
    fail(403, 'csrf', '缺少 X-Requested-With 头');
  }
}

function requireSameOriginIfPresent(request) {
  const origin = request.headers.get('Origin');
  if (origin && origin !== new URL(request.url).origin) {
    fail(403, 'forbidden_origin', 'Origin 不允许');
  }
}

async function recordAttempt(env, kind, request, username, success, now) {
  await env.DB.prepare(
    'INSERT INTO login_attempts (kind, ip, username, success, created_at, user_agent) VALUES (?, ?, ?, ?, ?, ?)',
  ).bind(kind, clientIp(request), username, success ? 1 : 0, now, userAgent(request)).run();
}

async function createSession(env, request, adminId, now) {
  const token = randomToken();
  await env.DB.prepare(
    'INSERT INTO admin_sessions (token_hash, admin_id, created_at, expires_at, last_seen_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)',
  ).bind(
    await sha256Base64Url(token), adminId, now, now + SESSION_TTL_MS, now,
    clientIp(request), userAgent(request),
  ).run();
  return token;
}

/** 校验管理员会话并滑动续期；返回 { admin, tokenHash, headers }。 */
async function requireAdmin(request, env, now) {
  const token = parseCookies(request)[SESSION_COOKIE];
  if (!token) fail(401, 'unauthorized', '未登录');
  const tokenHash = await sha256Base64Url(token);
  const session = await env.DB.prepare(
    'SELECT * FROM admin_sessions WHERE token_hash = ?',
  ).bind(tokenHash).first();
  if (!session || session.expires_at <= now) {
    if (session) {
      await env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash = ?')
        .bind(tokenHash).run();
    }
    fail(401, 'unauthorized', '会话已过期，请重新登录');
  }
  const admin = await env.DB.prepare('SELECT * FROM admin_users WHERE id = ?')
    .bind(session.admin_id).first();
  if (!admin) fail(401, 'unauthorized', '账号不存在');
  // 滑动过期：每次鉴权把过期时间推到 7 天后并刷新 Cookie。
  await env.DB.prepare(
    'UPDATE admin_sessions SET expires_at = ?, last_seen_at = ? WHERE token_hash = ?',
  ).bind(now + SESSION_TTL_MS, now, tokenHash).run();
  return {
    admin,
    tokenHash,
    headers: { 'Set-Cookie': sessionCookie(token, SESSION_TTL_MS / 1000) },
  };
}

// ---------- 管理员 ----------

async function bootstrap(request, env, now) {
  requireSameOriginIfPresent(request);
  const existing = await env.DB.prepare('SELECT id FROM admin_users LIMIT 1').first();
  if (existing) fail(409, 'already_bootstrapped', '管理员已存在');
  if (!env.SETUP_TOKEN) fail(503, 'setup_not_configured', '未设置 SETUP_TOKEN');
  // 限流：部署后到创建管理员之前，防 SETUP_TOKEN 被在线猜测。
  // 复用 login_attempts（kind='bootstrap'），同 IP 10 分钟内失败 10 次锁定。
  const recentFailures = await env.DB.prepare(
    'SELECT created_at FROM login_attempts WHERE kind = ? AND ip = ? AND success = 0 AND created_at > ?',
  ).bind('bootstrap', clientIp(request), now - BOOTSTRAP_LOCK_WINDOW_MS).all();
  if (recentFailures.results.length >= BOOTSTRAP_MAX_FAILURES) {
    fail(429, 'rate_limited', '初始化尝试过于频繁，请 10 分钟后再试');
  }
  const provided = request.headers.get('X-Setup-Token') || '';
  // 先哈希再恒定时间比较，避免长度与前缀时序泄露。
  const [providedHash, expectedHash] = await Promise.all([
    sha256Base64Url(provided),
    sha256Base64Url(env.SETUP_TOKEN),
  ]);
  if (!timingSafeEqual(providedHash, expectedHash)) {
    await recordAttempt(env, 'bootstrap', request, 'admin', false, now);
    fail(403, 'invalid_setup_token', '初始化令牌不正确');
  }
  const body = await parseJsonBody(request);
  const password = requireString(body, 'password', { min: 8, max: 128 });
  const hashed = await hashPassword(password);
  try {
    await env.DB.prepare(
      'INSERT INTO admin_users (id, username, password_hash, password_salt, password_iterations, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).bind(1, 'admin', hashed.hash, hashed.salt, hashed.iterations, now, now).run();
  } catch {
    // 并发 bootstrap 时主键冲突，视为已初始化。
    fail(409, 'already_bootstrapped', '管理员已存在');
  }
  return json({ ok: true, username: 'admin' }, 201);
}

async function login(request, env, now) {
  requireSameOriginIfPresent(request);
  const body = await parseJsonBody(request);
  const username = requireString(body, 'username', { max: 64 });
  const password = requireString(body, 'password', { max: 128 });
  const ip = clientIp(request);

  // 限流：按 IP+用户名统计窗口内「上次成功之后」的失败次数，
  // 达到 5 次锁定；锁定期间的尝试不记录，锁不会被无限延长。
  const attempts = await env.DB.prepare(
    'SELECT success, created_at FROM login_attempts WHERE kind = ? AND ip = ? AND username = ? AND created_at > ? ORDER BY created_at DESC',
  ).bind('login', ip, username, now - LOGIN_LOCK_WINDOW_MS).all();
  let failures = 0;
  for (const attempt of attempts.results) {
    if (attempt.success) break;
    failures += 1;
  }
  if (failures >= LOGIN_MAX_FAILURES) {
    fail(429, 'login_locked', '失败次数过多，请 15 分钟后再试');
  }

  const admin = await env.DB.prepare(
    'SELECT * FROM admin_users WHERE username = ?',
  ).bind(username).first();
  let ok = false;
  if (admin) {
    ok = await verifyPassword(password, {
      hash: admin.password_hash,
      salt: admin.password_salt,
      iterations: admin.password_iterations,
    });
  } else {
    // 用户名不存在时也跑一遍哈希，避免响应时间泄露账号是否存在。
    await hashPassword(password);
  }
  await recordAttempt(env, 'login', request, username, ok, now);
  if (!ok) fail(401, 'invalid_credentials', '用户名或密码不正确');

  const token = await createSession(env, request, admin.id, now);
  return json(
    { ok: true, username: admin.username },
    200,
    { 'Set-Cookie': sessionCookie(token, SESSION_TTL_MS / 1000) },
  );
}

async function logout(request, env, now) {
  requireCsrfHeader(request);
  const { tokenHash } = await requireAdmin(request, env, now);
  await env.DB.prepare('DELETE FROM admin_sessions WHERE token_hash = ?')
    .bind(tokenHash).run();
  return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie('', 0) });
}

async function me(request, env, now) {
  const { admin, headers } = await requireAdmin(request, env, now);
  return json({ username: admin.username, server_time: now }, 200, headers);
}

async function changePassword(request, env, now) {
  requireCsrfHeader(request);
  const { admin, tokenHash, headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request);
  const current = requireString(body, 'current_password', { max: 128 });
  const next = requireString(body, 'new_password', { min: 8, max: 128 });
  const ok = await verifyPassword(current, {
    hash: admin.password_hash,
    salt: admin.password_salt,
    iterations: admin.password_iterations,
  });
  if (!ok) fail(401, 'invalid_credentials', '当前密码不正确');
  const hashed = await hashPassword(next);
  await env.DB.prepare(
    'UPDATE admin_users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = ? WHERE id = ?',
  ).bind(hashed.hash, hashed.salt, hashed.iterations, now, admin.id).run();
  // 撤销其他会话，当前会话保留。
  await env.DB.prepare(
    'DELETE FROM admin_sessions WHERE admin_id = ? AND token_hash <> ?',
  ).bind(admin.id, tokenHash).run();
  return json({ ok: true }, 200, headers);
}

// ---------- 设备配对 ----------

async function createPairing(request, env, now) {
  // 限流取舍：配对申请无需鉴权，按 IP 计数（复用 login_attempts 表，
  // kind='pairing'），10 分钟内最多 10 次，防刷码与占表。
  const recent = await env.DB.prepare(
    'SELECT created_at FROM login_attempts WHERE kind = ? AND ip = ? AND created_at > ?',
  ).bind('pairing', clientIp(request), now - PAIRING_RATE_WINDOW_MS).all();
  if (recent.results.length >= PAIRING_MAX_PER_WINDOW) {
    fail(429, 'rate_limited', '配对申请过于频繁，请稍后再试');
  }
  await parseJsonBody(request).catch((error) => {
    if (error.code !== 'invalid_json') throw error;
    // 设备端可能不带 body，空/非法 JSON 都按无参数处理。
    return {};
  });

  const provisionalSecret = randomToken();
  const pairingId = randomId();
  let code = null;
  for (let attempt = 0; attempt < 5 && !code; attempt += 1) {
    const candidate = randomPairingCode();
    try {
      await env.DB.prepare(
        'INSERT INTO device_pairings (id, code, provisional_secret_hash, status, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind(
        pairingId, candidate, await sha256Base64Url(provisionalSecret),
        'pending', now, now + PAIRING_TTL_MS, clientIp(request), userAgent(request),
      ).run();
      code = candidate;
    } catch {
      // 配对码唯一冲突，换一个重试。
    }
  }
  if (!code) fail(500, 'pairing_failed', '生成配对码失败，请重试');
  await recordAttempt(env, 'pairing', request, null, true, now);
  return json({
    pairing_id: pairingId,
    code,
    provisional_secret: provisionalSecret,
    expires_at: now + PAIRING_TTL_MS,
    server_time: now,
  }, 201);
}

async function pairingStatus(request, env, now, params) {
  const pairing = await env.DB.prepare(
    'SELECT * FROM device_pairings WHERE id = ?',
  ).bind(params.id).first();
  if (!pairing) fail(404, 'pairing_not_found', '配对不存在');
  if (pairing.status === 'consumed') fail(410, 'pairing_consumed', '配对已被领取');

  const secret = request.headers.get('X-Provisional-Secret') || '';
  const secretHash = await sha256Base64Url(secret);
  if (!pairing.provisional_secret_hash
    || !timingSafeEqual(secretHash, pairing.provisional_secret_hash)) {
    fail(403, 'invalid_provisional_secret', '临时密钥不正确');
  }
  if (pairing.expires_at <= now) {
    await env.DB.prepare(
      "UPDATE device_pairings SET status = 'expired' WHERE id = ?",
    ).bind(pairing.id).run();
    fail(410, 'pairing_expired', '配对码已过期，请重新申请');
  }
  if (pairing.status === 'pending') {
    return json({ status: 'pending', server_time: now });
  }
  if (pairing.status !== 'claimed') {
    // consuming：并发领取中，让设备稍后重试。
    return json({ status: 'pending', server_time: now });
  }

  // 认领时不生成令牌；设备领取这一刻才生成 device 行与令牌，
  // 明文令牌只经本次响应下发一次，从不落库。
  // 条件更新抢占 consuming 状态，防并发重复领取。
  const claim = await env.DB.prepare(
    "UPDATE device_pairings SET status = 'consuming' WHERE id = ? AND status = 'claimed'",
  ).bind(pairing.id).run();
  if (!claim.meta || claim.meta.changes !== 1) {
    return json({ status: 'pending', server_time: now });
  }
  const deviceId = randomId();
  const deviceToken = randomToken();
  try {
    await env.DB.prepare(
      'INSERT INTO devices (id, name, token_hash, status, created_at, last_seen_at, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).bind(
      deviceId, pairing.device_name, await sha256Base64Url(deviceToken),
      'enabled', now, now, userAgent(request),
    ).run();
    await env.DB.prepare(
      "UPDATE device_pairings SET status = 'consumed', device_id = ?, consumed_at = ?, provisional_secret_hash = NULL WHERE id = ?",
    ).bind(deviceId, now, pairing.id).run();
  } catch (error) {
    await env.DB.prepare(
      "UPDATE device_pairings SET status = 'claimed' WHERE id = ? AND status = 'consuming'",
    ).bind(pairing.id).run().catch(() => {});
    throw error;
  }
  return json({
    status: 'claimed',
    device_token: deviceToken,
    device: { id: deviceId, name: pairing.device_name },
    server_time: now,
  });
}

async function claimPairing(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request);
  const code = requireString(body, 'code', { max: 32 })
    .toUpperCase().replace(/[\s-]/g, '');
  const deviceName = requireString(body, 'device_name', { max: 50 }).trim();
  if (!deviceName) fail(400, 'invalid_field', '设备名不能为空');

  // 认领失败限流，防已登录会话被借来枚举配对码。
  const recent = await env.DB.prepare(
    'SELECT success, created_at FROM login_attempts WHERE kind = ? AND ip = ? AND created_at > ? ORDER BY created_at DESC',
  ).bind('pairing_claim', clientIp(request), now - PAIRING_RATE_WINDOW_MS).all();
  let failures = 0;
  for (const attempt of recent.results) {
    if (attempt.success) break;
    failures += 1;
  }
  if (failures >= CLAIM_MAX_FAILURES) {
    fail(429, 'rate_limited', '认领失败次数过多，请稍后再试');
  }

  const pairing = await env.DB.prepare(
    'SELECT * FROM device_pairings WHERE code = ?',
  ).bind(code).first();
  const reject = async (status, codeName, message) => {
    await recordAttempt(env, 'pairing_claim', request, 'admin', false, now);
    fail(status, codeName, message);
  };
  if (!pairing) await reject(404, 'pairing_not_found', '配对码不存在');
  if (pairing.status === 'pending' && pairing.expires_at <= now) {
    await env.DB.prepare(
      "UPDATE device_pairings SET status = 'expired' WHERE id = ?",
    ).bind(pairing.id).run();
    await reject(410, 'pairing_expired', '配对码已过期');
  }
  if (pairing.status !== 'pending') {
    await reject(409, 'pairing_not_pending', '配对码已被使用');
  }
  // 只绑定设备名并标记 claimed；令牌等设备领取时生成（见 pairingStatus）。
  // 认领时顺延有效期：给设备留足领取窗口，不按申请时刻过期。
  const updated = await env.DB.prepare(
    "UPDATE device_pairings SET status = 'claimed', device_name = ?, claimed_at = ?, expires_at = ? WHERE id = ? AND status = 'pending'",
  ).bind(deviceName, now, now + PAIRING_TTL_MS, pairing.id).run();
  if (!updated.meta || updated.meta.changes !== 1) {
    await reject(409, 'pairing_not_pending', '配对码已被使用');
  }
  await recordAttempt(env, 'pairing_claim', request, 'admin', true, now);
  return json(
    { ok: true, pairing_id: pairing.id, device_name: deviceName },
    200,
    headers,
  );
}

function publicDevice(device, now) {
  return {
    id: device.id,
    name: device.name,
    status: device.status,
    created_at: device.created_at,
    last_seen_at: device.last_seen_at,
    online: Boolean(device.last_seen_at && now - device.last_seen_at <= ONLINE_THRESHOLD_MS),
  };
}

async function listDevices(request, env, now) {
  const { headers } = await requireAdmin(request, env, now);
  const rows = await env.DB.prepare(
    'SELECT * FROM devices ORDER BY created_at DESC',
  ).all();
  return json(
    { devices: rows.results.map((device) => publicDevice(device, now)) },
    200,
    headers,
  );
}

async function setDeviceStatus(request, env, now, params, status) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const updated = await env.DB.prepare(
    'UPDATE devices SET status = ? WHERE id = ?',
  ).bind(status, params.id).run();
  if (!updated.meta || updated.meta.changes !== 1) {
    fail(404, 'device_not_found', '设备不存在');
  }
  const device = await env.DB.prepare('SELECT * FROM devices WHERE id = ?')
    .bind(params.id).first();
  return json({ device: publicDevice(device, now) }, 200, headers);
}

// ---------- 设备状态 ----------

async function deviceState(request, env, now) {
  const authorization = request.headers.get('Authorization') || '';
  const token = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : '';
  if (!token) fail(401, 'unauthorized', '缺少设备令牌');
  const device = await env.DB.prepare(
    'SELECT * FROM devices WHERE token_hash = ?',
  ).bind(await sha256Base64Url(token)).first();
  if (!device) fail(401, 'unauthorized', '设备令牌不正确');
  if (device.status === 'disabled') fail(403, 'device_disabled', '设备已被禁用');

  // 心跳节流：30 秒内只写一次 last_seen_at，避免 5 秒轮询天天写库；
  // 在线判定阈值 60 秒与之匹配。
  if (!device.last_seen_at || now - device.last_seen_at >= LAST_SEEN_WRITE_INTERVAL_MS) {
    await env.DB.prepare('UPDATE devices SET last_seen_at = ? WHERE id = ?')
      .bind(now, device.id).run();
  }

  let cityName = '广州';
  const citySetting = await env.DB.prepare(
    'SELECT value_json FROM settings WHERE key = ?',
  ).bind('city_name').first();
  if (citySetting) {
    try {
      const parsed = JSON.parse(citySetting.value_json);
      if (typeof parsed === 'string' && parsed) cityName = parsed;
    } catch {
      // 设置损坏时回落默认值，不让轮询失败。
    }
  }

  // TODO(M2): 状态签名机制——客户端带 since 签名，未变化回 changed:false；
  // messages 填当前未读发布批次，weather 填 weather_cache 归一化数据。
  return json({
    server_time: now,
    changed: true,
    messages: [],
    weather: null,
    settings: { city_name: cityName },
    device: { id: device.id, name: device.name },
  });
}

async function health(request, env, now) {
  await env.DB.prepare('SELECT 1 AS ok').first();
  return json({ ok: true, server_time: now, version: 'm1' });
}

// ---------- 路由与 CORS ----------

const routes = [
  ['GET', /^\/api\/health$/, health],
  ['POST', /^\/api\/admin\/bootstrap$/, bootstrap],
  ['POST', /^\/api\/admin\/login$/, login],
  ['POST', /^\/api\/admin\/logout$/, logout],
  ['GET', /^\/api\/admin\/me$/, me],
  ['POST', /^\/api\/admin\/change-password$/, changePassword],
  ['POST', /^\/api\/admin\/devices\/claim$/, claimPairing],
  ['GET', /^\/api\/admin\/devices$/, listDevices],
  ['POST', /^\/api\/admin\/devices\/(?<id>[^/]+)\/disable$/,
    (req, env, now, params) => setDeviceStatus(req, env, now, params, 'disabled')],
  ['POST', /^\/api\/admin\/devices\/(?<id>[^/]+)\/enable$/,
    (req, env, now, params) => setDeviceStatus(req, env, now, params, 'enabled')],
  ['POST', /^\/api\/device\/pairings$/, createPairing],
  ['GET', /^\/api\/device\/pairings\/(?<id>[^/]+)$/, pairingStatus],
  ['GET', /^\/api\/device\/state$/, deviceState],
];

function corsHeaders(request, env) {
  const allowed = env.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN;
  const origin = request.headers.get('Origin');
  if (origin !== allowed) return {};
  return {
    'Access-Control-Allow-Origin': allowed,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Provisional-Secret',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

export async function handleRequest(request, env) {
  const now = Date.now();
  const url = new URL(request.url);
  const isDeviceApi = url.pathname.startsWith('/api/device/');
  const cors = isDeviceApi ? corsHeaders(request, env) : {};

  try {
    if (request.method === 'OPTIONS' && isDeviceApi) {
      if (!cors['Access-Control-Allow-Origin']) {
        fail(403, 'forbidden_origin', 'Origin 不允许');
      }
      return new Response(null, { status: 204, headers: cors });
    }

    let pathMatched = false;
    for (const [method, pattern, handler] of routes) {
      const match = pattern.exec(url.pathname);
      if (!match) continue;
      pathMatched = true;
      if (method !== request.method) continue;
      const params = {};
      for (const [key, value] of Object.entries(match.groups || {})) {
        params[key] = decodeURIComponent(value);
      }
      const response = await handler(request, env, now, params);
      for (const [key, value] of Object.entries(cors)) {
        response.headers.set(key, value);
      }
      return response;
    }
    if (pathMatched) fail(405, 'method_not_allowed', '方法不允许');
    fail(404, 'not_found', '接口不存在');
  } catch (error) {
    const response = error instanceof HttpError
      ? errorJson(error)
      : errorJson(new HttpError(500, 'internal_error', '服务器内部错误'));
    for (const [key, value] of Object.entries(cors)) {
      response.headers.set(key, value);
    }
    return response;
  }
}

export default { fetch: handleRequest };
