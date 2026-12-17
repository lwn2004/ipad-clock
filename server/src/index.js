// ipad-clock 一期 M1+M2+M5：Worker 入口与全部 API（登录/配对/消息/状态/天气）。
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
import { leapMonth, lunarToSolar, qingmingDay } from './lunar.js';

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
// login_failure 审计限流：锁定按 IP+用户名计数，轮换用户名可绕过，
// 若每次失败都写审计日志会被刷爆（保留 1 年）。同一 IP 10 分钟内
// 最多记 20 条审计；login_attempts 原始记录照常写，取证不丢。
const LOGIN_FAILURE_AUDIT_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_FAILURE_AUDIT_MAX = 20;
const MAX_BODY_BYTES = 16 * 1024;
const RESTORE_MAX_BODY_BYTES = 5 * 1024 * 1024;
// 无限期暂停的哨兵值（2100-01-01 UTC）：paused_until 为 null=未暂停、
// 未来 epoch=暂停到该时刻、此值=无限期。到期自动恢复，轮询时现算。
const PAUSED_INDEFINITE = 4102444800000;
const AUDIT_LOG_TYPES = [
  'login_success', 'login_failure', 'password_change',
  'message_create', 'message_update', 'message_cancel', 'message_republish',
  'reminder_create', 'reminder_update', 'reminder_delete',
  'preset_enable', 'preset_disable',
  'device_claim', 'device_disable', 'device_enable',
  'settings_update', 'pause', 'resume',
  'backup_export', 'restore', 'weather_refresh_failed',
];
const MESSAGE_COLORS = ['#ffffff', '#ffd60a', '#ff9f0a', '#ff453a', '#30d158', '#64d2ff', '#ff6482'];
const MESSAGE_FONT_SIZES = ['s', 'm', 'l', 'xl'];
const MESSAGE_ALIGNS = ['left', 'center', 'right'];
const MESSAGE_STATUSES = ['scheduled', 'active', 'read', 'expired', 'cancelled'];
const MAX_DURATION_MINUTES = 30 * 24 * 60;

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

async function parseJsonBody(request, maxBytes = MAX_BODY_BYTES) {
  const text = await request.text();
  // 按 UTF-8 字节数判上限，与备份导出超限警告同口径（中文备份
  // 字符数远小于字节数，按字符判会让超限备份恢复时才被拒/误判）。
  if (new TextEncoder().encode(text).length > maxBytes) {
    fail(413, 'body_too_large', '请求体过大');
  }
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

// 操作日志：写失败不阻塞主流程（迁移未应用、表不存在时也安全）。
// detail 只放对象标题/名称等简短说明，绝不放密码/令牌。
async function auditLog(env, now, type, detail = '') {
  try {
    await env.DB.prepare(
      'INSERT INTO audit_logs (created_at, type, detail) VALUES (?, ?, ?)',
    ).bind(now, type, String(detail).slice(0, 200)).run();
  } catch (error) {
    console.error('audit log failed:', error.message);
  }
}

// epoch ms 转北京时间展示文本（日志 detail 用）。
function formatBeijingDateTime(epoch) {
  const d = new Date(epoch + 8 * 60 * 60 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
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
  if (!ok) {
    // 审计限流：按 IP 数窗口内失败次数（含本次，LIMIT 截断防大查询），
    // 超过上限不再写审计日志；login_attempts 已照常记录。
    try {
      const recent = await env.DB.prepare(
        'SELECT created_at FROM login_attempts WHERE kind = ? AND ip = ? AND success = 0 AND created_at > ? LIMIT ?',
      ).bind('login', ip, now - LOGIN_FAILURE_AUDIT_WINDOW_MS,
        LOGIN_FAILURE_AUDIT_MAX + 1).all();
      if (recent.results.length <= LOGIN_FAILURE_AUDIT_MAX) {
        await auditLog(env, now, 'login_failure', `登录失败（用户名 ${username}）`);
      }
    } catch (error) {
      console.error('login failure audit failed:', error.message);
    }
    fail(401, 'invalid_credentials', '用户名或密码不正确');
  }
  await auditLog(env, now, 'login_success', `登录成功（用户名 ${username}）`);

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
  await auditLog(env, now, 'password_change', '管理员修改了密码');
  return json({ ok: true }, 200, headers);
}


// 是否已创建管理员：只暴露布尔，供后台首次设置页判断，不泄露其他信息。
async function bootstrapStatus(request, env, now) {
  const existing = await env.DB.prepare('SELECT id FROM admin_users LIMIT 1').first();
  return json({ initialized: Boolean(existing) });
}

// ---------- 设置与天气（M5） ----------

// 默认城市广州。设置三字段（city_name/latitude/longitude）按一个整体读：
// 经纬度缺失或非法时整组回落默认，避免 M4 时期只存了城市名、
// 却拿默认城市坐标抓天气再标上那个城市名的错位。后台搜索选城后
// 三字段一起写入，此后以存储值为准。
const DEFAULT_CITY = { city_name: '广州', latitude: 23.1291, longitude: 113.2644 };
const WEATHER_REFRESH_MIN_INTERVAL_MS = 5 * 60 * 1000;
const UPSTREAM_TIMEOUT_MS = 8000;

function isValidLatitude(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= -90 && value <= 90;
}

function isValidLongitude(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= -180 && value <= 180;
}

// 从 settings 行归一化有效设置（readSettings 与备份快照共用）。
function settingsFromRows(rows) {
  const stored = {};
  for (const row of rows) {
    try {
      stored[row.key] = JSON.parse(row.value_json);
    } catch {
      // 单个设置损坏时忽略该键，走下面的整组回落。
    }
  }
  // paused_until 与城市独立读：null/非法/已过期都归一为 null（未暂停），
  // 到期自动恢复不依赖定时任务改状态。
  const pausedUntil = Number.isInteger(stored.paused_until) && stored.paused_until > 0
    ? stored.paused_until
    : null;
  if (isValidLatitude(stored.latitude) && isValidLongitude(stored.longitude)) {
    const name = typeof stored.city_name === 'string' && stored.city_name.trim()
      ? stored.city_name.trim()
      : DEFAULT_CITY.city_name;
    return {
      city_name: name, latitude: stored.latitude, longitude: stored.longitude,
      paused_until: pausedUntil,
    };
  }
  return { ...DEFAULT_CITY, paused_until: pausedUntil };
}

async function readSettings(env) {
  const rows = await env.DB.prepare('SELECT key, value_json FROM settings').all();
  return settingsFromRows(rows.results);
}

async function writeSetting(env, key, value, now) {
  const valueJson = JSON.stringify(value);
  const updated = await env.DB.prepare(
    'UPDATE settings SET value_json = ?, updated_at = ? WHERE key = ?',
  ).bind(valueJson, now, key).run();
  if (!updated.meta || updated.meta.changes !== 1) {
    await env.DB.prepare(
      'INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)',
    ).bind(key, valueJson, now).run();
  }
}

// 当前暂停状态：paused_until 在未来才算暂停中；过期视为已恢复。
function pauseState(settings, now) {
  const until = settings.paused_until;
  const paused = until !== null && until > now;
  return { paused, paused_until: paused ? until : null };
}

async function getSettings(request, env, now) {
  const { headers } = await requireAdmin(request, env, now);
  const settings = await readSettings(env);
  return json({ ...settings, ...pauseState(settings, now) }, 200, headers);
}

// 全局暂停：{until: epoch ms} 暂停到指定时刻（须为未来），
// {until: null} 或不传 = 无限期暂停。暂停期间 state 不下发
// 消息与提醒（时钟/天气照常），预约/过期照常流转。
async function pauseDisplay(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request);
  let until = PAUSED_INDEFINITE;
  if ('until' in body && body.until !== null && body.until !== undefined) {
    until = parseEpochMs(body.until, 'until');
    if (until <= now) fail(400, 'invalid_field', '恢复时间必须是未来时间');
  }
  await writeSetting(env, 'paused_until', until, now);
  await auditLog(env, now, 'pause', until === PAUSED_INDEFINITE
    ? '暂停显示（无限期）'
    : `暂停显示（至 ${formatBeijingDateTime(until)}）`);
  return json({ paused: true, paused_until: until }, 200, headers);
}

async function resumeDisplay(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  await writeSetting(env, 'paused_until', null, now);
  await auditLog(env, now, 'resume', '恢复显示');
  return json({ paused: false, paused_until: null }, 200, headers);
}

// 支持只传部分字段（与当前有效设置合并），但三字段总是整组落库，
// 保证读回时不会出现只有城市名没有经纬度的半成品。
async function putSettings(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request);
  const has = (field) => Object.prototype.hasOwnProperty.call(body, field);
  if (!has('city_name') && !has('latitude') && !has('longitude')) {
    fail(400, 'invalid_field', '至少提供 city_name、latitude、longitude 之一');
  }
  const next = await readSettings(env);
  if (has('city_name')) {
    const cityName = typeof body.city_name === 'string' ? body.city_name.trim() : '';
    if (!cityName || [...cityName].length > 50) {
      fail(400, 'invalid_field', '城市名不能为空且不能超过 50 字');
    }
    next.city_name = cityName;
  }
  if (has('latitude')) {
    if (!isValidLatitude(body.latitude)) {
      fail(400, 'invalid_field', 'latitude 必须是 -90 到 90 之间的数字');
    }
    next.latitude = body.latitude;
  }
  if (has('longitude')) {
    if (!isValidLongitude(body.longitude)) {
      fail(400, 'invalid_field', 'longitude 必须是 -180 到 180 之间的数字');
    }
    next.longitude = body.longitude;
  }
  await writeSetting(env, 'city_name', next.city_name, now);
  await writeSetting(env, 'latitude', next.latitude, now);
  await writeSetting(env, 'longitude', next.longitude, now);
  await auditLog(env, now, 'settings_update', `天气城市设为「${next.city_name}」`);
  return json({ ...next, ...pauseState(next, now) }, 200, headers);
}

// 上游 fetch 可注入：测试传 env.WEATHER_FETCH 假实现，不打真实网络；
// 生产用全局 fetch。refreshWeather 也接受参数注入。
function upstreamFetch(env, fetchImpl) {
  return fetchImpl || env.WEATHER_FETCH || globalThis.fetch;
}

async function fetchUpstreamJson(env, fetchImpl, url) {
  const doFetch = upstreamFetch(env, fetchImpl);
  const response = await doFetch(url, { signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) });
  if (!response || !response.ok) {
    throw new Error(`upstream HTTP ${response ? response.status : 'no response'}`);
  }
  return response.json();
}

// 城市搜索代理 Open-Meteo Geocoding：只回需要的字段，不透传上游整包。
async function searchCities(request, env, now, params, url) {
  const { headers } = await requireAdmin(request, env, now);
  const query = (url ? url.searchParams.get('q') || '' : '').trim();
  if (!query || [...query].length > 50) {
    fail(400, 'invalid_field', 'q 不能为空且不能超过 50 字');
  }
  // GeoNames 中文别名不全：如「汕头」无结果、「汕头市」才有。原词无结果时
  // 自动补「市」重试一次（已带市/县/区后缀的不补）。
  const variants = [query];
  if (!/[市县区]$/.test(query)) variants.push(`${query}市`);
  let results = [];
  for (const variant of variants) {
    const upstream = 'https://geocoding-api.open-meteo.com/v1/search'
      + `?name=${encodeURIComponent(variant)}&count=10&language=zh&format=json`;
    let data;
    try {
      data = await fetchUpstreamJson(env, null, upstream);
    } catch (error) {
      console.error('geocoding upstream failed:', error.message);
      fail(502, 'upstream_error', '城市搜索服务暂时不可用，请稍后再试');
    }
    results = Array.isArray(data && data.results) ? data.results : [];
    if (results.length) break;
  }
  const cities = results
    .filter((item) => item && typeof item.name === 'string' && item.name
      && isValidLatitude(item.latitude) && isValidLongitude(item.longitude))
    .map((item) => ({
      name: item.name,
      admin1: typeof item.admin1 === 'string' ? item.admin1 : null,
      country: typeof item.country === 'string' ? item.country : null,
      latitude: item.latitude,
      longitude: item.longitude,
    }));
  return json(cities, 200, headers);
}

function numOrNull(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

async function readWeatherCache(env) {
  const row = await env.DB.prepare(
    'SELECT city_name, latitude, longitude, payload_json, fetched_at, status, error FROM weather_cache WHERE id = ?',
  ).bind(1).first();
  if (!row) return null;
  let payload = null;
  if (row.payload_json) {
    try {
      const parsed = JSON.parse(row.payload_json);
      if (parsed && typeof parsed === 'object') payload = parsed;
    } catch {
      payload = null;
    }
  }
  return { ...row, payload };
}

// weather_cache 单行 upsert（id 固定 1）。
async function writeWeatherCache(env, fields) {
  const updated = await env.DB.prepare(
    'UPDATE weather_cache SET city_name = ?, latitude = ?, longitude = ?, payload_json = ?, fetched_at = ?, status = ?, error = ? WHERE id = ?',
  ).bind(
    fields.city_name, fields.latitude, fields.longitude, fields.payload_json,
    fields.fetched_at, fields.status, fields.error, 1,
  ).run();
  if (!updated.meta || updated.meta.changes !== 1) {
    await env.DB.prepare(
      'INSERT INTO weather_cache (id, city_name, latitude, longitude, payload_json, fetched_at, status, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    ).bind(
      1, fields.city_name, fields.latitude, fields.longitude, fields.payload_json,
      fields.fetched_at, fields.status, fields.error,
    ).run();
  }
}

// 抓取在途时城市可能被改（恢复备份/后台换城）：写缓存前复查
// 当前 settings 坐标与抓取时一致，不一致放弃写入，防旧城市天气写回
// （恢复已清 weather_cache，写回会让新城市顶着旧天气到下个整点）。
async function weatherCityStillCurrent(env, latitude, longitude) {
  const current = await readSettings(env);
  return current.latitude === latitude && current.longitude === longitude;
}

// 条件写入：写前复查 + 写后复查。只写前复查有毫秒级 TOCTOU 窗口
// （复查通过后、写入前城市被改，旧天气仍写回）。写后发现城市已变，
// 只删自己刚写的那行（坐标+fetched_at+status 匹配，不误删并发的
// 新城市缓存）。返回是否真正写入。
async function writeWeatherCacheIfCityCurrent(env, fields, latitude, longitude) {
  if (!await weatherCityStillCurrent(env, latitude, longitude)) return false;
  await writeWeatherCache(env, fields);
  if (await weatherCityStillCurrent(env, latitude, longitude)) return true;
  await env.DB.prepare(
    'DELETE FROM weather_cache WHERE id = ? AND latitude = ? AND longitude = ? AND status = ? AND fetched_at IS ?',
  ).bind(1, fields.latitude, fields.longitude, fields.status, fields.fetched_at).run();
  console.error('weather cache write rolled back: city changed during write');
  return false;
}

// 抓取并缓存天气。forecast 失败：保留旧缓存（只更新 status/error），抛错。
// AQI 失败：存无 AQI 的新数据（us_aqi=null）——天气主体更新优先，
// 旧 AQI 可能是旧城市/旧时段的，留着比没有更误导。
export async function refreshWeather(env, now = Date.now(), fetchImpl = null) {
  const settings = await readSettings(env);
  const { latitude, longitude } = settings;
  const forecastUrl = 'https://api.open-meteo.com/v1/forecast'
    + `?latitude=${latitude}&longitude=${longitude}`
    + '&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,weather_code,uv_index'
    + '&hourly=precipitation_probability'
    + '&daily=temperature_2m_max,temperature_2m_min'
    + '&timezone=Asia%2FShanghai&forecast_days=1';
  const airUrl = 'https://air-quality-api.open-meteo.com/v1/air-quality'
    + `?latitude=${latitude}&longitude=${longitude}`
    + '&current=us_aqi&timezone=Asia%2FShanghai&forecast_days=1';

  let forecast;
  try {
    forecast = await fetchUpstreamJson(env, fetchImpl, forecastUrl);
    const current = forecast && forecast.current;
    if (!current || numOrNull(current.temperature_2m) === null
      || numOrNull(current.weather_code) === null) {
      throw new Error('forecast payload missing current temperature/weather_code');
    }
  } catch (error) {
    console.error('weather forecast fetch failed:', error.message);
    const old = await readWeatherCache(env);
    await writeWeatherCacheIfCityCurrent(env, {
      city_name: old ? old.city_name : settings.city_name,
      latitude: old ? old.latitude : latitude,
      longitude: old ? old.longitude : longitude,
      payload_json: old ? old.payload_json : null,
      fetched_at: old ? old.fetched_at : null,
      status: 'error',
      error: String(error.message || error).slice(0, 200),
    }, latitude, longitude);
    await auditLog(env, now, 'weather_refresh_failed',
      `天气抓取失败（${settings.city_name}）：${String(error.message || error).slice(0, 120)}`);
    throw error;
  }

  let usAqi = null;
  try {
    const air = await fetchUpstreamJson(env, fetchImpl, airUrl);
    usAqi = numOrNull(air && air.current && air.current.us_aqi);
  } catch (error) {
    console.error('air quality fetch failed, storing weather without AQI:', error.message);
  }

  const current = forecast.current;
  const daily = forecast.daily || {};
  const dailyFirst = (field) => (Array.isArray(daily[field]) ? numOrNull(daily[field][0]) : null);
  // 降雨概率取当前小时值（与旧时钟页直连口径一致）：hourly 数组按
  // 北京时间当前小时对齐，cron 每小时刷新正好跟上。
  const beijing = new Date(now + 8 * 3600 * 1000);
  const hourKey = `${beijing.toISOString().slice(0, 13)}:00`;
  const hourly = forecast.hourly || {};
  const hourIndex = Array.isArray(hourly.time) ? hourly.time.indexOf(hourKey) : -1;
  const precipProbability = hourIndex >= 0 && Array.isArray(hourly.precipitation_probability)
    ? numOrNull(hourly.precipitation_probability[hourIndex]) : null;
  // 归一化字段：weather_code/us_aqi/is_day 与时钟前端现有口径同名，
  // 其余用短名；M3 时钟页按此结构消费。
  const payload = {
    city_name: settings.city_name,
    latitude,
    longitude,
    temperature: numOrNull(current.temperature_2m),
    weather_code: numOrNull(current.weather_code),
    is_day: numOrNull(current.is_day),
    humidity: numOrNull(current.relative_humidity_2m),
    apparent_temperature: numOrNull(current.apparent_temperature),
    uv_index: numOrNull(current.uv_index),
    temp_max: dailyFirst('temperature_2m_max'),
    temp_min: dailyFirst('temperature_2m_min'),
    precipitation_probability: precipProbability,
    us_aqi: usAqi,
    fetched_at: now,
  };
  const written = await writeWeatherCacheIfCityCurrent(env, {
    city_name: settings.city_name,
    latitude,
    longitude,
    payload_json: JSON.stringify(payload),
    fetched_at: now,
    status: 'ok',
    error: null,
  }, latitude, longitude);
  if (!written) {
    console.error('weather fetch discarded: city changed during fetch');
    return null;
  }
  return payload;
}

function weatherResponse(cache, extra = {}) {
  return {
    weather: cache ? cache.payload : null,
    status: cache ? cache.status : null,
    error: cache ? cache.error : null,
    fetched_at: cache ? cache.fetched_at : null,
    ...extra,
  };
}

async function getWeather(request, env, now) {
  const { headers } = await requireAdmin(request, env, now);
  return json(weatherResponse(await readWeatherCache(env)), 200, headers);
}

// 手动刷新。限流取舍：距上次成功抓取 <5 分钟且缓存仍是当前城市时，
// 不打上游、直接回现有缓存并标 refreshed:false（后台按钮友好，
// 不把正常连点当错误）；刚换城市（缓存坐标与设置不一致）或无缓存
// 时不受限，保证换城后能立刻拿到新城市天气。上游失败回 502，旧缓存保留。
async function refreshWeatherEndpoint(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const settings = await readSettings(env);
  const cache = await readWeatherCache(env);
  const sameCity = cache && cache.payload
    && cache.latitude === settings.latitude
    && cache.longitude === settings.longitude;
  if (sameCity && cache.fetched_at && now - cache.fetched_at < WEATHER_REFRESH_MIN_INTERVAL_MS) {
    return json(weatherResponse(cache, { refreshed: false, reason: 'rate_limited' }), 200, headers);
  }
  let payload;
  try {
    payload = await refreshWeather(env, now);
  } catch {
    fail(502, 'upstream_error', '天气服务暂时不可用，已保留上次数据');
  }
  if (payload === null) {
    // 抓取期间城市被改，旧城市结果已丢弃；回当前缓存并注明。
    return json(weatherResponse(await readWeatherCache(env),
      { refreshed: false, reason: 'city_changed' }), 200, headers);
  }
  return json(weatherResponse(await readWeatherCache(env), { refreshed: true }), 200, headers);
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
  await auditLog(env, now, 'device_claim', `认领配对设备「${deviceName}」`);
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
  await auditLog(env, now, status === 'disabled' ? 'device_disable' : 'device_enable',
    `${status === 'disabled' ? '禁用' : '启用'}设备「${device.name}」`);
  return json({ device: publicDevice(device, now) }, 200, headers);
}

// ---------- 消息 ----------

// 发布批次与消息主体、已读记录的联表查询。家庭规模数据量小，
// 列表过滤/分页/有效性判断在应用层做，SQL 只负责取齐字段。
const PUBLICATION_SELECT = `SELECT
  p.id AS id, p.message_id AS message_id, p.status AS pub_status,
  p.publish_at AS publish_at, p.expires_at AS expires_at,
  p.created_at AS created_at, p.updated_at AS pub_updated_at,
  p.cancelled_at AS cancelled_at,
  m.title AS title, m.body AS body, m.font_size AS font_size,
  m.color AS color, m.align AS align, m.bold AS bold,
  m.created_at AS message_created_at, m.updated_at AS message_updated_at,
  r.read_at AS read_at, r.device_id AS read_device_id
  FROM message_publications p
  JOIN messages m ON m.id = p.message_id
  LEFT JOIN message_reads r ON r.publication_id = p.id`;

// 派生状态优先级：cancelled > read > expired > scheduled > active。
// 已读后过期仍显示 read（读过就是读过）；但管理员取消已读批次后
// 显示 cancelled（取消是更晚的人工动作，代表撤回）。
function derivedStatus(row, now) {
  if (row.pub_status === 'cancelled') return 'cancelled';
  if (row.read_at) return 'read';
  if (row.expires_at && row.expires_at <= now) return 'expired';
  if (row.publish_at > now) return 'scheduled';
  return 'active';
}

function publicPublication(row, now) {
  return {
    id: row.id,
    message_id: row.message_id,
    title: row.title,
    body: row.body,
    font_size: row.font_size,
    color: row.color,
    align: row.align,
    bold: Boolean(row.bold),
    status: derivedStatus(row, now),
    publish_at: row.publish_at,
    expires_at: row.expires_at,
    read_at: row.read_at,
    cancelled_at: row.cancelled_at,
    created_at: row.created_at,
    updated_at: row.pub_updated_at,
  };
}

async function getPublicationRow(env, id) {
  return env.DB.prepare(`${PUBLICATION_SELECT} WHERE p.id = ?`).bind(id).first();
}

function charCount(text) {
  return [...text].length;
}

// 校验并归一化消息内容字段。partial=false 时用默认值补齐（创建）；
// partial=true 时只取 body 中出现的字段（编辑，与现有值合并后整体校验）。
function parseMessageContent(body, base = null) {
  const pick = (field, fallback) => (field in body ? body[field] : (base ? base[field] : fallback));
  const title = pick('title', '');
  const text = pick('body', '');
  const fontSize = pick('font_size', 'm');
  const colorRaw = pick('color', '#ffffff');
  const align = pick('align', 'center');
  const bold = pick('bold', false);

  if (typeof title !== 'string' || charCount(title) > 40) {
    fail(400, 'invalid_field', '标题不能超过 40 字');
  }
  if (typeof text !== 'string' || charCount(text) > 200) {
    fail(400, 'invalid_field', '正文不能超过 200 字');
  }
  if (!title.trim() && !text.trim()) {
    fail(400, 'invalid_field', '标题和正文至少填一项');
  }
  if (!MESSAGE_FONT_SIZES.includes(fontSize)) {
    fail(400, 'invalid_field', '字号不合法');
  }
  const color = typeof colorRaw === 'string' ? colorRaw.toLowerCase() : '';
  if (!MESSAGE_COLORS.includes(color)) {
    fail(400, 'invalid_field', '颜色不在预设色板内');
  }
  if (!MESSAGE_ALIGNS.includes(align)) {
    fail(400, 'invalid_field', '对齐方式不合法');
  }
  if (typeof bold !== 'boolean') {
    fail(400, 'invalid_field', 'bold 必须是布尔值');
  }
  return { title, body: text, font_size: fontSize, color, align, bold };
}

function parseEpochMs(value, field) {
  if (!Number.isInteger(value) || value <= 0) {
    fail(400, 'invalid_field', `字段 ${field} 必须是 epoch 毫秒整数`);
  }
  return value;
}

// 解析发布时间与过期。publish_at 缺省=现在（立即发布）；传了就必须是
// 未来时间——过去时间直接拒绝，避免后台时钟偏差把预约误发成立即，
// 立即发布请不传。过期二选一：expires_at（须晚于 publish_at）或
// duration_minutes（正整数，上限 30 天）；都不传=永不过期。
// allowClear=true（编辑时）允许 expires_at: null 清除过期。
// allowImmediate=true（编辑预约中消息时）允许 publish_at: null 表示
// 改成立即发布（publish_at=now）；过期校验照常，expires_at 须晚于 now。
function parseSchedule(body, now, { basePublishAt = null, baseExpiresAt = undefined, allowClear = false, allowImmediate = false } = {}) {
  let publishAt;
  if ('publish_at' in body && body.publish_at !== undefined) {
    if (body.publish_at === null) {
      if (!allowImmediate) fail(400, 'invalid_field', 'publish_at 不合法');
      publishAt = now;
    } else {
      publishAt = parseEpochMs(body.publish_at, 'publish_at');
      if (publishAt <= now) fail(400, 'invalid_field', 'publish_at 必须是未来时间，立即发布请不传');
    }
  } else if (basePublishAt !== null) {
    publishAt = basePublishAt;
  } else {
    publishAt = now;
  }

  const hasExpires = 'expires_at' in body && body.expires_at !== undefined;
  const hasDuration = 'duration_minutes' in body && body.duration_minutes !== undefined;
  if (hasExpires && hasDuration) {
    fail(400, 'invalid_field', 'expires_at 与 duration_minutes 只能填一个');
  }
  let expiresAt;
  if (hasExpires) {
    if (body.expires_at === null) {
      if (!allowClear) fail(400, 'invalid_field', 'expires_at 不合法');
      expiresAt = null;
    } else {
      expiresAt = parseEpochMs(body.expires_at, 'expires_at');
    }
  } else if (hasDuration) {
    const duration = body.duration_minutes;
    if (!Number.isInteger(duration) || duration <= 0 || duration > MAX_DURATION_MINUTES) {
      fail(400, 'invalid_field', 'duration_minutes 必须是 1 到 43200 的整数');
    }
    expiresAt = publishAt + duration * 60 * 1000;
  } else if (baseExpiresAt !== undefined) {
    expiresAt = baseExpiresAt;
  } else {
    expiresAt = null;
  }
  if (expiresAt !== null && expiresAt <= publishAt) {
    fail(400, 'invalid_field', '过期时间必须晚于发布时间');
  }
  // 编辑时若只改 publish_at 把它推到过期之后，上面已拦截；
  // 若批次已 active 且过期时间已过但未改过期，派生状态会变 expired，
  // 编辑入口已用状态校验挡住，这里不重复处理。
  return { publishAt, expiresAt };
}

async function insertPublication(env, messageId, publishAt, expiresAt, now) {
  const id = randomId();
  await env.DB.prepare(
    'INSERT INTO message_publications (id, message_id, status, publish_at, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
  ).bind(id, messageId, 'published', publishAt, expiresAt, now, now).run();
  return id;
}

async function createMessage(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request);
  const content = parseMessageContent(body);
  const { publishAt, expiresAt } = parseSchedule(body, now);

  const messageId = randomId();
  await env.DB.prepare(
    'INSERT INTO messages (id, title, body, font_size, color, align, bold, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
  ).bind(
    messageId, content.title, content.body, content.font_size, content.color,
    content.align, content.bold ? 1 : 0, now, now,
  ).run();
  const publicationId = await insertPublication(env, messageId, publishAt, expiresAt, now);
  const row = await getPublicationRow(env, publicationId);
  await auditLog(env, now, 'message_create',
    `新建消息「${content.title || content.body.slice(0, 30)}」${publishAt > now ? '（预约）' : ''}`);
  return json({ publication: publicPublication(row, now) }, 201, headers);
}

function encodeCursor(row) {
  return btoa(JSON.stringify([row.created_at, row.id]))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeCursor(raw) {
  try {
    const normalized = raw.replace(/-/g, '+').replace(/_/g, '/');
    const [createdAt, id] = JSON.parse(atob(normalized));
    if (!Number.isInteger(createdAt) || (typeof id !== 'string' && !Number.isInteger(id))) throw new Error('bad');
    return { createdAt, id };
  } catch {
    fail(400, 'invalid_cursor', 'cursor 不合法');
  }
}

async function listMessages(request, env, now, params, url) {
  const { headers } = await requireAdmin(request, env, now);
  const status = url.searchParams.get('status');
  if (status !== null && !MESSAGE_STATUSES.includes(status)) {
    fail(400, 'invalid_field', 'status 不合法');
  }
  let limit = 50;
  const rawLimit = url.searchParams.get('limit');
  if (rawLimit !== null) {
    limit = Number(rawLimit);
    if (!Number.isInteger(limit) || limit <= 0) fail(400, 'invalid_field', 'limit 不合法');
    limit = Math.min(limit, 100);
  }
  const cursorRaw = url.searchParams.get('cursor');
  const cursor = cursorRaw ? decodeCursor(cursorRaw) : null;

  const rows = await env.DB.prepare(
    `${PUBLICATION_SELECT} ORDER BY p.created_at DESC, p.id DESC`,
  ).all();
  let items = rows.results;
  if (status) items = items.filter((row) => derivedStatus(row, now) === status);
  if (cursor) {
    items = items.filter((row) => row.created_at < cursor.createdAt
      || (row.created_at === cursor.createdAt && row.id < cursor.id));
  }
  const page = items.slice(0, limit);
  return json({
    publications: page.map((row) => publicPublication(row, now)),
    next_cursor: items.length > limit ? encodeCursor(page[page.length - 1]) : null,
  }, 200, headers);
}

async function getMessage(request, env, now, params) {
  const { headers } = await requireAdmin(request, env, now);
  const row = await getPublicationRow(env, params.id);
  if (!row) fail(404, 'message_not_found', '消息不存在');
  return json({ publication: publicPublication(row, now) }, 200, headers);
}

async function patchMessage(request, env, now, params) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const row = await getPublicationRow(env, params.id);
  if (!row) fail(404, 'message_not_found', '消息不存在');
  const status = derivedStatus(row, now);
  if (status !== 'scheduled' && status !== 'active') {
    fail(409, 'not_editable', '只有预约中或显示中的消息可编辑');
  }
  const body = await parseJsonBody(request);
  const content = parseMessageContent(body, {
    title: row.title, body: row.body, font_size: row.font_size,
    color: row.color, align: row.align, bold: Boolean(row.bold),
  });
  const { publishAt, expiresAt } = parseSchedule(body, now, {
    basePublishAt: row.publish_at,
    baseExpiresAt: row.expires_at,
    allowClear: true,
    // 只有预约中消息能用 publish_at: null 改成立即发布；
    // 显示中消息的发布时间不可改（传 null 直接 400，不静默忽略）。
    allowImmediate: status === 'scheduled',
  });

  // updated_at 单调递增，保证同毫秒编辑也让状态签名变化。
  const updatedAt = Math.max(now, row.pub_updated_at + 1, row.message_updated_at + 1);
  const contentChanged = content.title !== row.title || content.body !== row.body
    || content.font_size !== row.font_size || content.color !== row.color
    || content.align !== row.align || content.bold !== Boolean(row.bold);

  let messageId = row.message_id;
  if (contentChanged) {
    // 同一消息可能有多个发布批次（重新发布共享主体）。编辑时若还有
    // 其他批次引用，写时复制一份新主体，避免改掉历史批次的显示内容。
    const siblings = await env.DB.prepare(
      'SELECT id FROM message_publications WHERE message_id = ?',
    ).bind(row.message_id).all();
    if (siblings.results.length > 1) {
      messageId = randomId();
      await env.DB.prepare(
        'INSERT INTO messages (id, title, body, font_size, color, align, bold, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind(
        messageId, content.title, content.body, content.font_size, content.color,
        content.align, content.bold ? 1 : 0, row.message_created_at, updatedAt,
      ).run();
    } else {
      await env.DB.prepare(
        'UPDATE messages SET title = ?, body = ?, font_size = ?, color = ?, align = ?, bold = ?, updated_at = ? WHERE id = ?',
      ).bind(
        content.title, content.body, content.font_size, content.color,
        content.align, content.bold ? 1 : 0, updatedAt, messageId,
      ).run();
    }
  }
  await env.DB.prepare(
    'UPDATE message_publications SET message_id = ?, publish_at = ?, expires_at = ?, updated_at = ? WHERE id = ?',
  ).bind(messageId, publishAt, expiresAt, updatedAt, row.id).run();

  const updated = await getPublicationRow(env, row.id);
  await auditLog(env, now, 'message_update',
    `编辑消息「${content.title || content.body.slice(0, 30)}」`);
  return json({ publication: publicPublication(updated, now) }, 200, headers);
}

async function cancelMessage(request, env, now, params) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const row = await getPublicationRow(env, params.id);
  if (!row) fail(404, 'message_not_found', '消息不存在');
  if (row.pub_status !== 'cancelled') {
    // 已读批次也允许取消（撤回），派生状态按优先级显示 cancelled。
    // 重复取消幂等：已取消直接返回现状，不刷新 cancelled_at。
    const updatedAt = Math.max(now, row.pub_updated_at + 1);
    await env.DB.prepare(
      "UPDATE message_publications SET status = 'cancelled', cancelled_at = ?, updated_at = ? WHERE id = ?",
    ).bind(now, updatedAt, row.id).run();
    await auditLog(env, now, 'message_cancel',
      `取消消息「${row.title || row.body.slice(0, 30)}」`);
  }
  const updated = await getPublicationRow(env, row.id);
  return json({ publication: publicPublication(updated, now) }, 200, headers);
}

async function republishMessage(request, env, now, params) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const row = await getPublicationRow(env, params.id);
  if (!row) fail(404, 'message_not_found', '消息不存在');
  const body = await parseJsonBody(request);
  const { publishAt, expiresAt } = parseSchedule(body, now);
  // 新批次共享消息主体、独立未读；之后编辑任一批次走写时复制。
  const publicationId = await insertPublication(env, row.message_id, publishAt, expiresAt, now);
  const created = await getPublicationRow(env, publicationId);
  await auditLog(env, now, 'message_republish',
    `重新发布消息「${row.title || row.body.slice(0, 30)}」`);
  return json({ publication: publicPublication(created, now) }, 201, headers);
}

// ---------- 设备鉴权与状态 ----------

// ---------- 二期：日期提醒 ----------
// occurrence（某次发生日期）按北京时间日期现算，不落库。
// calendar_type: solar_yearly | lunar_yearly | once | nth_weekday 为
// 用户可建类型；qingming（清明节气）/ lunar_last_day（除夕=腊月最后
// 一天）只供内置预置使用，创建接口不接受。

const REMINDER_KINDS = ['birthday', 'anniversary', 'festival', 'custom'];
const REMINDER_TYPES = ['solar_yearly', 'lunar_yearly', 'once', 'nth_weekday'];

const REMINDER_PRESETS = [
  { key: 'spring_festival', title: '春节', calendar_type: 'lunar_yearly', month: 1, day: 1 },
  { key: 'lantern_festival', title: '元宵节', calendar_type: 'lunar_yearly', month: 1, day: 15 },
  { key: 'dragon_boat', title: '端午节', calendar_type: 'lunar_yearly', month: 5, day: 5 },
  { key: 'qixi', title: '七夕', calendar_type: 'lunar_yearly', month: 7, day: 7 },
  { key: 'mid_autumn', title: '中秋节', calendar_type: 'lunar_yearly', month: 8, day: 15 },
  { key: 'double_ninth', title: '重阳节', calendar_type: 'lunar_yearly', month: 9, day: 9 },
  { key: 'laba', title: '腊八节', calendar_type: 'lunar_yearly', month: 12, day: 8 },
  { key: 'new_year_eve', title: '除夕', calendar_type: 'lunar_last_day' },
  { key: 'new_year', title: '元旦', calendar_type: 'solar_yearly', month: 1, day: 1 },
  { key: 'valentines', title: '情人节', calendar_type: 'solar_yearly', month: 2, day: 14 },
  { key: 'womens_day', title: '妇女节', calendar_type: 'solar_yearly', month: 3, day: 8 },
  { key: 'qingming', title: '清明节', calendar_type: 'qingming' },
  { key: 'labour_day', title: '劳动节', calendar_type: 'solar_yearly', month: 5, day: 1 },
  { key: 'childrens_day', title: '儿童节', calendar_type: 'solar_yearly', month: 6, day: 1 },
  { key: 'teachers_day', title: '教师节', calendar_type: 'solar_yearly', month: 9, day: 10 },
  { key: 'national_day', title: '国庆节', calendar_type: 'solar_yearly', month: 10, day: 1 },
  { key: 'christmas', title: '圣诞节', calendar_type: 'solar_yearly', month: 12, day: 25 },
  { key: 'mothers_day', title: '母亲节', calendar_type: 'nth_weekday', month: 5, nth: 2, weekday: 0 },
  { key: 'fathers_day', title: '父亲节', calendar_type: 'nth_weekday', month: 6, nth: 3, weekday: 0 },
];

const DAY_MS = 24 * 60 * 60 * 1000;
const BEIJING_OFFSET_MS = 8 * 60 * 60 * 1000;

function pad2(n) { return String(n).padStart(2, '0'); }
function dateStr({ y, m, d }) { return `${y}-${pad2(m)}-${pad2(d)}`; }
function civilDayNumber({ y, m, d }) { return Math.round(Date.UTC(y, m - 1, d) / DAY_MS); }

// 当前北京时间日期（固定 UTC+8，无夏令时）。
function beijingToday(now) {
  const shifted = new Date(now + BEIJING_OFFSET_MS);
  return {
    y: shifted.getUTCFullYear(),
    m: shifted.getUTCMonth() + 1,
    d: shifted.getUTCDate(),
  };
}

function solarMonthDays(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

// 某一年（农历类型为农历年，其余为公历年）的 occurrence 公历日期。
// 边界：2/29 非闰年按 2/28（一般化为日超过当月天数取最后一天）；
// 农历日超过当月天数取最后一天（腊月三十小月年按廿九）；
// 闰月提醒当年有该闰月在闰月过，否则按同名正月过；
// nth=5 且当月没有第 5 个该星期几时该年无 occurrence（返回 null）。
function occurrenceForYear(reminder, year) {
  switch (reminder.calendar_type) {
    case 'solar_yearly': {
      const day = Math.min(reminder.day, solarMonthDays(year, reminder.month));
      return { y: year, m: reminder.month, d: day };
    }
    case 'lunar_yearly': {
      const useLeap = Boolean(reminder.is_leap_month) && leapMonth(year) === reminder.month;
      return lunarToSolar(year, reminder.month, reminder.day, useLeap);
    }
    case 'lunar_last_day':
      // 腊月三十遇小月由 lunarToSolar 收敛到廿九，即腊月最后一天。
      return lunarToSolar(year, 12, 30, false);
    case 'qingming':
      return { y: year, m: 4, d: qingmingDay(year) };
    case 'nth_weekday': {
      const firstWeekday = new Date(Date.UTC(year, reminder.month - 1, 1)).getUTCDay();
      const day = 1 + ((reminder.weekday - firstWeekday + 7) % 7) + (reminder.nth - 1) * 7;
      if (day > solarMonthDays(year, reminder.month)) return null;
      return { y: year, m: reminder.month, d: day };
    }
    case 'once': {
      const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(reminder.once_date || '');
      if (!match) return null;
      return { y: Number(match[1]), m: Number(match[2]), d: Number(match[3]) };
    }
    default:
      return null;
  }
}

// 下一次 occurrence（>= 今天，北京时间）。农历腊月 occurrence 可能
// 落在下一年公历（如除夕），故年份窗口取 today.y-1 .. today.y+2。
// once 已过返回 null。occYear 为年龄计算用的年份（农历类型为农历年）。
function nextOccurrence(reminder, today) {
  const todayNumber = civilDayNumber(today);
  if (reminder.calendar_type === 'once') {
    const date = occurrenceForYear(reminder, today.y);
    if (!date) return null;
    const daysUntil = civilDayNumber(date) - todayNumber;
    if (daysUntil < 0) return null;
    return { date, occurrence_date: dateStr(date), days_until: daysUntil, occYear: date.y };
  }
  let best = null;
  for (let year = today.y - 1; year <= today.y + 2; year += 1) {
    const date = occurrenceForYear(reminder, year);
    if (!date) continue;
    const daysUntil = civilDayNumber(date) - todayNumber;
    if (daysUntil < 0) continue;
    if (!best || daysUntil < best.days_until) {
      best = { date, occurrence_date: dateStr(date), days_until: daysUntil, occYear: year };
    }
  }
  return best;
}

function reminderAgeText(reminder, occYear) {
  if (!reminder.start_year) return null;
  const years = occYear - reminder.start_year;
  if (years <= 0) return null;
  if (reminder.kind === 'birthday') return `满 ${years} 岁`;
  if (reminder.kind === 'anniversary') return `第 ${years} 年`;
  return null;
}

function publicReminder(row, today) {
  const next = nextOccurrence(row, today);
  return {
    id: row.id,
    title: row.title,
    kind: row.kind,
    calendar_type: row.calendar_type,
    month: row.month ?? null,
    day: row.day ?? null,
    is_leap_month: Boolean(row.is_leap_month),
    nth: row.nth ?? null,
    weekday: row.weekday ?? null,
    once_date: row.once_date ?? null,
    start_year: row.start_year ?? null,
    advance_days: row.advance_days,
    preset_key: row.preset_key ?? null,
    enabled: Boolean(row.enabled),
    next_occurrence_date: next ? next.occurrence_date : null,
    days_until: next ? next.days_until : null,
    age_text: next ? reminderAgeText(row, next.occYear) : null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function parseIntField(value, field, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    fail(400, 'invalid_field', `字段 ${field} 必须是 ${min}–${max} 的整数`);
  }
  return value;
}

// 校验并归一化提醒字段。base 为现有行（编辑时合并后整体校验）。
function parseReminder(body, base = null) {
  const pick = (field, fallback) => (field in body ? body[field] : (base ? base[field] : fallback));
  const title = pick('title', '');
  const kind = pick('kind', 'custom');
  const calendarType = pick('calendar_type', null);
  const advanceDays = pick('advance_days', 0);
  const startYear = pick('start_year', null);
  const enabled = pick('enabled', true);

  if (typeof title !== 'string' || !title.trim() || charCount(title) > 40) {
    fail(400, 'invalid_field', '标题不能为空且不能超过 40 字');
  }
  if (!REMINDER_KINDS.includes(kind)) fail(400, 'invalid_field', 'kind 不合法');
  // 预置行（qingming/lunar_last_day）编辑时允许保留原类型，但不允许
  // 把自建提醒改成这两种、也不允许新建。
  const presetOnly = ['qingming', 'lunar_last_day'];
  if (!REMINDER_TYPES.includes(calendarType)
    && !(base && base.preset_key && presetOnly.includes(calendarType)
      && calendarType === base.calendar_type)) {
    fail(400, 'invalid_field', 'calendar_type 不合法');
  }
  parseIntField(advanceDays, 'advance_days', 0, 30);
  if (startYear !== null) parseIntField(startYear, 'start_year', 1900, 2100);
  if (typeof enabled !== 'boolean' && enabled !== 0 && enabled !== 1) {
    fail(400, 'invalid_field', 'enabled 必须是布尔值');
  }

  const result = {
    title: title.trim(),
    kind,
    calendar_type: calendarType,
    month: null, day: null, is_leap_month: 0,
    nth: null, weekday: null, once_date: null,
    start_year: startYear,
    advance_days: advanceDays,
    enabled: enabled ? 1 : 0,
  };
  if (calendarType === 'solar_yearly' || calendarType === 'lunar_yearly') {
    result.month = parseIntField(pick('month', null), 'month', 1, 12);
    result.day = parseIntField(pick('day', null), 'day', 1, calendarType === 'lunar_yearly' ? 30 : 31);
    if (calendarType === 'solar_yearly') {
      // 公历日期合法性：2/29 允许（非闰年按 2/28），2/30、4/31 不允许。
      const maxDay = result.month === 2 ? 29 : solarMonthDays(2024, result.month);
      if (result.day > maxDay) fail(400, 'invalid_field', '公历日期不合法');
    } else {
      const leap = pick('is_leap_month', false);
      if (typeof leap !== 'boolean' && leap !== 0 && leap !== 1) {
        fail(400, 'invalid_field', 'is_leap_month 必须是布尔值');
      }
      result.is_leap_month = leap ? 1 : 0;
    }
  } else if (calendarType === 'nth_weekday') {
    result.month = parseIntField(pick('month', null), 'month', 1, 12);
    result.nth = parseIntField(pick('nth', null), 'nth', 1, 5);
    result.weekday = parseIntField(pick('weekday', null), 'weekday', 0, 6);
  } else if (calendarType === 'once') {
    const onceDate = pick('once_date', null);
    const match = typeof onceDate === 'string'
      && /^(\d{4})-(\d{2})-(\d{2})$/.exec(onceDate);
    if (!match) fail(400, 'invalid_field', 'once_date 必须是 YYYY-MM-DD');
    const [, y, m, d] = match.map(Number);
    if (m < 1 || m > 12 || d < 1 || d > solarMonthDays(y, m)) {
      fail(400, 'invalid_field', 'once_date 日期不合法');
    }
    result.once_date = onceDate;
  }
  return result;
}

// 预置行的日期规则必须与预置定义一致（title/kind/advance_days/
// start_year/enabled 可改）：防恢复错配备份（如清明配公历 1/1）或
// PATCH 把预置改成别的日期后后台改不回来。
function presetFieldsMatch(preset, fields) {
  return fields.calendar_type === preset.calendar_type
    && fields.month === (preset.month ?? null)
    && fields.day === (preset.day ?? null)
    && fields.nth === (preset.nth ?? null)
    && fields.weekday === (preset.weekday ?? null)
    && !fields.is_leap_month
    && fields.once_date === null;
}

// 把日期规则纠正为预置定义（其余字段保留）。PR #11 前被改过规则
// 的旧预置行靠它修复：PATCH 改其他字段时顺带纠正、恢复错配备份
// 时纠正并警告，不再整体锁死/拒绝。
function correctPresetFields(preset, fields) {
  return {
    ...fields,
    calendar_type: preset.calendar_type,
    month: preset.month ?? null,
    day: preset.day ?? null,
    nth: preset.nth ?? null,
    weekday: preset.weekday ?? null,
    is_leap_month: 0,
    once_date: null,
  };
}

async function insertReminder(env, fields, presetKey, now) {
  const id = randomId();
  await env.DB.prepare(
    `INSERT INTO reminders (id, title, kind, calendar_type, month, day, is_leap_month,
      nth, weekday, once_date, start_year, advance_days, preset_key, enabled,
      created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    id, fields.title, fields.kind, fields.calendar_type, fields.month, fields.day,
    fields.is_leap_month, fields.nth, fields.weekday, fields.once_date,
    fields.start_year, fields.advance_days, presetKey, fields.enabled, now, now,
  ).run();
  return env.DB.prepare('SELECT * FROM reminders WHERE id = ?').bind(id).first();
}

async function listReminders(request, env, now) {
  const { headers } = await requireAdmin(request, env, now);
  const rows = await env.DB.prepare(
    'SELECT * FROM reminders ORDER BY created_at ASC',
  ).all();
  const today = beijingToday(now);
  const reminders = rows.results.map((row) => publicReminder(row, today));
  // 按下次日期临近排序，无下一次（once 已过）排最后。
  reminders.sort((a, b) => {
    if (a.days_until === null) return 1;
    if (b.days_until === null) return -1;
    return a.days_until - b.days_until;
  });
  return json({ reminders }, 200, headers);
}

async function createReminder(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request);
  const fields = parseReminder(body);
  const row = await insertReminder(env, fields, null, now);
  await auditLog(env, now, 'reminder_create', `新建提醒「${fields.title}」`);
  return json(publicReminder(row, beijingToday(now)), 201, headers);
}

async function patchReminder(request, env, now, params) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const existing = await env.DB.prepare('SELECT * FROM reminders WHERE id = ?')
    .bind(params.id).first();
  if (!existing) fail(404, 'reminder_not_found', '提醒不存在');
  const body = await parseJsonBody(request);
  const preset = existing.preset_key
    ? REMINDER_PRESETS.find((item) => item.key === existing.preset_key)
    : null;
  // 旧错配行（PR #11 前改过规则）：先按预置定义纠正 base 再合并
  // 校验，否则连改标题都会被旧错配值挡住、永远修不回来。
  const existingMismatched = preset && !presetFieldsMatch(preset, existing);
  const parseBase = existingMismatched
    ? { ...existing, ...correctPresetFields(preset, existing) }
    : existing;
  let fields = parseReminder(body, parseBase);
  let corrected = false;
  if (preset && !presetFieldsMatch(preset, fields)) {
    if (!existingMismatched) {
      // 原本正确的预置行试图改日期规则：仍拒绝，防改成别的日期。
      fail(400, 'invalid_field', '预置提醒的日期规则不能修改（可改标题、提前天数等）');
    }
    fields = correctPresetFields(preset, fields);
    corrected = true;
  } else if (existingMismatched) {
    corrected = true;
  }
  // updated_at 单调递增，保证同毫秒编辑也改变 state 签名。
  const updatedAt = Math.max(now, existing.updated_at + 1);
  await env.DB.prepare(
    `UPDATE reminders SET title = ?, kind = ?, calendar_type = ?, month = ?, day = ?,
      is_leap_month = ?, nth = ?, weekday = ?, once_date = ?, start_year = ?,
      advance_days = ?, enabled = ?, updated_at = ? WHERE id = ?`,
  ).bind(
    fields.title, fields.kind, fields.calendar_type, fields.month, fields.day,
    fields.is_leap_month, fields.nth, fields.weekday, fields.once_date,
    fields.start_year, fields.advance_days, fields.enabled, updatedAt, params.id,
  ).run();
  const row = await env.DB.prepare('SELECT * FROM reminders WHERE id = ?')
    .bind(params.id).first();
  await auditLog(env, now, 'reminder_update',
    `编辑提醒「${fields.title}」${corrected ? '（日期规则已纠正为预置定义）' : ''}`);
  return json(publicReminder(row, beijingToday(now)), 200, headers);
}

async function deleteReminder(request, env, now, params) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const existing = await env.DB.prepare('SELECT * FROM reminders WHERE id = ?')
    .bind(params.id).first();
  if (!existing) fail(404, 'reminder_not_found', '提醒不存在');
  await env.DB.prepare('DELETE FROM reminder_reads WHERE reminder_id = ?')
    .bind(params.id).run();
  await env.DB.prepare('DELETE FROM reminders WHERE id = ?').bind(params.id).run();
  await auditLog(env, now, 'reminder_delete', `删除提醒「${existing.title}」`);
  return json({ ok: true }, 200, headers);
}

async function listPresets(request, env, now) {
  const { headers } = await requireAdmin(request, env, now);
  const rows = await env.DB.prepare('SELECT * FROM reminders').all();
  const byKey = new Map(
    rows.results.filter((row) => row.preset_key).map((row) => [row.preset_key, row]),
  );
  const today = beijingToday(now);
  const presets = REMINDER_PRESETS.map((preset) => {
    const row = byKey.get(preset.key);
    const next = nextOccurrence(
      { ...preset, is_leap_month: 0, once_date: null }, today,
    );
    return {
      key: preset.key,
      title: preset.title,
      calendar_type: preset.calendar_type,
      month: preset.month ?? null,
      day: preset.day ?? null,
      nth: preset.nth ?? null,
      weekday: preset.weekday ?? null,
      enabled: Boolean(row && row.enabled),
      reminder_id: row ? row.id : null,
      advance_days: row ? row.advance_days : 0,
      next_occurrence_date: next ? next.occurrence_date : null,
      days_until: next ? next.days_until : null,
    };
  });
  return json({ presets }, 200, headers);
}

// 启用预置：已有行则置 enabled=1（防重复），没有才创建。
// 可带 {advance_days}。停用：置 enabled=0（保留行与已读记录）。
async function setPresetEnabled(request, env, now, params, enable) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const preset = REMINDER_PRESETS.find((item) => item.key === params.key);
  if (!preset) fail(404, 'preset_not_found', '预置节日不存在');
  const body = enable ? await parseJsonBody(request) : {};
  let advanceDays = null;
  if (body && 'advance_days' in body) {
    advanceDays = parseIntField(body.advance_days, 'advance_days', 0, 30);
  }
  const existing = await env.DB.prepare(
    'SELECT * FROM reminders WHERE preset_key = ?',
  ).bind(preset.key).first();
  let row;
  if (existing) {
    const updatedAt = Math.max(now, existing.updated_at + 1);
    await env.DB.prepare(
      'UPDATE reminders SET enabled = ?, advance_days = ?, updated_at = ? WHERE id = ?',
    ).bind(
      enable ? 1 : 0,
      advanceDays === null ? existing.advance_days : advanceDays,
      updatedAt, existing.id,
    ).run();
    row = await env.DB.prepare('SELECT * FROM reminders WHERE id = ?')
      .bind(existing.id).first();
    await auditLog(env, now, enable ? 'preset_enable' : 'preset_disable',
      `${enable ? '启用' : '停用'}预置节日「${preset.title}」`);
  } else if (enable) {
    row = await insertReminder(env, {
      title: preset.title,
      kind: 'festival',
      calendar_type: preset.calendar_type,
      month: preset.month ?? null,
      day: preset.day ?? null,
      is_leap_month: 0,
      nth: preset.nth ?? null,
      weekday: preset.weekday ?? null,
      once_date: null,
      start_year: null,
      advance_days: advanceDays === null ? 0 : advanceDays,
      enabled: 1,
    }, preset.key, now);
    await auditLog(env, now, 'preset_enable', `启用预置节日「${preset.title}」`);
  } else {
    // 从未启用过就停用：幂等成功。
    return json({ ok: true, key: preset.key, enabled: false }, 200, headers);
  }
  return json(publicReminder(row, beijingToday(now)), 200, headers);
}

// 设备 state 里的有效提醒：enabled、下一次 occurrence 在
// [今天, 今天+advance_days] 内、且本次未读。按 days_until 升序。
async function activeReminders(env, now) {
  const today = beijingToday(now);
  const rows = await env.DB.prepare(
    'SELECT * FROM reminders WHERE enabled = ?',
  ).bind(1).all();
  const reads = await env.DB.prepare(
    'SELECT * FROM reminder_reads',
  ).all();
  const readSet = new Set(
    reads.results.map((row) => `${row.reminder_id}|${row.occurrence_date}`),
  );
  const active = [];
  for (const row of rows.results) {
    const next = nextOccurrence(row, today);
    if (!next || next.days_until > row.advance_days) continue;
    if (readSet.has(`${row.id}|${next.occurrence_date}`)) continue;
    active.push({
      id: row.id,
      title: row.title,
      kind: row.kind,
      occurrence_date: next.occurrence_date,
      days_until: next.days_until,
      age_text: reminderAgeText(row, next.occYear),
      is_today: next.days_until === 0,
      updated_at: row.updated_at,
    });
  }
  active.sort((a, b) => a.days_until - b.days_until
    || a.title.localeCompare(b.title));
  return { today, active };
}

async function requireDevice(request, env, now) {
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
  return device;
}

async function markMessageRead(request, env, now, params) {
  const device = await requireDevice(request, env, now);
  const row = await getPublicationRow(env, params.id);
  if (!row) fail(404, 'message_not_found', '消息不存在');
  if (row.read_at) {
    // 幂等：重复已读成功且 read_at 不变（哪怕之后被取消）。
    return json({ ok: true, read_at: row.read_at, already_read: true });
  }
  if (row.pub_status === 'cancelled') fail(409, 'message_cancelled', '消息已取消');
  if (row.publish_at > now) fail(409, 'message_not_published', '消息尚未发布');
  // 已过期允许标记已读：设备可能刚显示完、过期瞬间点已读。
  try {
    await env.DB.prepare(
      'INSERT INTO message_reads (publication_id, read_at, device_id) VALUES (?, ?, ?)',
    ).bind(row.id, now, device.id).run();
  } catch {
    // 并发已读撞主键：以先写入的为准，幂等返回。
    const existing = await getPublicationRow(env, row.id);
    if (existing && existing.read_at) {
      return json({ ok: true, read_at: existing.read_at, already_read: true });
    }
    throw new Error('mark read failed');
  }
  return json({ ok: true, read_at: now, already_read: false });
}

// 设备标记提醒已读：按 (reminder_id, occurrence_date) 幂等。
// occurrence_date 由设备从 state 里原样带回；校验格式与提醒存在，
// 不校验它是否正是当前 occurrence（跨天瞬间点已读也应成功）。
async function markReminderRead(request, env, now, params) {
  const device = await requireDevice(request, env, now);
  const reminder = await env.DB.prepare('SELECT * FROM reminders WHERE id = ?')
    .bind(params.id).first();
  if (!reminder) fail(404, 'reminder_not_found', '提醒不存在');
  const body = await parseJsonBody(request);
  const occurrenceDate = body.occurrence_date;
  if (typeof occurrenceDate !== 'string'
    || !/^\d{4}-\d{2}-\d{2}$/.test(occurrenceDate)) {
    fail(400, 'invalid_field', 'occurrence_date 必须是 YYYY-MM-DD');
  }
  const existing = await env.DB.prepare(
    'SELECT * FROM reminder_reads WHERE reminder_id = ? AND occurrence_date = ?',
  ).bind(params.id, occurrenceDate).first();
  if (existing) {
    return json({ ok: true, read_at: existing.read_at, already_read: true });
  }
  try {
    await env.DB.prepare(
      'INSERT INTO reminder_reads (reminder_id, occurrence_date, read_at, device_id) VALUES (?, ?, ?, ?)',
    ).bind(params.id, occurrenceDate, now, device.id).run();
  } catch {
    const raced = await env.DB.prepare(
      'SELECT * FROM reminder_reads WHERE reminder_id = ? AND occurrence_date = ?',
    ).bind(params.id, occurrenceDate).first();
    if (raced) return json({ ok: true, read_at: raced.read_at, already_read: true });
    throw new Error('mark reminder read failed');
  }
  return json({ ok: true, read_at: now, already_read: false });
}

async function deviceState(request, env, now, params, url) {
  const device = await requireDevice(request, env, now);

  const settings = await readSettings(env);
  const weatherCache = await readWeatherCache(env);
  const weather = weatherCache ? weatherCache.payload : null;

  const rows = await env.DB.prepare(
    `${PUBLICATION_SELECT} ORDER BY p.publish_at DESC, p.created_at DESC, p.id DESC`,
  ).all();
  // 当前有效未读：已发布、到发布时间、未过期、未读、未取消。
  // 预约到点/过期/已读/取消都会让集合变化，编辑让 updated_at 变化，
  // 因此签名自然随之改变，无需定时任务触发。
  const { paused, paused_until: pausedUntil } = pauseState(settings, now);
  // 暂停期间不下发消息与提醒（时钟/天气照常）；预约/过期照常流转，
  // 恢复后未过期未读的继续显示。已读接口不受暂停影响。
  const active = paused ? []
    : rows.results.filter((row) => derivedStatus(row, now) === 'active');
  const { today, active: reminders } = paused
    ? { today: beijingToday(now), active: [] }
    : await activeReminders(env, now);
  const signature = await sha256Base64Url(JSON.stringify({
    messages: active.map((row) => [row.id, row.pub_updated_at, row.message_updated_at]),
    // 提醒的 days_until/is_today 随北京时间日期变化，签名纳入今天，
    // 跨天必然 changed 一次；已读让提醒离开集合、编辑改 updated_at。
    beijing_date: dateStr(today),
    reminders: reminders.map((item) => [item.id, item.occurrence_date, item.updated_at]),
    paused,
    paused_until: pausedUntil,
    city_name: settings.city_name,
    latitude: settings.latitude,
    longitude: settings.longitude,
    weather_fetched_at: weather ? weather.fetched_at : null
  }));

  const since = url ? url.searchParams.get('since') : null;
  if (since && since === signature) {
    return json({ changed: false, server_time: now, signature });
  }
  return json({
    server_time: now,
    changed: true,
    signature,
    messages: active.map((row) => ({
      publication_id: row.id,
      title: row.title,
      body: row.body,
      font_size: row.font_size,
      color: row.color,
      align: row.align,
      bold: Boolean(row.bold),
      publish_at: row.publish_at,
      expires_at: row.expires_at,
    })),
    reminders: reminders.map(({ updated_at, ...item }) => item),
    paused,
    paused_until: pausedUntil,
    weather,
    settings: {
      city_name: settings.city_name,
      latitude: settings.latitude,
      longitude: settings.longitude,
    },
    device: { id: device.id, name: device.name },
  });
}

// ---------- 三期：备份 / 恢复 / 日志 ----------

const BACKUP_MAX_ROWS = 10000;

// 备份导出：只含业务数据，不含密码哈希、会话、设备令牌哈希、
// 配对码、天气缓存。devices 只导出名称/状态等展示字段，
// 恢复后令牌失效、需重新配对。7 张表用一个 D1 batch 取一致
// 快照，避免导出期间并发改动产生悬空引用、恢复时才发现。
async function exportBackup(request, env, now) {
  const { headers } = await requireAdmin(request, env, now);
  const tables = [
    'settings', 'devices', 'messages', 'message_publications',
    'message_reads', 'reminders', 'reminder_reads',
  ];
  const statements = tables.map((table) => (table === 'settings'
    ? env.DB.prepare('SELECT key, value_json FROM settings')
    : env.DB.prepare(`SELECT * FROM ${table}`)));
  let snapshot;
  if (typeof env.DB.batch === 'function') {
    snapshot = (await env.DB.batch(statements)).map((result) => result.results);
  } else {
    snapshot = [];
    for (const statement of statements) snapshot.push((await statement.all()).results);
  }
  const [settingRows, devices, messages, publications, messageReads,
    reminders, reminderReads] = snapshot;
  const settings = settingsFromRows(settingRows);
  const { paused_until: pausedUntil } = pauseState(settings, now);
  const backup = {
    version: 1,
    exported_at: now,
    settings: {
      city_name: settings.city_name,
      latitude: settings.latitude,
      longitude: settings.longitude,
      paused_until: pausedUntil,
    },
    messages,
    message_publications: publications,
    message_reads: messageReads,
    reminders,
    reminder_reads: reminderReads,
    devices: devices.map((device) => ({
      id: device.id,
      name: device.name,
      status: device.status,
      created_at: device.created_at,
      last_seen_at: device.last_seen_at ?? null,
    })),
  };
  const serialized = JSON.stringify(backup, null, 2);
  // 导出自检：超过恢复上限（5MB 或任一表 >10000 行）的备份恢复
  // 时会被拒绝。仍允许下载（数据先保住），但响应头与日志警告。
  const oversized = new TextEncoder().encode(serialized).length > RESTORE_MAX_BODY_BYTES
    || [backup.messages, backup.message_publications, backup.message_reads,
      backup.reminders, backup.reminder_reads, backup.devices]
      .some((rows) => rows.length > BACKUP_MAX_ROWS);
  await auditLog(env, now, 'backup_export',
    `导出备份（消息 ${backup.message_publications.length} 条、提醒 ${backup.reminders.length} 条）`
    + (oversized ? '；警告：超过恢复上限，恢复时可能被拒绝' : ''));
  const stamp = formatBeijingDateTime(now).replace(/[-: ]/g, '');
  return new Response(serialized, {
    status: 200,
    headers: {
      ...headers,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="ipad-clock-backup-${stamp.slice(0, 8)}-${stamp.slice(8)}.json"`,
      ...(oversized
        ? { 'X-Backup-Warning': 'backup exceeds restore limits (5MB or 10000 rows per table); restore may be rejected' }
        : {}),
    },
  });
}

function backupFail(message) {
  fail(400, 'invalid_backup', `备份文件不合法：${message}`);
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function checkId(value, field) {
  if (typeof value !== 'string' || !value || value.length > 64) {
    backupFail(`${field} 不合法`);
  }
  return value;
}

function checkEpoch(value, field, { nullable = false } = {}) {
  if (value === null && nullable) return null;
  if (!Number.isInteger(value) || value <= 0) backupFail(`${field} 不合法`);
  return value;
}

function checkBool01(value, field) {
  if (value === true || value === 1) return 1;
  if (value === false || value === 0) return 0;
  backupFail(`${field} 不合法`);
  return 0;
}

function checkRows(body, field) {
  const rows = body[field];
  if (!Array.isArray(rows)) backupFail(`${field} 必须是数组`);
  if (rows.length > BACKUP_MAX_ROWS) backupFail(`${field} 超过 ${BACKUP_MAX_ROWS} 条上限`);
  for (const row of rows) {
    if (!isPlainObject(row)) backupFail(`${field} 含非对象行`);
  }
  return rows;
}

function checkUniqueIds(rows, field) {
  const ids = new Set();
  for (const row of rows) {
    checkId(row.id, `${field}.id`);
    if (ids.has(row.id)) backupFail(`${field} 含重复 id`);
    ids.add(row.id);
  }
  return ids;
}

// 完整校验备份并归一化为待写入行；任一不合法抛 400，调用方尚未动库。
function validateBackup(body) {
  if (body.version !== 1) backupFail('version 必须是 1');
  if (!isPlainObject(body.settings)) backupFail('settings 缺失');
  const rawSettings = body.settings;
  const cityName = typeof rawSettings.city_name === 'string'
    ? rawSettings.city_name.trim() : '';
  if (!cityName || [...cityName].length > 50) backupFail('settings.city_name 不合法');
  if (!isValidLatitude(rawSettings.latitude)) backupFail('settings.latitude 不合法');
  if (!isValidLongitude(rawSettings.longitude)) backupFail('settings.longitude 不合法');
  const settings = {
    city_name: cityName,
    latitude: rawSettings.latitude,
    longitude: rawSettings.longitude,
    paused_until: rawSettings.paused_until === undefined
      ? null
      : checkEpoch(rawSettings.paused_until, 'settings.paused_until', { nullable: true }),
  };

  const deviceRows = checkRows(body, 'devices');
  const deviceIds = checkUniqueIds(deviceRows, 'devices');
  const devices = deviceRows.map((row) => {
    const name = typeof row.name === 'string' ? row.name.trim() : '';
    if (!name || [...name].length > 50) backupFail('devices.name 不合法');
    if (!['enabled', 'disabled'].includes(row.status)) backupFail('devices.status 不合法');
    return {
      id: row.id,
      name,
      status: row.status,
      created_at: checkEpoch(row.created_at, 'devices.created_at'),
      last_seen_at: checkEpoch(row.last_seen_at ?? null, 'devices.last_seen_at', { nullable: true }),
    };
  });
  // 已读记录引用的 device_id 不在备份设备里时置空（不拒绝整份备份）：
  // 设备恢复后本就要重新配对，旧引用无意义，但已读事实要保留。
  const knownDeviceId = (value, field) => {
    if (value === null || value === undefined) return null;
    checkId(value, field);
    return deviceIds.has(value) ? value : null;
  };

  const messageRows = checkRows(body, 'messages');
  const messageIds = checkUniqueIds(messageRows, 'messages');
  const messages = messageRows.map((row) => {
    let content;
    try {
      content = parseMessageContent({
        title: row.title, body: row.body, font_size: row.font_size,
        color: row.color, align: row.align,
        bold: checkBool01(row.bold, 'messages.bold') === 1,
      });
    } catch (error) {
      backupFail(`messages 内容不合法（${error.message}）`);
    }
    return {
      id: row.id, ...content, bold: content.bold ? 1 : 0,
      created_at: checkEpoch(row.created_at, 'messages.created_at'),
      updated_at: checkEpoch(row.updated_at, 'messages.updated_at'),
      deleted_at: checkEpoch(row.deleted_at ?? null, 'messages.deleted_at', { nullable: true }),
    };
  });

  const publicationRows = checkRows(body, 'message_publications');
  const publicationIds = checkUniqueIds(publicationRows, 'message_publications');
  const publications = publicationRows.map((row) => {
    checkId(row.message_id, 'message_publications.message_id');
    if (!messageIds.has(row.message_id)) backupFail('message_publications 引用了不存在的消息');
    if (!['published', 'cancelled'].includes(row.status)) {
      backupFail('message_publications.status 不合法');
    }
    const publishAt = checkEpoch(row.publish_at, 'message_publications.publish_at');
    const expiresAt = checkEpoch(
      row.expires_at ?? null, 'message_publications.expires_at', { nullable: true },
    );
    if (expiresAt !== null && expiresAt <= publishAt) {
      backupFail('message_publications.expires_at 必须晚于 publish_at');
    }
    return {
      id: row.id,
      message_id: row.message_id,
      status: row.status,
      publish_at: publishAt,
      expires_at: expiresAt,
      created_at: checkEpoch(row.created_at, 'message_publications.created_at'),
      updated_at: checkEpoch(row.updated_at, 'message_publications.updated_at'),
      cancelled_at: checkEpoch(
        row.cancelled_at ?? null, 'message_publications.cancelled_at', { nullable: true },
      ),
    };
  });

  const messageReadRows = checkRows(body, 'message_reads');
  const seenPublications = new Set();
  const messageReads = messageReadRows.map((row) => {
    checkId(row.publication_id, 'message_reads.publication_id');
    if (!publicationIds.has(row.publication_id)) backupFail('message_reads 引用了不存在的批次');
    if (seenPublications.has(row.publication_id)) backupFail('message_reads 含重复批次');
    seenPublications.add(row.publication_id);
    return {
      publication_id: row.publication_id,
      read_at: checkEpoch(row.read_at, 'message_reads.read_at'),
      device_id: knownDeviceId(row.device_id, 'message_reads.device_id'),
    };
  });

  const reminderRows = checkRows(body, 'reminders');
  const reminderIds = checkUniqueIds(reminderRows, 'reminders');
  const presetKeys = new Set();
  const warnings = [];
  const reminders = reminderRows.map((row) => {
    const presetKey = row.preset_key ?? null;
    if (presetKey !== null) {
      if (typeof presetKey !== 'string'
        || !REMINDER_PRESETS.some((preset) => preset.key === presetKey)) {
        backupFail('reminders.preset_key 不合法');
      }
      if (presetKeys.has(presetKey)) backupFail('reminders.preset_key 重复');
      presetKeys.add(presetKey);
    }
    let fields;
    try {
      // 预置行允许 qingming/lunar_last_day：给 parseReminder 一个
      // 伪 base 表示「保留原预置类型」，与编辑预置行同口径。
      fields = parseReminder(row, presetKey
        ? { preset_key: presetKey, calendar_type: row.calendar_type }
        : null);
    } catch (error) {
      backupFail(`reminders 内容不合法（${error.message}）`);
    }
    if (presetKey) {
      const preset = REMINDER_PRESETS.find((item) => item.key === presetKey);
      if (!presetFieldsMatch(preset, fields)) {
        // 旧错配预置行不整体拒绝：纠正为预置定义并警告，
        // 否则 PR #11 前导出的备份永远恢复不了。
        fields = correctPresetFields(preset, fields);
        warnings.push(`预置提醒「${fields.title}」日期规则已纠正为预置定义`);
      }
    }
    return {
      id: row.id, ...fields, preset_key: presetKey,
      created_at: checkEpoch(row.created_at, 'reminders.created_at'),
      updated_at: checkEpoch(row.updated_at, 'reminders.updated_at'),
    };
  });

  const reminderReadRows = checkRows(body, 'reminder_reads');
  const seenReminderReads = new Set();
  const reminderReads = reminderReadRows.map((row) => {
    checkId(row.reminder_id, 'reminder_reads.reminder_id');
    if (!reminderIds.has(row.reminder_id)) backupFail('reminder_reads 引用了不存在的提醒');
    const occurrenceDate = row.occurrence_date;
    const match = typeof occurrenceDate === 'string'
      && /^(\d{4})-(\d{2})-(\d{2})$/.exec(occurrenceDate);
    if (!match) backupFail('reminder_reads.occurrence_date 不合法');
    const [, y, m, d] = match.map(Number);
    if (m < 1 || m > 12 || d < 1 || d > solarMonthDays(y, m)) {
      backupFail('reminder_reads.occurrence_date 日期不合法');
    }
    const key = `${row.reminder_id}|${occurrenceDate}`;
    if (seenReminderReads.has(key)) backupFail('reminder_reads 含重复记录');
    seenReminderReads.add(key);
    return {
      reminder_id: row.reminder_id,
      occurrence_date: occurrenceDate,
      read_at: checkEpoch(row.read_at, 'reminder_reads.read_at'),
      device_id: knownDeviceId(row.device_id, 'reminder_reads.device_id'),
    };
  });

  return {
    settings, devices, messages, publications, messageReads, reminders, reminderReads,
    warnings,
  };
}

// 覆盖恢复：先完整校验（不合法不改任何数据），再用一个 D1 batch
// 清空并重写业务表（batch 在 D1 上是事务，失败整体回滚）。
// 管理员账号/会话/日志不动；设备令牌不备份，恢复后每台设备写入
// 随机不可用 token_hash，旧令牌失效、需重新配对；配对码与天气
// 缓存一并清空（城市可能已变，下个整点或手动刷新重新抓）。
async function restoreBackup(request, env, now) {
  requireCsrfHeader(request);
  const { headers } = await requireAdmin(request, env, now);
  const body = await parseJsonBody(request, RESTORE_MAX_BODY_BYTES);
  const data = validateBackup(body);

  const statements = [];
  const add = (sql, ...bindings) => {
    statements.push(env.DB.prepare(sql).bind(...bindings));
  };
  add('DELETE FROM message_reads');
  add('DELETE FROM reminder_reads');
  add('DELETE FROM message_publications');
  add('DELETE FROM device_pairings');
  add('DELETE FROM reminders');
  add('DELETE FROM messages');
  add('DELETE FROM devices');
  add('DELETE FROM settings');
  add('DELETE FROM weather_cache');

  for (const device of data.devices) {
    // 随机哈希占位：与任何真实令牌都不对应，旧设备令牌必然失效。
    const deadHash = await sha256Base64Url(randomToken());
    add(
      'INSERT INTO devices (id, name, token_hash, status, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)',
      device.id, device.name, deadHash, device.status,
      device.created_at, device.last_seen_at,
    );
  }
  for (const message of data.messages) {
    add(
      'INSERT INTO messages (id, title, body, font_size, color, align, bold, created_at, updated_at, deleted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      message.id, message.title, message.body, message.font_size, message.color,
      message.align, message.bold, message.created_at, message.updated_at,
      message.deleted_at,
    );
  }
  for (const publication of data.publications) {
    add(
      'INSERT INTO message_publications (id, message_id, status, publish_at, expires_at, created_at, updated_at, cancelled_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      publication.id, publication.message_id, publication.status,
      publication.publish_at, publication.expires_at, publication.created_at,
      publication.updated_at, publication.cancelled_at,
    );
  }
  for (const read of data.messageReads) {
    add(
      'INSERT INTO message_reads (publication_id, read_at, device_id) VALUES (?, ?, ?)',
      read.publication_id, read.read_at, read.device_id,
    );
  }
  for (const reminder of data.reminders) {
    add(
      `INSERT INTO reminders (id, title, kind, calendar_type, month, day, is_leap_month,
        nth, weekday, once_date, start_year, advance_days, preset_key, enabled,
        created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      reminder.id, reminder.title, reminder.kind, reminder.calendar_type,
      reminder.month, reminder.day, reminder.is_leap_month, reminder.nth,
      reminder.weekday, reminder.once_date, reminder.start_year,
      reminder.advance_days, reminder.preset_key, reminder.enabled,
      reminder.created_at, reminder.updated_at,
    );
  }
  for (const read of data.reminderReads) {
    add(
      'INSERT INTO reminder_reads (reminder_id, occurrence_date, read_at, device_id) VALUES (?, ?, ?, ?)',
      read.reminder_id, read.occurrence_date, read.read_at, read.device_id,
    );
  }
  for (const [key, value] of Object.entries(data.settings)) {
    add(
      'INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)',
      key, JSON.stringify(value), now,
    );
  }

  if (typeof env.DB.batch === 'function') {
    await env.DB.batch(statements);
  } else {
    for (const statement of statements) await statement.run();
  }
  const counts = {
    messages: data.publications.length,
    reminders: data.reminders.length,
    devices: data.devices.length,
  };
  await auditLog(env, now, 'restore',
    `覆盖恢复备份（消息 ${counts.messages} 条、提醒 ${counts.reminders} 条、设备 ${counts.devices} 台）`
    + (data.warnings.length ? `；警告：${data.warnings.join('；')}` : ''));
  return json({ ok: true, counts, warnings: data.warnings }, 200, headers);
}

// 日志分页下推 SQL：倒序（created_at、id），cursor 用行值比较
// (created_at, id) < (?, ?)，多取一条判断有无下一页。不再整表
// 读进内存——登录失败刷日志时日志页仍可用。
async function listLogs(request, env, now, params, url) {
  const { headers } = await requireAdmin(request, env, now);
  const type = url.searchParams.get('type');
  if (type !== null && !AUDIT_LOG_TYPES.includes(type)) {
    fail(400, 'invalid_field', 'type 不合法');
  }
  let limit = 50;
  const rawLimit = url.searchParams.get('limit');
  if (rawLimit !== null) {
    limit = Number(rawLimit);
    if (!Number.isInteger(limit) || limit <= 0) fail(400, 'invalid_field', 'limit 不合法');
    limit = Math.min(limit, 100);
  }
  const cursorRaw = url.searchParams.get('cursor');
  const cursor = cursorRaw ? decodeCursor(cursorRaw) : null;
  if (cursor && !Number.isInteger(cursor.id)) {
    fail(400, 'invalid_cursor', 'cursor 不合法');
  }

  const conditions = [];
  const bindings = [];
  if (type) {
    conditions.push('type = ?');
    bindings.push(type);
  }
  if (cursor) {
    conditions.push('(created_at, id) < (?, ?)');
    bindings.push(cursor.createdAt, cursor.id);
  }
  const where = conditions.length ? ` WHERE ${conditions.join(' AND ')}` : '';
  const rows = await env.DB.prepare(
    `SELECT * FROM audit_logs${where} ORDER BY created_at DESC, id DESC LIMIT ?`,
  ).bind(...bindings, limit + 1).all();
  const page = rows.results.slice(0, limit);
  return json({
    logs: page.map((row) => ({
      id: row.id, created_at: row.created_at, type: row.type, detail: row.detail,
    })),
    next_cursor: rows.results.length > limit
      ? encodeCursor(page[page.length - 1])
      : null,
  }, 200, headers);
}

// 每小时清理：日志保留 1 年、过期会话、过期配对码、
// 登录尝试记录保留 30 天。导出供测试直接调用。
export async function cleanupExpired(env, now = Date.now()) {
  await env.DB.prepare('DELETE FROM audit_logs WHERE created_at < ?')
    .bind(now - 365 * DAY_MS).run();
  await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?')
    .bind(now).run();
  await env.DB.prepare('DELETE FROM device_pairings WHERE expires_at <= ?')
    .bind(now).run();
  await env.DB.prepare('DELETE FROM login_attempts WHERE created_at < ?')
    .bind(now - 30 * DAY_MS).run();
}

async function health(request, env, now) {
  await env.DB.prepare('SELECT 1 AS ok').first();
  return json({ ok: true, server_time: now, version: 'phase3' });
}

// ---------- 路由与 CORS ----------

const routes = [
  ['GET', /^\/api\/health$/, health],
  ['GET', /^\/api\/admin\/bootstrap-status$/, bootstrapStatus],
  ['POST', /^\/api\/admin\/bootstrap$/, bootstrap],
  ['POST', /^\/api\/admin\/login$/, login],
  ['POST', /^\/api\/admin\/logout$/, logout],
  ['GET', /^\/api\/admin\/me$/, me],
  ['POST', /^\/api\/admin\/change-password$/, changePassword],
  ['GET', /^\/api\/admin\/settings$/, getSettings],
  ['PUT', /^\/api\/admin\/settings$/, putSettings],
  ['POST', /^\/api\/admin\/pause$/, pauseDisplay],
  ['POST', /^\/api\/admin\/resume$/, resumeDisplay],
  ['GET', /^\/api\/admin\/backup$/, exportBackup],
  ['POST', /^\/api\/admin\/restore$/, restoreBackup],
  ['GET', /^\/api\/admin\/logs$/, listLogs],
  ['GET', /^\/api\/admin\/cities$/, searchCities],
  ['GET', /^\/api\/admin\/weather$/, getWeather],
  ['POST', /^\/api\/admin\/weather\/refresh$/, refreshWeatherEndpoint],
  ['POST', /^\/api\/admin\/devices\/claim$/, claimPairing],
  ['GET', /^\/api\/admin\/devices$/, listDevices],
  ['POST', /^\/api\/admin\/devices\/(?<id>[^/]+)\/disable$/,
    (req, env, now, params) => setDeviceStatus(req, env, now, params, 'disabled')],
  ['POST', /^\/api\/admin\/devices\/(?<id>[^/]+)\/enable$/,
    (req, env, now, params) => setDeviceStatus(req, env, now, params, 'enabled')],
  ['POST', /^\/api\/admin\/messages$/, createMessage],
  ['GET', /^\/api\/admin\/messages$/, listMessages],
  ['GET', /^\/api\/admin\/messages\/(?<id>[^/]+)$/, getMessage],
  ['PATCH', /^\/api\/admin\/messages\/(?<id>[^/]+)$/, patchMessage],
  ['POST', /^\/api\/admin\/messages\/(?<id>[^/]+)\/cancel$/, cancelMessage],
  ['POST', /^\/api\/admin\/messages\/(?<id>[^/]+)\/republish$/, republishMessage],
  ['POST', /^\/api\/device\/pairings$/, createPairing],
  ['GET', /^\/api\/device\/pairings\/(?<id>[^/]+)$/, pairingStatus],
  ['POST', /^\/api\/device\/messages\/(?<id>[^/]+)\/read$/, markMessageRead],
  ['GET', /^\/api\/admin\/reminders$/, listReminders],
  ['POST', /^\/api\/admin\/reminders$/, createReminder],
  ['GET', /^\/api\/admin\/reminders\/presets$/, listPresets],
  ['POST', /^\/api\/admin\/reminders\/presets\/(?<key>[^/]+)\/enable$/,
    (req, env, now, params) => setPresetEnabled(req, env, now, params, true)],
  ['POST', /^\/api\/admin\/reminders\/presets\/(?<key>[^/]+)\/disable$/,
    (req, env, now, params) => setPresetEnabled(req, env, now, params, false)],
  ['PATCH', /^\/api\/admin\/reminders\/(?<id>[^/]+)$/, patchReminder],
  ['DELETE', /^\/api\/admin\/reminders\/(?<id>[^/]+)$/, deleteReminder],
  ['POST', /^\/api\/device\/reminders\/(?<id>[^/]+)\/read$/, markReminderRead],
  ['GET', /^\/api\/device\/state$/, deviceState],
];

function corsHeaders(request, env) {
  // 无默认 Origin（仓库不写死个人域名）：未配置 ALLOWED_ORIGIN 时
  // 不放行任何跨域请求；同源请求不依赖 CORS，不受影响。
  // 生产部署时须显式设置 ALLOWED_ORIGIN 为时钟页 Origin。
  const allowed = env.ALLOWED_ORIGIN;
  if (!allowed) return {};
  const origin = request.headers.get('Origin');
  if (origin !== allowed) return {};
  return {
    'Access-Control-Allow-Origin': allowed,
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Provisional-Secret',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

// nowOverride 仅供测试注入固定时间（提醒的跨天/跨年场景），生产不传。
export async function handleRequest(request, env, nowOverride = null) {
  const now = typeof nowOverride === 'number' ? nowOverride : Date.now();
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

    // 非 API 的 GET/HEAD 交给静态资源（后台 SPA）。wrangler 配置里
    // run_worker_first 只让 /api/* 先进 Worker，静态文件通常由 assets
    // 直接服务；这里是兜底（本地测试或配置变化时）。ASSETS 不存在
    // （如纯 API 部署/单元测试）时回 404 JSON，不报错。
    if (!url.pathname.startsWith('/api/')
      && (request.method === 'GET' || request.method === 'HEAD')) {
      if (env.ASSETS && typeof env.ASSETS.fetch === 'function') {
        return env.ASSETS.fetch(request);
      }
      fail(404, 'not_found', '页面不存在');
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
      const response = await handler(request, env, now, params, url);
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

// cron 每小时抓天气（wrangler.toml [triggers]）。失败只记日志，
// refreshWeather 已保留旧缓存并记录 status/error，不让定时任务报错刷屏。
export async function scheduled(event, env, ctx) {
  const now = Date.now();
  try {
    await refreshWeather(env, now);
  } catch (error) {
    console.error('scheduled weather refresh failed:', error.message);
  }
  try {
    await cleanupExpired(env, now);
  } catch (error) {
    console.error('scheduled cleanup failed:', error.message);
  }
}

// 不能直接把 handleRequest 当 fetch：运行时第三参是 ctx，会被误当 nowOverride。
export default { fetch: (request, env) => handleRequest(request, env), scheduled };
