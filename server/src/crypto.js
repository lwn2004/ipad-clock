// 密码与令牌相关的加密工具，全部基于 WebCrypto，Worker 与 Node 通用。

export const PBKDF2_ITERATIONS = 100000;

const encoder = new TextEncoder();

export function base64UrlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(text) {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/')
    + '='.repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** 生成不可猜测的令牌（默认 32 字节熵，base64url）。 */
export function randomToken(bytes = 32) {
  return base64UrlEncode(randomBytes(bytes));
}

export function randomId() {
  return base64UrlEncode(randomBytes(16));
}

/** 令牌入库前哈希：数据库泄露也拿不到可用令牌。 */
export async function sha256Base64Url(text) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return base64UrlEncode(new Uint8Array(digest));
}

/** 恒定时间比较，避免时序侧信道。长度不同也走完短串长度。 */
export function timingSafeEqual(a, b) {
  const left = typeof a === 'string' ? encoder.encode(a) : a;
  const right = typeof b === 'string' ? encoder.encode(b) : b;
  let diff = left.length ^ right.length;
  const length = Math.min(left.length, right.length);
  for (let i = 0; i < length; i += 1) diff |= left[i] ^ right[i];
  return diff === 0;
}

async function derivePassword(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}

export async function hashPassword(password, iterations = PBKDF2_ITERATIONS) {
  const salt = randomBytes(16);
  const hash = await derivePassword(password, salt, iterations);
  return {
    hash: base64UrlEncode(hash),
    salt: base64UrlEncode(salt),
    iterations,
  };
}

export async function verifyPassword(password, stored) {
  const hash = await derivePassword(
    password,
    base64UrlDecode(stored.salt),
    stored.iterations,
  );
  return timingSafeEqual(hash, base64UrlDecode(stored.hash));
}

// 配对码字母表去掉易混淆的 0/O/1/I/L，8 位约 40 bit 熵，
// 加上 10 分钟有效期与认领限流，足够防枚举。
const PAIRING_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

export function randomPairingCode(length = 8) {
  let code = '';
  while (code.length < length) {
    for (const byte of randomBytes(length)) {
      // 拒绝采样，避免取模偏差。
      if (byte < 256 - (256 % PAIRING_ALPHABET.length)) {
        code += PAIRING_ALPHABET[byte % PAIRING_ALPHABET.length];
        if (code.length === length) break;
      }
    }
  }
  return code;
}
