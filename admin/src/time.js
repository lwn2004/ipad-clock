// 北京时间工具：后台所有时间输入/显示都按 Asia/Shanghai 理解，
// 与管理员手机/电脑所在时区无关。北京无夏令时，固定 UTC+8。

const BEIJING_OFFSET_MS = 8 * 60 * 60 * 1000

function pad(n) {
  return String(n).padStart(2, '0')
}

/**
 * datetime-local 输入值（"YYYY-MM-DDTHH:mm"，按北京时间理解）转 epoch ms。
 * 非法输入返回 null。
 */
export function beijingLocalToEpoch(value) {
  if (typeof value !== 'string')
    return null
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(value.trim())
  if (!match)
    return null
  const [, y, mo, d, h, mi, s] = match
  const utc = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s || 0))
  // 校验日期真实存在（如 2 月 30 日会被 Date.UTC 进位，要拒绝）
  const check = new Date(utc)
  if (check.getUTCFullYear() !== Number(y) || check.getUTCMonth() !== Number(mo) - 1
    || check.getUTCDate() !== Number(d) || check.getUTCHours() !== Number(h)
    || check.getUTCMinutes() !== Number(mi)) {
    return null
  }
  return utc - BEIJING_OFFSET_MS
}

/** epoch ms 转 datetime-local 输入值（北京时间墙钟）。 */
export function epochToBeijingLocal(epoch) {
  if (!Number.isFinite(epoch))
    return ''
  const d = new Date(epoch + BEIJING_OFFSET_MS)
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`
}

/** epoch ms 转展示文本（北京时间）：2026-12-16 18:30 */
export function formatBeijing(epoch) {
  if (!Number.isFinite(epoch))
    return '—'
  const d = new Date(epoch + BEIJING_OFFSET_MS)
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`
}

/** 相对时间粗略描述，用于设备最后连接。 */
export function formatAgo(epoch, now = Date.now()) {
  if (!Number.isFinite(epoch))
    return '从未连接'
  const diff = now - epoch
  if (diff < 60 * 1000)
    return '刚刚'
  if (diff < 60 * 60 * 1000)
    return `${Math.floor(diff / 60000)} 分钟前`
  if (diff < 24 * 60 * 60 * 1000)
    return `${Math.floor(diff / 3600000)} 小时前`
  return formatBeijing(epoch)
}
