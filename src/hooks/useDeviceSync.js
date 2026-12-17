import axios from 'axios'
import { computed, ref } from 'vue'

// M3 设备同步：单例模块，App 与各视图共享同一份状态。
// iOS 9 约束：无 fetch（axios 走 XHR）、localStorage 可能抛错（隐私模式）需兜底。
const TOKEN_KEY = 'ipad-clock:device-token'
const API_BASE_KEY = 'ipad-clock:api-base'
const NAME_KEY = 'ipad-clock:device-name'
const CACHE_KEY = 'ipad-clock:state-cache'
const POLL_MS = 5000
const MAX_BACKOFF_MS = 60000

function storageGet(key) {
  try {
    return window.localStorage.getItem(key)
  }
  catch (e) {
    return null
  }
}

function storageSet(key, value) {
  try {
    if (value === null || value === undefined) window.localStorage.removeItem(key)
    else window.localStorage.setItem(key, value)
  }
  catch (e) { /* 隐私模式等场景下静默失败，内存状态仍可用 */ }
}

function parseQuery() {
  const query = {}
  const search = window.location.search.replace(/^\?/, '')
  if (!search) return query
  search.split('&').forEach((pair) => {
    const idx = pair.indexOf('=')
    if (idx === -1) query[decodeURIComponent(pair)] = ''
    else query[decodeURIComponent(pair.slice(0, idx))] = decodeURIComponent(pair.slice(idx + 1).replace(/\+/g, ' '))
  })
  return query
}

const query = parseQuery()
const previewMode = query.preview === '1'

// 服务器地址运行时配置（仓库不写死任何个人域名）：
// 优先级 构建环境变量 VITE_DEVICE_API_BASE > localStorage > URL 参数 ?api=
function normalizeApiBase(value) {
  if (!value || typeof value !== 'string') return ''
  const trimmed = value.trim().replace(/\/+$/, '')
  // 只接受 https://host[:port][/path]，拒绝空格与非 https
  if (!/^https:\/\/[^\s/]+(:\d+)?(\/[^\s]*)?$/.test(trimmed)) return ''
  return trimmed
}

function resolveApiBase() {
  const fromEnv = normalizeApiBase(import.meta.env && import.meta.env.VITE_DEVICE_API_BASE)
  if (fromEnv) return fromEnv
  const stored = normalizeApiBase(storageGet(API_BASE_KEY))
  if (stored) return stored
  const fromQuery = normalizeApiBase(query.api)
  if (fromQuery) {
    storageSet(API_BASE_KEY, fromQuery)
    return fromQuery
  }
  return ''
}

// --- 共享状态 ---
const paired = ref(false)
const deviceName = ref('')
const messages = ref([])
const reminders = ref([])
const weather = ref(null)
const settings = ref(null)
const paused = ref(false)
const pausedUntil = ref(null)
const signature = ref(null)
const lastSyncAt = ref(null) // 本地时间戳，最近一次成功同步
const online = ref(true)
const serverOffsetMs = ref(null) // 服务器时间 - 本地时间；null 表示未校准
const notice = ref('')
const showDeviceInfo = ref(false)
const previewMessage = ref(null)
const apiBase = ref('')
const needsApiBase = computed(() => !apiBase.value)

let token = null
let pollTimer = null
let failCount = 0
let initialized = false
let noticeTimer = null
let versionTimer = null
let initialAssetSignature = ''
let lastVersionCheckAt = 0

const messageMode = computed(() => {
  if (previewMode) return !!previewMessage.value
  // 提醒永远不进消息模式，只占正常布局的日期行（ReminderLine）
  return messages.value.length > 0
})

function showNotice(text) {
  notice.value = text
  if (noticeTimer) clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => {
    notice.value = ''
  }, 4000)
}

function updateOffset(serverTime, t0, t1) {
  if (typeof serverTime !== 'number') return
  // 往返中点近似：假设上下行延迟相等
  serverOffsetMs.value = Math.round(serverTime - (t0 + t1) / 2)
}

function saveCache() {
  storageSet(CACHE_KEY, JSON.stringify({
    signature: signature.value,
    messages: messages.value,
    reminders: reminders.value,
    weather: weather.value,
    settings: settings.value,
    paused: paused.value,
    paused_until: pausedUntil.value,
    device_name: deviceName.value,
    last_sync_at: lastSyncAt.value,
    server_offset_ms: serverOffsetMs.value,
  }))
}

function loadCache() {
  const raw = storageGet(CACHE_KEY)
  if (!raw) return
  try {
    const cache = JSON.parse(raw)
    signature.value = cache.signature || null
    messages.value = Array.isArray(cache.messages) ? cache.messages : []
    reminders.value = Array.isArray(cache.reminders) ? cache.reminders : []
    weather.value = cache.weather || null
    settings.value = cache.settings || null
    paused.value = !!cache.paused
    pausedUntil.value = cache.paused_until || null
    if (cache.device_name) deviceName.value = cache.device_name
    lastSyncAt.value = cache.last_sync_at || null
    if (typeof cache.server_offset_ms === 'number') serverOffsetMs.value = cache.server_offset_ms
  }
  catch (e) { /* 缓存损坏则忽略，等首次同步 */ }
}

function clearPairing(reason) {
  token = null
  paired.value = false
  deviceName.value = ''
  messages.value = []
  reminders.value = []
  weather.value = null
  settings.value = null
  paused.value = false
  pausedUntil.value = null
  signature.value = null
  serverOffsetMs.value = null
  storageSet(TOKEN_KEY, null)
  storageSet(NAME_KEY, null)
  storageSet(CACHE_KEY, null)
  if (pollTimer) clearTimeout(pollTimer)
  pollTimer = null
  if (reason) showNotice(reason)
}

function schedulePoll(delay) {
  if (pollTimer) clearTimeout(pollTimer)
  if (!paired.value || previewMode || !apiBase.value) return
  pollTimer = setTimeout(pollState, delay)
}

async function pollState() {
  if (!paired.value || !token || !apiBase.value) return
  const t0 = Date.now()
  try {
    const params = {}
    if (signature.value) params.since = signature.value
    const response = await axios.get(`${apiBase.value}/api/device/state`, {
      params,
      headers: { Authorization: `Bearer ${token}` },
      timeout: 10000,
    })
    const t1 = Date.now()
    const data = response.data || {}
    updateOffset(data.server_time, t0, t1)
    failCount = 0
    online.value = true
    lastSyncAt.value = t1
    if (data.changed) {
      signature.value = data.signature || null
      messages.value = Array.isArray(data.messages) ? data.messages : []
      reminders.value = Array.isArray(data.reminders) ? data.reminders : []
      weather.value = data.weather || null
      settings.value = data.settings || null
      paused.value = !!data.paused
      pausedUntil.value = data.paused_until || null
      if (data.device && data.device.name) {
        deviceName.value = data.device.name
        storageSet(NAME_KEY, deviceName.value)
      }
      saveCache()
    }
    else if (data.signature) {
      signature.value = data.signature
    }
    schedulePoll(POLL_MS)
  }
  catch (error) {
    const status = error && error.response && error.response.status
    if (status === 401 || status === 403) {
      clearPairing('设备令牌已失效，请重新配对')
      return
    }
    // 网络失败：保留最后状态显示，指数退避 5s→60s
    online.value = false
    failCount += 1
    const delay = Math.min(MAX_BACKOFF_MS, POLL_MS * Math.pow(2, failCount - 1))
    schedulePoll(delay)
  }
}

function startPolling() {
  failCount = 0
  schedulePoll(0)
}

// 保存服务器地址。改地址不清令牌：同一服务器换域名时可直接续用；
// 换到另一台服务器时旧令牌会被拒（401/403）并自动回未配对重新配对。
function setApiBase(value) {
  const normalized = normalizeApiBase(value)
  if (!normalized) return { ok: false, error: '请输入合法的 https 服务器地址，如 https://clock.example.com' }
  apiBase.value = normalized
  storageSet(API_BASE_KEY, normalized)
  if (paired.value && token) startPolling()
  return { ok: true }
}

// --- 配对 ---
async function createPairing() {
  const t0 = Date.now()
  const response = await axios.post(`${apiBase.value}/api/device/pairings`, {}, { timeout: 10000 })
  updateOffset(response.data && response.data.server_time, t0, Date.now())
  return response.data // { pairing_id, code, provisional_secret, expires_at, server_time }
}

async function checkPairing(pairingId, provisionalSecret) {
  const t0 = Date.now()
  const response = await axios.get(`${apiBase.value}/api/device/pairings/${encodeURIComponent(pairingId)}`, {
    headers: { 'X-Provisional-Secret': provisionalSecret },
    timeout: 10000,
  })
  updateOffset(response.data && response.data.server_time, t0, Date.now())
  return response.data // { status:'pending' } 或 { status:'claimed', device_token, device:{id,name} }
}

function completePairing(deviceToken, name) {
  token = deviceToken
  paired.value = true
  deviceName.value = name || ''
  signature.value = null
  storageSet(TOKEN_KEY, token)
  storageSet(NAME_KEY, deviceName.value)
  showNotice('配对成功')
  startPolling()
}

function unpair() {
  clearPairing('已解绑本设备')
  showDeviceInfo.value = false
}

// --- 已读 ---
async function markRead(item) {
  if (previewMode) {
    previewMessage.value = null
    return true
  }
  if (!token) return false
  try {
    if (item.type === 'reminder') {
      await axios.post(
        `${apiBase.value}/api/device/reminders/${encodeURIComponent(item.id)}/read`,
        { occurrence_date: item.occurrence_date },
        { headers: { Authorization: `Bearer ${token}` }, timeout: 10000 },
      )
      reminders.value = reminders.value.filter(r => !(r.id === item.id && r.occurrence_date === item.occurrence_date))
    }
    else {
      await axios.post(
        `${apiBase.value}/api/device/messages/${encodeURIComponent(item.publication_id)}/read`,
        {},
        { headers: { Authorization: `Bearer ${token}` }, timeout: 10000 },
      )
      messages.value = messages.value.filter(m => m.publication_id !== item.publication_id)
    }
    // 本地已移除；签名保留旧值，下轮轮询服务端签名已变会回 changed:true 全量校正
    saveCache()
    schedulePoll(POLL_MS)
    return true
  }
  catch (error) {
    const status = error && error.response && error.response.status
    if (status === 401 || status === 403) {
      clearPairing('设备令牌已失效，请重新配对')
      return false
    }
    showNotice('标记已读失败，请检查网络后重试')
    return false
  }
}

// --- 版本检查：凌晨正常模式每小时查一次构建资源哈希，有新版自动重载 ---
function assetSignatureFromHtml(html) {
  const matches = String(html).match(/assets\/[A-Za-z0-9_.-]+\.(?:js|css)/g)
  if (!matches || !matches.length) return ''
  return matches.sort().join('|')
}

async function checkVersion() {
  if (previewMode || messageMode.value || !initialAssetSignature) return
  const nowMs = Date.now() + (serverOffsetMs.value || 0)
  const hour = new Date(nowMs + (480 + new Date().getTimezoneOffset()) * 60000).getHours()
  if (hour < 3 || hour >= 4) return
  if (Date.now() - lastVersionCheckAt < 55 * 60 * 1000) return
  lastVersionCheckAt = Date.now()
  try {
    const base = window.location.href.split('#')[0].split('?')[0]
    const response = await axios.get(`${base}?vcheck=${Date.now()}`, {
      timeout: 10000,
      responseType: 'text',
      transformResponse: [data => data],
    })
    const signatureNow = assetSignatureFromHtml(response.data)
    if (signatureNow && signatureNow !== initialAssetSignature) {
      window.location.reload()
    }
  }
  catch (e) { /* 查不到就等下一小时，不打扰 */ }
}

// --- 预览模式：后台 iframe 通过 postMessage 推模拟消息 ---
function initPreview() {
  if (query.title || query.body) {
    previewMessage.value = {
      title: query.title || '',
      body: query.body || '',
      font_size: query.font_size || 'm',
      color: query.color || '#ffffff',
      align: query.align || 'center',
      bold: query.bold === '1' || query.bold === 'true',
    }
  }
  window.addEventListener('message', (event) => {
    const data = event && event.data
    if (!data || data.type !== 'ipad-clock-preview') return
    if (data.message === null) {
      previewMessage.value = null
      return
    }
    const m = data.message || {}
    previewMessage.value = {
      title: m.title || '',
      body: m.body || '',
      font_size: m.font_size || 'm',
      color: m.color || '#ffffff',
      align: m.align || 'center',
      bold: !!m.bold,
    }
  })
  // 告诉父窗口已就绪，后台收到后推当前预览内容
  if (window.parent && window.parent !== window) {
    window.parent.postMessage({ type: 'ipad-clock-preview-ready' }, '*')
  }
}

function initDeviceSync() {
  if (initialized) return
  initialized = true
  if (previewMode) {
    initPreview()
    return
  }
  apiBase.value = resolveApiBase()
  initialAssetSignature = assetSignatureFromHtml(document.documentElement.innerHTML)
  versionTimer = setInterval(checkVersion, 10 * 60 * 1000)
  token = storageGet(TOKEN_KEY)
  if (token) {
    paired.value = true
    deviceName.value = storageGet(NAME_KEY) || ''
    loadCache() // 先用缓存渲染，再同步校正
    startPolling()
  }
}

export function useDeviceSync() {
  return {
    previewMode,
    paired,
    deviceName,
    messages,
    reminders,
    weather,
    settings,
    paused,
    pausedUntil,
    lastSyncAt,
    online,
    serverOffsetMs,
    notice,
    showDeviceInfo,
    previewMessage,
    messageMode,
    apiBase,
    needsApiBase,
    setApiBase,
    initDeviceSync,
    createPairing,
    checkPairing,
    completePairing,
    unpair,
    markRead,
    showNotice,
  }
}
