<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { api, setUnauthorizedHandler } from './api.js'
import { beijingLocalToEpoch, epochToBeijingLocal, formatAgo, formatBeijing } from './time.js'

// 路由：hash 路由（#/messages 等）。选它是因为不依赖服务端 fallback、
// 深链刷新永远落在 index.html；assets 的 SPA fallback 只是双保险。
const route = ref('home')
const booting = ref(true)
const initialized = ref(true)
const user = ref(null)
const toast = ref('')
let toastTimer = null

function showToast(message) {
  toast.value = message
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { toast.value = '' }, 3000)
}

function go(name) {
  route.value = name
  location.hash = `#/${name}`
}

function syncRouteFromHash() {
  const name = location.hash.replace(/^#\//, '') || 'home'
  route.value = ['home', 'messages', 'reminders', 'devices', 'logs', 'settings', 'login', 'setup'].includes(name) ? name : 'home'
  // 刷新/后退/前进都走 hashchange，这里统一触发数据加载，
  // 否则页面恢复了但列表是空的。未登录时 loadRouteData 内部会挡住。
  loadRouteData(route.value)
}

setUnauthorizedHandler(() => {
  user.value = null
  go(initialized.value ? 'login' : 'setup')
})

onMounted(async () => {
  syncRouteFromHash()
  window.addEventListener('hashchange', syncRouteFromHash)
  try {
    const status = await api('/api/admin/bootstrap-status')
    initialized.value = status.initialized
    if (!status.initialized) {
      go('setup')
      return
    }
    const me = await api('/api/admin/me')
    user.value = me.username
    if (route.value === 'login' || route.value === 'setup')
      go('home')
    // 首次进入按当前路由加载（刷新停在 #/messages 就加载消息列表）
    loadRouteData(route.value)
  }
  catch {
    if (initialized.value)
      go('login')
  }
  finally {
    booting.value = false
  }
})

// ---------- 首次设置 / 登录 ----------
const setupForm = reactive({ token: '', password: '', confirm: '' })
const setupError = ref('')
const setupBusy = ref(false)

async function submitSetup() {
  setupError.value = ''
  if (setupForm.password.length < 8) {
    setupError.value = '密码至少 8 位'
    return
  }
  if (setupForm.password !== setupForm.confirm) {
    setupError.value = '两次输入的密码不一致'
    return
  }
  setupBusy.value = true
  try {
    await api('/api/admin/bootstrap', {
      method: 'POST',
      body: { password: setupForm.password },
      headers: { 'X-Setup-Token': setupForm.token.trim() },
    })
    initialized.value = true
    setupForm.token = ''
    setupForm.password = ''
    setupForm.confirm = ''
    showToast('管理员已创建，请登录。记得删除 SETUP_TOKEN secret')
    go('login')
  }
  catch (error) {
    setupError.value = error.message
  }
  finally {
    setupBusy.value = false
  }
}

const loginForm = reactive({ username: 'admin', password: '' })
const loginError = ref('')
const loginBusy = ref(false)

async function submitLogin() {
  loginError.value = ''
  loginBusy.value = true
  try {
    const result = await api('/api/admin/login', {
      method: 'POST',
      body: { username: loginForm.username.trim(), password: loginForm.password },
    })
    user.value = result.username
    loginForm.password = ''
    go('home')
    loadRouteData('home')
  }
  catch (error) {
    loginError.value = error.message
  }
  finally {
    loginBusy.value = false
  }
}

async function logout() {
  try {
    await api('/api/admin/logout', { method: 'POST' })
  }
  catch {
    // 会话已失效也按退出处理
  }
  user.value = null
  go('login')
}

// ---------- 首页 ----------
const home = reactive({
  online: 0, devices: 0, unread: 0, unreadCapped: false, loading: false,
  weather: null, weatherRefreshing: false,
  // pauseKnown：暂停状态是否成功加载过。首次加载失败时状态未知，
  // 按钮保持禁用防误点覆盖原定恢复时间（徽标显示「状态未知」）。
  paused: false, pausedUntil: null, pauseBusy: false, pauseUntilLocal: '', pauseKnown: false,
})

// WMO 天气代码中文描述，与时钟前端 src/utils/weather.js 同口径。
const WEATHER_TEXT = {
  0: '晴朗', 1: '晴间多云', 2: '多云', 3: '阴', 45: '雾', 48: '沉积雾',
  51: '小毛毛雨', 53: '毛毛雨', 55: '大毛毛雨', 56: '轻微冻毛毛雨', 57: '冻毛毛雨',
  61: '小雨', 63: '中雨', 65: '大雨', 66: '轻微冻雨', 67: '冻雨',
  71: '小雪', 73: '中雪', 75: '大雪', 77: '雪粒',
  80: '小阵雨', 81: '阵雨', 82: '强阵雨', 85: '小阵雪', 86: '阵雪',
  95: '雷阵雨', 96: '雷雨伴有冰雹', 99: '强雷雨伴冰雹',
}

function weatherText(code) {
  return WEATHER_TEXT[code] || '未知'
}

function roundOrDash(value) {
  return typeof value === 'number' ? Math.round(value) : '—'
}

async function loadHome() {
  if (!user.value)
    return
  home.loading = true
  try {
    // allSettled：某个接口失败不拖垮其他卡片；暂停状态只要设置
    // 接口成功就可知，失败则保持未知（按钮禁用，见模板）。
    const [devicesResult, activeResult, weatherResult, settingsResult] = await Promise.allSettled([
      api('/api/admin/devices'),
      // 复用消息列表接口数未读：limit=100，满页时显示 100+。
      // 家庭规模够用，不为一个数字加汇总接口；量大了再加。
      api('/api/admin/messages?status=active&limit=100'),
      api('/api/admin/weather'),
      api('/api/admin/settings'),
    ])
    if (settingsResult.status === 'fulfilled' && !home.pauseBusy) {
      home.paused = Boolean(settingsResult.value.paused)
      home.pausedUntil = settingsResult.value.paused_until ?? null
      home.pauseKnown = true
    }
    if (weatherResult.status === 'fulfilled')
      home.weather = weatherResult.value.weather
    if (devicesResult.status === 'fulfilled') {
      home.devices = devicesResult.value.devices.length
      home.online = devicesResult.value.devices.filter(d => d.online).length
    }
    if (activeResult.status === 'fulfilled') {
      home.unread = activeResult.value.publications.length
      home.unreadCapped = Boolean(activeResult.value.next_cursor)
    }
    const failed = [devicesResult, activeResult, weatherResult, settingsResult]
      .find(result => result.status === 'rejected')
    if (failed)
      showToast(failed.reason.message)
  }
  finally {
    home.loading = false
  }
}

// 手动刷新天气入口只放首页天气卡片，设置页选城后自动调一次刷新接口。
async function refreshWeather() {
  home.weatherRefreshing = true
  try {
    const result = await api('/api/admin/weather/refresh', { method: 'POST' })
    home.weather = result.weather
    showToast(result.refreshed
      ? '天气已更新'
      : result.reason === 'city_changed'
        ? '抓取期间城市已变更，旧城市天气已丢弃，请再刷新一次'
        : '刚更新过，5 分钟内不重复抓取')
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    home.weatherRefreshing = false
  }
}

// 暂停/恢复：暂停期间 iPad 只显示时钟天气，消息与提醒不下发。
// paused_until 为 2100 年哨兵值时表示无限期。
function pauseUntilText() {
  if (!home.pausedUntil)
    return ''
  return home.pausedUntil >= Date.UTC(2100, 0, 1)
    ? '无限期，手动恢复前不显示消息与提醒'
    : `暂停至 ${formatBeijing(home.pausedUntil)} 自动恢复`
}

async function pauseDisplay(until) {
  // 暂停中直接改期/转无限期也走这里（服务端覆盖 paused_until），
  // 不必先恢复，避免 iPad 闪现消息提醒。
  const wasPaused = home.paused
  home.pauseBusy = true
  try {
    const result = await api('/api/admin/pause', { method: 'POST', body: { until } })
    home.paused = result.paused
    home.pausedUntil = result.paused_until
    home.pauseKnown = true
    showToast(wasPaused ? '已修改暂停时间' : '已暂停显示')
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    home.pauseBusy = false
  }
}

function pauseUntilTime() {
  const until = beijingLocalToEpoch(home.pauseUntilLocal)
  if (!until) {
    showToast('先选择恢复时间')
    return
  }
  pauseDisplay(until)
}

async function resumeDisplay() {
  home.pauseBusy = true
  try {
    const result = await api('/api/admin/resume', { method: 'POST', body: {} })
    home.paused = result.paused
    home.pausedUntil = result.paused_until
    home.pauseKnown = true
    showToast('已恢复显示')
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    home.pauseBusy = false
  }
}

// ---------- 消息 ----------
const STATUS_TABS = [
  { key: '', label: '全部' },
  { key: 'active', label: '显示中' },
  { key: 'scheduled', label: '预约中' },
  { key: 'read', label: '已读' },
  { key: 'expired', label: '已过期' },
  { key: 'cancelled', label: '已取消' },
]
const STATUS_LABELS = { active: '显示中', scheduled: '预约中', read: '已读', expired: '已过期', cancelled: '已取消' }
const FONT_SIZES = [
  { key: 's', label: '小', preview: 20 },
  { key: 'm', label: '中', preview: 28 },
  { key: 'l', label: '大', preview: 38 },
  { key: 'xl', label: '特大', preview: 50 },
]
const COLORS = ['#ffffff', '#ffd60a', '#ff9f0a', '#ff453a', '#30d158', '#64d2ff', '#ff6482']

const msgTab = ref('')
const msgList = ref([])
const msgCursor = ref(null)
const msgLoading = ref(false)

async function loadMessages(reset = true) {
  msgLoading.value = true
  try {
    const params = new URLSearchParams({ limit: '20' })
    if (msgTab.value)
      params.set('status', msgTab.value)
    if (!reset && msgCursor.value)
      params.set('cursor', msgCursor.value)
    const result = await api(`/api/admin/messages?${params}`)
    msgList.value = reset ? result.publications : [...msgList.value, ...result.publications]
    msgCursor.value = result.next_cursor
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    msgLoading.value = false
  }
}

function switchTab(key) {
  msgTab.value = key
  loadMessages(true)
}

// 消息表单：mode = create | edit | republish
const formVisible = ref(false)
const formMode = ref('create')
const formId = ref(null)
const formError = ref('')
const formBusy = ref(false)
const form = reactive({
  title: '',
  body: '',
  font_size: 'm',
  color: '#ffffff',
  align: 'center',
  bold: false,
  publishMode: 'now', // now | scheduled
  publishLocal: '',
  expireMode: 'never', // never | duration | at
  durationMinutes: 60,
  expireLocal: '',
  originalStatus: '',
})

function resetForm() {
  Object.assign(form, {
    title: '',
    body: '',
    font_size: 'm',
    color: '#ffffff',
    align: 'center',
    bold: false,
    publishMode: 'now',
    publishLocal: epochToBeijingLocal(Date.now() + 60 * 60 * 1000),
    expireMode: 'never',
    durationMinutes: 60,
    expireLocal: epochToBeijingLocal(Date.now() + 24 * 60 * 60 * 1000),
    originalStatus: '',
  })
  formError.value = ''
}

function openCreate() {
  formMode.value = 'create'
  formId.value = null
  resetForm()
  formVisible.value = true
}

function fillFormFrom(pub) {
  resetForm()
  Object.assign(form, {
    title: pub.title,
    body: pub.body,
    font_size: pub.font_size,
    color: pub.color,
    align: pub.align,
    bold: pub.bold,
    originalStatus: pub.status,
  })
  if (pub.status === 'scheduled') {
    form.publishMode = 'scheduled'
    form.publishLocal = epochToBeijingLocal(pub.publish_at)
  }
  if (pub.expires_at) {
    form.expireMode = 'at'
    form.expireLocal = epochToBeijingLocal(pub.expires_at)
  }
}

function openEdit(pub) {
  formMode.value = 'edit'
  formId.value = pub.id
  fillFormFrom(pub)
  formVisible.value = true
}

function openRepublish(pub) {
  formMode.value = 'republish'
  formId.value = pub.id
  fillFormFrom(pub)
  form.publishMode = 'now'
  form.expireMode = 'never'
  formVisible.value = true
}

const editingActive = computed(() => formMode.value === 'edit' && form.originalStatus === 'active')
const previewFontSize = computed(() => FONT_SIZES.find(f => f.key === form.font_size)?.preview || 28)

// 真实预览：iframe 嵌时钟页预览模式，表单变化 postMessage 同步。
// 时钟页地址不在仓库写死：在「设置」里填写，存浏览器 localStorage。
// 未填或 iframe 加载完成前显示模拟预览兜底（时钟页不可达时也不空白）。
const CLOCK_PAGE_URL_KEY = 'ipad-clock:clock-page-url'
const clockPageUrl = ref('')
try {
  clockPageUrl.value = window.localStorage.getItem(CLOCK_PAGE_URL_KEY) || ''
}
catch { /* localStorage 不可用则仅本次会话 */ }
const clockPageInput = ref(clockPageUrl.value)
const clockPageError = ref('')

const previewOrigin = computed(() => {
  try {
    return clockPageUrl.value ? new URL(clockPageUrl.value).origin : ''
  }
  catch {
    return ''
  }
})
const previewSrc = computed(() => {
  if (!clockPageUrl.value || !previewOrigin.value)
    return ''
  const sep = clockPageUrl.value.includes('?') ? '&' : '?'
  return `${clockPageUrl.value}${sep}preview=1`
})

function saveClockPageUrl() {
  const value = clockPageInput.value.trim()
  clockPageError.value = ''
  if (value) {
    let parsed
    try {
      parsed = new URL(value)
    }
    catch {
      clockPageError.value = '请输入合法的时钟页地址，如 https://example.github.io/ipad-clock/'
      return
    }
    if (parsed.protocol !== 'https:') {
      clockPageError.value = '时钟页地址必须是 https'
      return
    }
  }
  clockPageUrl.value = value
  previewFrameLoaded.value = false
  try {
    if (value)
      window.localStorage.setItem(CLOCK_PAGE_URL_KEY, value)
    else
      window.localStorage.removeItem(CLOCK_PAGE_URL_KEY)
  }
  catch { /* 存不下也已在本次会话生效 */ }
  showToast(value ? '时钟页地址已保存' : '时钟页地址已清除，预览改用模拟图')
}

const previewFrame = ref(null)
const previewFrameLoaded = ref(false)

function sendPreview() {
  const frame = previewFrame.value
  if (!frame || !frame.contentWindow || !previewOrigin.value)
    return
  frame.contentWindow.postMessage({
    type: 'ipad-clock-preview',
    message: {
      title: form.title,
      body: form.body,
      font_size: form.font_size,
      color: form.color,
      align: form.align,
      bold: form.bold,
    },
  }, previewOrigin.value)
}

function onPreviewFrameLoad() {
  previewFrameLoaded.value = true
  sendPreview()
}

watch(
  () => [form.title, form.body, form.font_size, form.color, form.align, form.bold],
  () => sendPreview(),
)
watch(formVisible, (visible) => {
  if (!visible)
    previewFrameLoaded.value = false
})
const titleCount = computed(() => [...form.title].length)
const bodyCount = computed(() => [...form.body].length)

function buildSchedulePayload() {
  const payload = {}
  if (editingActive.value) {
    // 已发布，发布时间不可改，表单里也不再显示发布方式选择，不传 publish_at
  }
  else if (formMode.value === 'edit' && form.originalStatus === 'scheduled' && form.publishMode === 'now') {
    // 预约改立即：publish_at: null 是服务端约定（改成立即发布）
    payload.publish_at = null
  }
  else if (form.publishMode === 'scheduled') {
    const epoch = beijingLocalToEpoch(form.publishLocal)
    if (epoch === null)
      throw new Error('发布时间不合法')
    if (epoch <= Date.now())
      throw new Error('预约发布时间必须是未来时间（北京时间）')
    payload.publish_at = epoch
  }
  if (form.expireMode === 'duration') {
    const minutes = Number(form.durationMinutes)
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 43200)
      throw new Error('有效时长需为 1–43200 分钟的整数')
    if (editingActive.value) {
      // 显示中消息的 duration_minutes 按原发布时间起算，可能保存即过期；
      // 改传 expires_at 从现在起算。新建/预约仍按 publish_at 起算。
      payload.expires_at = Date.now() + minutes * 60 * 1000
    }
    else {
      payload.duration_minutes = minutes
    }
  }
  else if (form.expireMode === 'at') {
    const epoch = beijingLocalToEpoch(form.expireLocal)
    if (epoch === null)
      throw new Error('过期时间不合法')
    payload.expires_at = epoch
  }
  else if (formMode.value === 'edit') {
    payload.expires_at = null
  }
  return payload
}

async function submitMessage() {
  formError.value = ''
  if (titleCount.value > 40) {
    formError.value = '标题不能超过 40 字'
    return
  }
  if (bodyCount.value > 200) {
    formError.value = '正文不能超过 200 字'
    return
  }
  if (!form.title.trim() && !form.body.trim()) {
    formError.value = '标题和正文至少填一项'
    return
  }
  let schedule
  try {
    schedule = buildSchedulePayload()
  }
  catch (error) {
    formError.value = error.message
    return
  }
  formBusy.value = true
  try {
    if (formMode.value === 'create') {
      await api('/api/admin/messages', {
        method: 'POST',
        body: {
          title: form.title,
          body: form.body,
          font_size: form.font_size,
          color: form.color,
          align: form.align,
          bold: form.bold,
          ...schedule,
        },
      })
      showToast('消息已发布')
    }
    else if (formMode.value === 'edit') {
      await api(`/api/admin/messages/${formId.value}`, {
        method: 'PATCH',
        body: {
          title: form.title,
          body: form.body,
          font_size: form.font_size,
          color: form.color,
          align: form.align,
          bold: form.bold,
          ...schedule,
        },
      })
      showToast('消息已更新')
    }
    else {
      // 重新发布只带时间参数，内容沿用原消息（表单里内容只读预览）
      await api(`/api/admin/messages/${formId.value}/republish`, {
        method: 'POST',
        body: schedule,
      })
      showToast('已重新发布')
    }
    formVisible.value = false
    loadMessages(true)
    loadHome()
  }
  catch (error) {
    formError.value = error.message
  }
  finally {
    formBusy.value = false
  }
}

async function cancelMessage(pub) {
  if (!window.confirm('确定取消这条消息？取消后 iPad 不再显示。'))
    return
  try {
    await api(`/api/admin/messages/${pub.id}/cancel`, { method: 'POST' })
    showToast('已取消')
    loadMessages(true)
    loadHome()
  }
  catch (error) {
    showToast(error.message)
  }
}

// ---------- 设备 ----------
const devices = ref([])
const devicesLoading = ref(false)
const claimForm = reactive({ code: '', name: '' })
const claimError = ref('')
const claimBusy = ref(false)

async function loadDevices() {
  devicesLoading.value = true
  try {
    const result = await api('/api/admin/devices')
    devices.value = result.devices
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    devicesLoading.value = false
  }
}

async function submitClaim() {
  claimError.value = ''
  if (!claimForm.code.trim() || !claimForm.name.trim()) {
    claimError.value = '配对码和设备名都要填'
    return
  }
  claimBusy.value = true
  try {
    await api('/api/admin/devices/claim', {
      method: 'POST',
      body: { code: claimForm.code.trim(), device_name: claimForm.name.trim() },
    })
    claimForm.code = ''
    claimForm.name = ''
    showToast('认领成功，iPad 领取令牌后即完成配对')
    loadDevices()
    loadHome()
  }
  catch (error) {
    claimError.value = error.message
  }
  finally {
    claimBusy.value = false
  }
}

async function toggleDevice(device) {
  const action = device.status === 'disabled' ? 'enable' : 'disable'
  if (action === 'disable' && !window.confirm(`确定禁用「${device.name}」？禁用后它不能再获取消息。`))
    return
  try {
    await api(`/api/admin/devices/${device.id}/${action}`, { method: 'POST' })
    showToast(action === 'disable' ? '设备已禁用' : '设备已启用')
    loadDevices()
    loadHome()
  }
  catch (error) {
    showToast(error.message)
  }
}

// ---------- 设置 ----------
// 城市只走搜索选择（存名称+经纬度），不提供手动改名：
// 名称与坐标必须对应，手填名字会让天气标错城市。
const currentCity = reactive({ city_name: '', latitude: null, longitude: null })
const cityQuery = ref('')
const cityResults = ref([])
const citySearching = ref(false)
const cityBusy = ref(false)
const settingsLoading = ref(false)
const passwordForm = reactive({ current: '', next: '', confirm: '' })
const passwordError = ref('')
const passwordBusy = ref(false)

async function loadSettings() {
  settingsLoading.value = true
  try {
    const result = await api('/api/admin/settings')
    currentCity.city_name = result.city_name
    currentCity.latitude = result.latitude
    currentCity.longitude = result.longitude
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    settingsLoading.value = false
  }
}

async function searchCities() {
  const query = cityQuery.value.trim()
  if (!query) {
    showToast('先输入城市名')
    return
  }
  citySearching.value = true
  try {
    cityResults.value = await api(`/api/admin/cities?q=${encodeURIComponent(query)}`)
    if (!cityResults.value.length)
      showToast('没搜到这个城市，换个名字试试')
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    citySearching.value = false
  }
}

async function selectCity(city) {
  cityBusy.value = true
  try {
    const result = await api('/api/admin/settings', {
      method: 'PUT',
      body: { city_name: city.name, latitude: city.latitude, longitude: city.longitude },
    })
    currentCity.city_name = result.city_name
    currentCity.latitude = result.latitude
    currentCity.longitude = result.longitude
    cityResults.value = []
    cityQuery.value = ''
    // 换城后立刻抓一次新城市天气（服务端对换城不受 5 分钟限流）。
    try {
      const weather = await api('/api/admin/weather/refresh', { method: 'POST' })
      home.weather = weather.weather
      showToast(weather.refreshed
        ? `已切换到${result.city_name}，天气已更新`
        : weather.reason === 'city_changed'
          ? `已切换到${result.city_name}，抓取期间城市又被改动，请在首页刷新天气`
          : `已切换到${result.city_name}，天气刚更新过`)
    }
    catch {
      showToast(`已切换到${result.city_name}，天气刷新失败，稍后在首页重试`)
    }
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    cityBusy.value = false
  }
}

async function submitPassword() {
  passwordError.value = ''
  if (passwordForm.next.length < 8) {
    passwordError.value = '新密码至少 8 位'
    return
  }
  if (passwordForm.next !== passwordForm.confirm) {
    passwordError.value = '两次输入的新密码不一致'
    return
  }
  passwordBusy.value = true
  try {
    await api('/api/admin/change-password', {
      method: 'POST',
      body: { current_password: passwordForm.current, new_password: passwordForm.next },
    })
    passwordForm.current = ''
    passwordForm.next = ''
    passwordForm.confirm = ''
    showToast('密码已修改，其他设备的登录已失效')
  }
  catch (error) {
    passwordError.value = error.message
  }
  finally {
    passwordBusy.value = false
  }
}

// ---------- 日期提醒 ----------
const reminderList = ref([])
const presetList = ref([])
const remindersLoading = ref(false)
const reminderFormVisible = ref(false)
const reminderEditingId = ref(null)
const reminderFormBusy = ref(false)
const reminderFormError = ref('')
const presetBusyKey = ref('')
const REMINDER_KINDS = [
  { key: 'birthday', label: '生日' },
  { key: 'anniversary', label: '纪念日' },
  { key: 'festival', label: '节日' },
  { key: 'custom', label: '自定义' },
]
const REMINDER_TYPES = [
  { key: 'solar_yearly', label: '公历每年' },
  { key: 'lunar_yearly', label: '农历每年' },
  { key: 'once', label: '一次性' },
  { key: 'nth_weekday', label: '第几个星期几' },
]
const WEEKDAYS = ['周日', '周一', '周二', '周三', '周四', '周五', '周六']
const reminderForm = reactive({
  title: '', kind: 'birthday', calendar_type: 'solar_yearly',
  month: 1, day: 1, is_leap_month: false, nth: 1, weekday: 0,
  once_date: '', start_year: '', advance_days: 0, enabled: true,
})

async function loadReminders() {
  remindersLoading.value = true
  try {
    const [reminders, presets] = await Promise.all([
      api('/api/admin/reminders'),
      api('/api/admin/reminders/presets'),
    ])
    reminderList.value = reminders.reminders
    presetList.value = presets.presets
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    remindersLoading.value = false
  }
}

function reminderRuleText(item) {
  const monthNames = ['正', '二', '三', '四', '五', '六', '七', '八', '九', '十', '冬', '腊']
  switch (item.calendar_type) {
    case 'solar_yearly': return `公历 ${item.month} 月 ${item.day} 日`
    case 'lunar_yearly':
      return `农历${item.is_leap_month ? '闰' : ''}${monthNames[item.month - 1]}月${item.day}日`
    case 'once': return `一次性 ${item.once_date}`
    case 'nth_weekday': return `${item.month} 月第 ${item.nth} 个${WEEKDAYS[item.weekday]}`
    case 'qingming': return '清明节气'
    case 'lunar_last_day': return '腊月最后一天'
    default: return item.calendar_type
  }
}

function daysUntilText(item) {
  if (item.days_until === null || item.days_until === undefined)
    return '已结束'
  if (item.days_until === 0)
    return `今天（${item.next_occurrence_date}）`
  return `还有 ${item.days_until} 天（${item.next_occurrence_date}）`
}

async function togglePreset(preset) {
  presetBusyKey.value = preset.key
  try {
    await api(
      `/api/admin/reminders/presets/${preset.key}/${preset.enabled ? 'disable' : 'enable'}`,
      { method: 'POST', body: {} },
    )
    showToast(preset.enabled ? `已停用${preset.title}` : `已启用${preset.title}`)
    await loadReminders()
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    presetBusyKey.value = ''
  }
}

function openReminderCreate() {
  reminderEditingId.value = null
  Object.assign(reminderForm, {
    title: '', kind: 'birthday', calendar_type: 'solar_yearly',
    month: 1, day: 1, is_leap_month: false, nth: 1, weekday: 0,
    once_date: '', start_year: '', advance_days: 0, enabled: true,
  })
  reminderFormError.value = ''
  reminderFormVisible.value = true
}

function openReminderEdit(item) {
  reminderEditingId.value = item.id
  Object.assign(reminderForm, {
    title: item.title, kind: item.kind, calendar_type: item.calendar_type,
    month: item.month ?? 1, day: item.day ?? 1,
    is_leap_month: item.is_leap_month, nth: item.nth ?? 1,
    weekday: item.weekday ?? 0, once_date: item.once_date ?? '',
    start_year: item.start_year ?? '', advance_days: item.advance_days,
    enabled: item.enabled,
  })
  reminderFormError.value = ''
  reminderFormVisible.value = true
}

async function submitReminder() {
  reminderFormError.value = ''
  const body = {
    title: reminderForm.title.trim(),
    kind: reminderForm.kind,
    calendar_type: reminderForm.calendar_type,
    advance_days: Number(reminderForm.advance_days),
    enabled: reminderForm.enabled,
    start_year: reminderForm.start_year === '' || reminderForm.start_year === null
      ? null
      : Number(reminderForm.start_year),
  }
  if (reminderForm.calendar_type === 'solar_yearly'
    || reminderForm.calendar_type === 'lunar_yearly') {
    body.month = Number(reminderForm.month)
    body.day = Number(reminderForm.day)
    if (reminderForm.calendar_type === 'lunar_yearly')
      body.is_leap_month = reminderForm.is_leap_month
  }
  else if (reminderForm.calendar_type === 'nth_weekday') {
    body.month = Number(reminderForm.month)
    body.nth = Number(reminderForm.nth)
    body.weekday = Number(reminderForm.weekday)
  }
  else if (reminderForm.calendar_type === 'once') {
    body.once_date = reminderForm.once_date
  }
  reminderFormBusy.value = true
  try {
    if (reminderEditingId.value) {
      await api(`/api/admin/reminders/${reminderEditingId.value}`, {
        method: 'PATCH', body,
      })
      showToast('提醒已更新')
    }
    else {
      await api('/api/admin/reminders', { method: 'POST', body })
      showToast('提醒已创建')
    }
    reminderFormVisible.value = false
    await loadReminders()
  }
  catch (error) {
    reminderFormError.value = error.message
  }
  finally {
    reminderFormBusy.value = false
  }
}

async function deleteReminder(item) {
  if (!window.confirm(`确定删除提醒「${item.title}」？`))
    return
  try {
    await api(`/api/admin/reminders/${item.id}`, { method: 'DELETE' })
    showToast('提醒已删除')
    await loadReminders()
  }
  catch (error) {
    showToast(error.message)
  }
}

// ---------- 备份 / 恢复 ----------
const backupBusy = ref(false)
const restoreBusy = ref(false)
const restoreInput = ref(null)

// 导出走原生 fetch 拿 Blob 下载（api() 只处理 JSON 响应）。
async function exportBackup() {
  backupBusy.value = true
  try {
    const response = await fetch('/api/admin/backup')
    if (!response.ok)
      throw new Error(`导出失败（${response.status}）`)
    const disposition = response.headers.get('Content-Disposition') || ''
    const match = /filename="([^"]+)"/.exec(disposition)
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = match ? match[1] : 'ipad-clock-backup.json'
    link.click()
    URL.revokeObjectURL(url)
    // 服务端超限自检警告头：备份已下载，但可能超过恢复上限，
    // 必须明确提示，不能等恢复失败才知道。
    if (response.headers.get('X-Backup-Warning'))
      showToast('备份已导出，但超过恢复上限（5MB 或单表 1 万行），恢复时可能被拒绝')
    else
      showToast('备份已导出')
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    backupBusy.value = false
  }
}

async function onRestoreFile(event) {
  const file = event.target.files && event.target.files[0]
  event.target.value = ''
  if (!file)
    return
  let backup
  try {
    backup = JSON.parse(await file.text())
  }
  catch {
    showToast('备份文件不是合法 JSON')
    return
  }
  if (!window.confirm(
    '覆盖恢复会清空现有消息、提醒、设置与设备记录并以备份替换，'
    + '恢复后所有 iPad 需重新配对。确定继续？',
  )) {
    return
  }
  restoreBusy.value = true
  try {
    const result = await api('/api/admin/restore', { method: 'POST', body: backup })
    showToast(
      `恢复完成：消息 ${result.counts.messages} 条、提醒 ${result.counts.reminders} 条、`
      + `设备 ${result.counts.devices} 台（需重新配对）`
      + (result.warnings && result.warnings.length
        ? `；警告：${result.warnings.join('；')}`
        : ''),
    )
    loadSettings()
    loadHome()
  }
  catch (error) {
    showToast(error.message)
  }
  finally {
    restoreBusy.value = false
  }
}

// ---------- 操作日志 ----------
const LOG_TYPES = [
  { key: '', label: '全部' },
  { key: 'login_success', label: '登录成功' },
  { key: 'login_failure', label: '登录失败' },
  { key: 'password_change', label: '改密码' },
  { key: 'message_create', label: '新建消息' },
  { key: 'message_update', label: '编辑消息' },
  { key: 'message_cancel', label: '取消消息' },
  { key: 'message_republish', label: '重新发布' },
  { key: 'reminder_create', label: '新建提醒' },
  { key: 'reminder_update', label: '编辑提醒' },
  { key: 'reminder_delete', label: '删除提醒' },
  { key: 'preset_enable', label: '启用预置' },
  { key: 'preset_disable', label: '停用预置' },
  { key: 'device_claim', label: '设备配对' },
  { key: 'device_disable', label: '禁用设备' },
  { key: 'device_enable', label: '启用设备' },
  { key: 'settings_update', label: '设置变更' },
  { key: 'pause', label: '暂停' },
  { key: 'resume', label: '恢复' },
  { key: 'backup_export', label: '导出备份' },
  { key: 'restore', label: '恢复备份' },
  { key: 'weather_refresh_failed', label: '天气抓取失败' },
]
const logType = ref('')
const logList = ref([])
const logCursor = ref(null)
const logsLoading = ref(false)

function logTypeLabel(type) {
  const found = LOG_TYPES.find(item => item.key === type)
  return found ? found.label : type
}

// 代次守卫：切换筛选后旧请求结果丢弃，不覆盖新列表。
let logsSeq = 0
async function loadLogs(reset = true) {
  const seq = ++logsSeq
  logsLoading.value = true
  // 切筛选先清旧列表：加载失败时不残留上一个筛选的结果混表。
  if (reset) {
    logList.value = []
    logCursor.value = null
  }
  try {
    const params = new URLSearchParams({ limit: '30' })
    if (logType.value)
      params.set('type', logType.value)
    if (!reset && logCursor.value)
      params.set('cursor', logCursor.value)
    const result = await api(`/api/admin/logs?${params}`)
    if (seq !== logsSeq)
      return
    logList.value = reset ? result.logs : [...logList.value, ...result.logs]
    logCursor.value = result.next_cursor
  }
  catch (error) {
    if (seq === logsSeq) {
      if (reset) {
        logList.value = []
        logCursor.value = null
      }
      showToast(error.message)
    }
  }
  finally {
    if (seq === logsSeq)
      logsLoading.value = false
  }
}

function switchLogType() {
  loadLogs(true)
}

// 路由数据加载统一入口：navigate、hashchange（刷新/后退）、首次进入、
// 登录后都走这里。未初始化/未登录不加载受保护数据；同一页已有加载
// 在进行时跳过，避免 navigate 改 hash 触发 hashchange 造成重复请求。
function loadRouteData(name) {
  if (!initialized.value || !user.value)
    return
  if (name === 'home' && !home.loading)
    loadHome()
  else if (name === 'messages' && !msgLoading.value)
    loadMessages(true)
  else if (name === 'reminders' && !remindersLoading.value)
    loadReminders()
  else if (name === 'devices' && !devicesLoading.value)
    loadDevices()
  else if (name === 'logs' && !logsLoading.value)
    loadLogs(true)
  else if (name === 'settings' && !settingsLoading.value)
    loadSettings()
}

function navigate(name) {
  go(name)
  loadRouteData(name)
}
</script>

<template>
  <div class="app">
    <div v-if="toast" class="toast">{{ toast }}</div>

    <main v-if="booting" class="center-page">
      <p class="muted">加载中…</p>
    </main>

    <!-- 首次设置 -->
    <main v-else-if="route === 'setup'" class="center-page">
      <section class="card auth-card">
        <h1>首次设置</h1>
        <p class="muted">
          创建管理员账号（用户名固定 admin）。初始化令牌是部署时设置的
          SETUP_TOKEN secret，创建成功后请到 Cloudflare 删除该 secret。
        </p>
        <label>初始化令牌
          <input v-model="setupForm.token" type="password" autocomplete="off" placeholder="SETUP_TOKEN">
        </label>
        <label>管理员密码（至少 8 位）
          <input v-model="setupForm.password" type="password" autocomplete="new-password">
        </label>
        <label>再次输入密码
          <input v-model="setupForm.confirm" type="password" autocomplete="new-password" @keyup.enter="submitSetup">
        </label>
        <p v-if="setupError" class="error">{{ setupError }}</p>
        <button class="primary block" :disabled="setupBusy" @click="submitSetup">
          {{ setupBusy ? '创建中…' : '创建管理员' }}
        </button>
      </section>
    </main>

    <!-- 登录 -->
    <main v-else-if="route === 'login' || !user" class="center-page">
      <section class="card auth-card">
        <h1>iPad 时钟看板</h1>
        <p class="muted">管理员登录</p>
        <label>用户名
          <input v-model="loginForm.username" autocomplete="username">
        </label>
        <label>密码
          <input v-model="loginForm.password" type="password" autocomplete="current-password" @keyup.enter="submitLogin">
        </label>
        <p v-if="loginError" class="error">{{ loginError }}</p>
        <button class="primary block" :disabled="loginBusy" @click="submitLogin">
          {{ loginBusy ? '登录中…' : '登录' }}
        </button>
      </section>
    </main>

    <template v-else>
      <header class="topbar">
        <strong>iPad 时钟看板</strong>
        <span class="muted">{{ user }}</span>
      </header>

      <!-- 首页 -->
      <main v-if="route === 'home'" class="page">
        <div class="stat-grid">
          <section class="card stat">
            <span class="stat-num">{{ home.online }}/{{ home.devices }}</span>
            <span class="muted">设备在线 / 总数</span>
          </section>
          <section class="card stat">
            <span class="stat-num">{{ home.unread }}{{ home.unreadCapped ? '+' : '' }}</span>
            <span class="muted">未读消息</span>
          </section>
        </div>
        <section class="card">
          <div class="row between">
            <h3>显示暂停</h3>
            <span class="badge" :data-status="home.paused && home.pauseKnown ? 'scheduled' : 'active'">
              {{ home.loading ? '加载中…' : (!home.pauseKnown ? '状态未知' : (home.paused ? '暂停中' : '正常显示')) }}
            </span>
          </div>
          <!-- 加载中/状态未知时禁用暂停操作：误点会覆盖原定恢复时间 -->
          <template v-if="!home.pauseKnown && !home.loading">
            <p class="muted">暂停状态加载失败，为防误操作已禁用暂停按钮。</p>
            <button class="primary" @click="loadHome">重试加载</button>
          </template>
          <template v-else-if="home.paused">
            <p class="muted">{{ pauseUntilText() }}。时钟与天气照常显示。</p>
            <label>新恢复时间（北京时间）
              <input v-model="home.pauseUntilLocal" type="datetime-local" :disabled="home.loading || home.pauseBusy || !home.pauseKnown">
            </label>
            <div class="row">
              <button :disabled="home.loading || home.pauseBusy || !home.pauseKnown" @click="pauseUntilTime">改期到该时间</button>
              <button :disabled="home.loading || home.pauseBusy || !home.pauseKnown" @click="pauseDisplay(null)">转无限期</button>
            </div>
            <button class="primary" :disabled="home.loading || home.pauseBusy || !home.pauseKnown" @click="resumeDisplay">
              {{ home.pauseBusy ? '处理中…' : '立即恢复' }}
            </button>
          </template>
          <template v-else>
            <p class="muted">暂停期间 iPad 只显示时钟与天气，不显示消息与提醒；恢复后未过期的继续显示。</p>
            <label>恢复时间（北京时间，可选）
              <input v-model="home.pauseUntilLocal" type="datetime-local" :disabled="home.loading || home.pauseBusy || !home.pauseKnown">
            </label>
            <div class="row">
              <button :disabled="home.loading || home.pauseBusy || !home.pauseKnown" @click="pauseUntilTime">暂停到该时间</button>
              <button :disabled="home.loading || home.pauseBusy || !home.pauseKnown" @click="pauseDisplay(null)">无限期暂停</button>
            </div>
          </template>
        </section>
        <section class="card weather-card">
          <div class="row between">
            <h3>天气</h3>
            <button class="ghost" :disabled="home.weatherRefreshing" @click="refreshWeather">
              {{ home.weatherRefreshing ? '刷新中…' : '立即刷新' }}
            </button>
          </div>
          <template v-if="home.weather">
            <div class="weather-main">
              <span class="weather-temp">{{ roundOrDash(home.weather.temperature) }}°</span>
              <span>{{ home.weather.city_name }} · {{ weatherText(home.weather.weather_code) }}</span>
              <span class="muted">{{ roundOrDash(home.weather.temp_min) }}° / {{ roundOrDash(home.weather.temp_max) }}°</span>
            </div>
            <div class="weather-grid muted">
              <span>湿度 {{ roundOrDash(home.weather.humidity) }}%</span>
              <span>体感 {{ roundOrDash(home.weather.apparent_temperature) }}°</span>
              <span>紫外线 {{ roundOrDash(home.weather.uv_index) }}</span>
              <span>降雨概率 {{ roundOrDash(home.weather.precipitation_probability) }}%</span>
              <span>AQI（美标）{{ roundOrDash(home.weather.us_aqi) }}</span>
              <span>更新 {{ formatBeijing(home.weather.fetched_at) }}</span>
            </div>
          </template>
          <p v-else class="muted">暂无天气数据，点「立即刷新」抓取一次（之后每小时自动更新）。</p>
        </section>
        <div class="quick-grid">
          <button class="primary" @click="navigate('messages'); openCreate()">发消息</button>
          <button @click="navigate('devices')">设备管理</button>
          <button @click="navigate('settings')">设置</button>
        </div>
        <button class="ghost" :disabled="home.loading || home.pauseBusy" @click="loadHome">刷新状态</button>
      </main>

      <!-- 消息 -->
      <main v-else-if="route === 'messages'" class="page">
        <div class="row between">
          <h2>消息</h2>
          <button class="primary" @click="openCreate">新建消息</button>
        </div>
        <div class="tabs">
          <button
            v-for="tab in STATUS_TABS" :key="tab.key"
            :class="{ active: msgTab === tab.key }"
            @click="switchTab(tab.key)"
          >
            {{ tab.label }}
          </button>
        </div>

        <section v-if="formVisible" class="card form-card">
          <h3>{{ formMode === 'create' ? '新建消息' : formMode === 'edit' ? '编辑消息' : '重新发布' }}</h3>
          <label>标题 <span class="muted">{{ titleCount }}/40</span>
            <input v-model="form.title" :disabled="formMode === 'republish'" placeholder="可空">
          </label>
          <label>正文 <span class="muted">{{ bodyCount }}/200</span>
            <textarea v-model="form.body" :disabled="formMode === 'republish'" rows="4" placeholder="支持换行"></textarea>
          </label>
          <div class="field">
            <span class="field-label">字号</span>
            <div class="segmented">
              <button
                v-for="f in FONT_SIZES" :key="f.key"
                :class="{ active: form.font_size === f.key }"
                :disabled="formMode === 'republish'"
                @click="form.font_size = f.key"
              >
                {{ f.label }}
              </button>
            </div>
          </div>
          <div class="field">
            <span class="field-label">颜色</span>
            <div class="colors">
              <button
                v-for="c in COLORS" :key="c"
                class="swatch" :class="{ active: form.color === c }"
                :style="{ background: c }"
                :disabled="formMode === 'republish'"
                :aria-label="c"
                @click="form.color = c"
              />
            </div>
          </div>
          <div class="field">
            <span class="field-label">对齐 / 加粗</span>
            <div class="segmented">
              <button :class="{ active: form.align === 'left' }" :disabled="formMode === 'republish'" @click="form.align = 'left'">左</button>
              <button :class="{ active: form.align === 'center' }" :disabled="formMode === 'republish'" @click="form.align = 'center'">中</button>
              <button :class="{ active: form.align === 'right' }" :disabled="formMode === 'republish'" @click="form.align = 'right'">右</button>
              <button :class="{ active: form.bold }" :disabled="formMode === 'republish'" @click="form.bold = !form.bold"><strong>B</strong></button>
            </div>
          </div>

          <!-- 预览：iframe 嵌真实时钟页预览模式，加载完成前模拟预览兜底 -->
          <iframe
            v-if="previewSrc"
            v-show="previewFrameLoaded"
            ref="previewFrame"
            class="preview-frame"
            :src="previewSrc"
            title="iPad 预览"
            @load="onPreviewFrameLoad"
          />
          <p v-if="!previewSrc" class="muted small">
            未设置时钟页地址，显示模拟预览；在「设置」里填写后可看真实预览。
          </p>
          <div v-if="!previewFrameLoaded" class="preview">
            <div
              class="preview-message"
              :style="{
                color: form.color,
                textAlign: form.align,
                fontWeight: form.bold ? 700 : 400,
                fontSize: `${previewFontSize}px`,
              }"
            >
              <div v-if="form.title" class="preview-title">{{ form.title }}</div>
              <div class="preview-body">{{ form.body || '消息预览' }}</div>
            </div>
            <div class="preview-clock">18:30</div>
            <div class="preview-read">长按已读</div>
          </div>

          <div class="field">
            <span class="field-label">发布</span>
            <p v-if="editingActive" class="muted small">已发布，不能改发布时间。</p>
            <template v-else>
              <div class="segmented">
                <button :class="{ active: form.publishMode === 'now' }" @click="form.publishMode = 'now'">立即</button>
                <button :class="{ active: form.publishMode === 'scheduled' }" @click="form.publishMode = 'scheduled'">预约</button>
              </div>
              <input
                v-if="form.publishMode === 'scheduled'"
                v-model="form.publishLocal" type="datetime-local"
              >
              <p class="muted small">时间按北京时间理解。</p>
            </template>
          </div>
          <div class="field">
            <span class="field-label">过期</span>
            <div class="segmented">
              <button :class="{ active: form.expireMode === 'never' }" @click="form.expireMode = 'never'">永不</button>
              <button :class="{ active: form.expireMode === 'duration' }" @click="form.expireMode = 'duration'">时长</button>
              <button :class="{ active: form.expireMode === 'at' }" @click="form.expireMode = 'at'">具体时间</button>
            </div>
            <label v-if="form.expireMode === 'duration'" class="inline-label">
              {{ editingActive ? '从现在起' : '发布后' }}
              <input v-model.number="form.durationMinutes" type="number" min="1" max="43200" class="short-input">
              分钟过期
            </label>
            <p v-if="editingActive && form.expireMode === 'duration'" class="muted small">
              显示中消息的时长从现在起算，不按原发布时间。
            </p>
            <input
              v-if="form.expireMode === 'at'"
              v-model="form.expireLocal" type="datetime-local"
            >
          </div>

          <p v-if="formError" class="error">{{ formError }}</p>
          <div class="row">
            <button class="primary" :disabled="formBusy" @click="submitMessage">
              {{ formBusy ? '提交中…' : formMode === 'create' ? '发布' : formMode === 'edit' ? '保存' : '重新发布' }}
            </button>
            <button @click="formVisible = false">取消</button>
          </div>
        </section>

        <p v-if="msgLoading && !msgList.length" class="muted">加载中…</p>
        <p v-else-if="!msgList.length" class="muted">暂无消息</p>
        <section v-for="pub in msgList" :key="pub.id" class="card msg-card">
          <div class="row between">
            <span class="badge" :data-status="pub.status">{{ STATUS_LABELS[pub.status] }}</span>
            <span class="muted small">{{ formatBeijing(pub.publish_at) }} 发布</span>
          </div>
          <div
            class="msg-content"
            :style="{ color: pub.color === '#ffffff' ? 'inherit' : pub.color, textAlign: pub.align, fontWeight: pub.bold ? 700 : 400 }"
          >
            <div v-if="pub.title" class="msg-title">{{ pub.title }}</div>
            <div class="msg-body">{{ pub.body }}</div>
          </div>
          <p class="muted small">
            <template v-if="pub.expires_at">过期：{{ formatBeijing(pub.expires_at) }} · </template>
            <template v-if="pub.read_at">已读：{{ formatBeijing(pub.read_at) }} · </template>
            字号 {{ pub.font_size.toUpperCase() }}
          </p>
          <div class="row">
            <button v-if="pub.status === 'active' || pub.status === 'scheduled'" @click="openEdit(pub)">编辑</button>
            <button @click="openRepublish(pub)">重新发布</button>
            <button v-if="pub.status !== 'cancelled'" class="danger-ghost" @click="cancelMessage(pub)">取消</button>
          </div>
        </section>
        <button v-if="msgCursor" class="ghost block" :disabled="msgLoading" @click="loadMessages(false)">
          {{ msgLoading ? '加载中…' : '加载更多' }}
        </button>
      </main>

      <!-- 日期提醒 -->
      <main v-else-if="route === 'reminders'" class="page">
        <div class="row between">
          <h2>提醒</h2>
          <button class="primary" @click="openReminderCreate">新建提醒</button>
        </div>

        <section v-if="reminderFormVisible" class="card form-card">
          <h3>{{ reminderEditingId ? '编辑提醒' : '新建提醒' }}</h3>
          <label>标题
            <input v-model="reminderForm.title" maxlength="40" placeholder="如：妈妈生日">
          </label>
          <div class="field">
            <span class="field-label">类型</span>
            <div class="segmented">
              <button
                v-for="k in REMINDER_KINDS" :key="k.key"
                :class="{ active: reminderForm.kind === k.key }"
                @click="reminderForm.kind = k.key"
              >
                {{ k.label }}
              </button>
            </div>
          </div>
          <div class="field">
            <span class="field-label">日期规则</span>
            <div class="segmented wrap">
              <button
                v-for="t in REMINDER_TYPES" :key="t.key"
                :class="{ active: reminderForm.calendar_type === t.key }"
                @click="reminderForm.calendar_type = t.key"
              >
                {{ t.label }}
              </button>
            </div>
            <p v-if="!REMINDER_TYPES.some(t => t.key === reminderForm.calendar_type)" class="muted small">
              内置节日特殊规则（{{ reminderRuleText(reminderForm) }}），改日期规则请新建自建提醒。
            </p>
          </div>
          <div
            v-if="reminderForm.calendar_type === 'solar_yearly' || reminderForm.calendar_type === 'lunar_yearly'"
            class="row"
          >
            <label class="inline-label">月
              <input v-model.number="reminderForm.month" type="number" min="1" max="12" class="short-input">
            </label>
            <label class="inline-label">日
              <input
                v-model.number="reminderForm.day" type="number" min="1"
                :max="reminderForm.calendar_type === 'lunar_yearly' ? 30 : 31" class="short-input"
              >
            </label>
            <label v-if="reminderForm.calendar_type === 'lunar_yearly'" class="inline-label">
              <input v-model="reminderForm.is_leap_month" type="checkbox"> 闰月
            </label>
          </div>
          <p v-if="reminderForm.calendar_type === 'lunar_yearly' && reminderForm.is_leap_month" class="muted small">
            闰月生日：当年有该闰月在闰月过，否则按同名正月过。
          </p>
          <div v-if="reminderForm.calendar_type === 'nth_weekday'" class="row">
            <label class="inline-label">月
              <input v-model.number="reminderForm.month" type="number" min="1" max="12" class="short-input">
            </label>
            <label class="inline-label">第
              <input v-model.number="reminderForm.nth" type="number" min="1" max="5" class="short-input">
              个
            </label>
            <select v-model.number="reminderForm.weekday">
              <option v-for="(w, i) in WEEKDAYS" :key="w" :value="i">{{ w }}</option>
            </select>
          </div>
          <label v-if="reminderForm.calendar_type === 'once'">日期
            <input v-model="reminderForm.once_date" type="date">
          </label>
          <label v-if="reminderForm.kind === 'birthday' || reminderForm.kind === 'anniversary'">
            {{ reminderForm.kind === 'birthday' ? '出生年份（显示满几岁，可空）' : '起始年份（显示第几年，可空）' }}
            <input v-model="reminderForm.start_year" type="number" min="1900" max="2100" placeholder="如：1960">
          </label>
          <label>提前提醒天数（0 = 当天）
            <input v-model.number="reminderForm.advance_days" type="number" min="0" max="30">
          </label>
          <label class="inline-label">
            <input v-model="reminderForm.enabled" type="checkbox"> 启用
          </label>
          <p v-if="reminderFormError" class="error">{{ reminderFormError }}</p>
          <div class="row">
            <button class="primary" :disabled="reminderFormBusy" @click="submitReminder">
              {{ reminderFormBusy ? '提交中…' : reminderEditingId ? '保存' : '创建' }}
            </button>
            <button @click="reminderFormVisible = false">取消</button>
          </div>
        </section>

        <p v-if="remindersLoading && !reminderList.length" class="muted">加载中…</p>
        <section v-for="item in reminderList" :key="item.id" class="card">
          <div class="row between">
            <strong>{{ item.title }}</strong>
            <span class="badge" :data-status="item.enabled ? 'active' : 'cancelled'">
              {{ item.enabled ? '启用' : '停用' }}
            </span>
          </div>
          <p class="muted small">
            {{ reminderRuleText(item) }} · {{ daysUntilText(item) }}
            <template v-if="item.age_text"> · {{ item.age_text }}</template>
            <template v-if="item.advance_days"> · 提前 {{ item.advance_days }} 天</template>
            <template v-if="item.preset_key"> · 内置节日</template>
          </p>
          <div class="row">
            <button @click="openReminderEdit(item)">编辑</button>
            <button class="danger-ghost" @click="deleteReminder(item)">删除</button>
          </div>
        </section>
        <p v-if="!remindersLoading && !reminderList.length" class="muted">
          暂无提醒，可新建或在下方启用内置节日。
        </p>

        <section class="card">
          <h3>内置节日</h3>
          <div v-for="preset in presetList" :key="preset.key" class="row between preset-row">
            <div>
              <div>{{ preset.title }}</div>
              <div class="muted small">{{ reminderRuleText(preset) }} · {{ daysUntilText(preset) }}</div>
            </div>
            <button
              :class="{ primary: !preset.enabled }"
              :disabled="presetBusyKey === preset.key"
              @click="togglePreset(preset)"
            >
              {{ preset.enabled ? '停用' : '启用' }}
            </button>
          </div>
        </section>
      </main>

      <!-- 设备 -->
      <main v-else-if="route === 'devices'" class="page">
        <h2>设备</h2>
        <section class="card form-card">
          <h3>配对新设备</h3>
          <p class="muted">在 iPad 时钟页点「未配对」生成配对码（10 分钟有效），填到这里认领。</p>
          <label>配对码
            <input v-model="claimForm.code" autocomplete="off" placeholder="8 位配对码" class="code-input">
          </label>
          <label>设备名
            <input v-model="claimForm.name" placeholder="如：客厅 iPad">
          </label>
          <p v-if="claimError" class="error">{{ claimError }}</p>
          <button class="primary" :disabled="claimBusy" @click="submitClaim">
            {{ claimBusy ? '认领中…' : '认领设备' }}
          </button>
        </section>

        <p v-if="devicesLoading && !devices.length" class="muted">加载中…</p>
        <p v-else-if="!devices.length" class="muted">暂无已配对设备</p>
        <section v-for="device in devices" :key="device.id" class="card">
          <div class="row between">
            <strong>{{ device.name }}</strong>
            <span class="badge" :data-status="device.status === 'disabled' ? 'cancelled' : device.online ? 'active' : 'expired'">
              {{ device.status === 'disabled' ? '已禁用' : device.online ? '在线' : '离线' }}
            </span>
          </div>
          <p class="muted small">
            最后连接：{{ formatAgo(device.last_seen_at) }}
            <template v-if="device.last_seen_at">（{{ formatBeijing(device.last_seen_at) }}）</template>
          </p>
          <button :class="device.status === 'disabled' ? '' : 'danger-ghost'" @click="toggleDevice(device)">
            {{ device.status === 'disabled' ? '启用' : '禁用' }}
          </button>
        </section>
        <button class="ghost block" :disabled="devicesLoading" @click="loadDevices">刷新</button>
      </main>

      <!-- 日志 -->
      <main v-else-if="route === 'logs'" class="page">
        <h2>操作日志</h2>
        <label>类型筛选
          <select v-model="logType" @change="switchLogType">
            <option v-for="item in LOG_TYPES" :key="item.key" :value="item.key">
              {{ item.label }}
            </option>
          </select>
        </label>
        <p v-if="logsLoading && !logList.length" class="muted">加载中…</p>
        <p v-else-if="!logList.length" class="muted">暂无日志</p>
        <section v-for="log in logList" :key="log.id" class="card log-card">
          <div class="row between">
            <strong>{{ logTypeLabel(log.type) }}</strong>
            <span class="muted small">{{ formatBeijing(log.created_at) }}</span>
          </div>
          <p class="muted">{{ log.detail }}</p>
        </section>
        <button
          v-if="logCursor" class="ghost block" :disabled="logsLoading"
          @click="loadLogs(false)"
        >
          {{ logsLoading ? '加载中…' : '加载更多' }}
        </button>
      </main>

      <!-- 设置 -->
      <main v-else-if="route === 'settings'" class="page">
        <h2>设置</h2>
        <section class="card form-card">
          <h3>天气城市</h3>
          <p class="muted small">
            当前：{{ currentCity.city_name || '—' }}
            <template v-if="currentCity.latitude !== null">
              （{{ currentCity.latitude }}, {{ currentCity.longitude }}）
            </template>
          </p>
          <label>搜索城市
            <input v-model="cityQuery" type="search" name="city-search" autocomplete="off" placeholder="如：深圳 / Shantou（搜不到试试拼音）" @keyup.enter="searchCities">
          </label>
          <button class="primary" :disabled="citySearching || cityBusy" @click="searchCities">
            {{ citySearching ? '搜索中…' : '搜索' }}
          </button>
          <div v-if="cityResults.length" class="city-results">
            <button
              v-for="(city, index) in cityResults" :key="index"
              :disabled="cityBusy" @click="selectCity(city)"
            >
              {{ city.name }}
              <span class="muted small">{{ [city.admin1, city.country].filter(Boolean).join(' · ') }}</span>
            </button>
          </div>
          <p class="muted small">点选搜索结果即保存并立即刷新天气；所有 iPad 共用同一城市。</p>
        </section>
        <section class="card form-card">
          <h3>时钟页地址</h3>
          <p class="muted small">
            消息表单的真实预览会嵌入这个地址的时钟页；只存在本浏览器，不进仓库。
          </p>
          <label>时钟页 URL
            <input
              v-model="clockPageInput" type="url" name="clock-page-url" autocomplete="off"
              placeholder="https://example.github.io/ipad-clock/"
            >
          </label>
          <p v-if="clockPageError" class="error">{{ clockPageError }}</p>
          <button class="primary" @click="saveClockPageUrl">
            保存时钟页地址
          </button>
        </section>
        <section class="card form-card">
          <h3>备份与恢复</h3>
          <p class="muted small">
            备份含消息、提醒、设置与设备记录，不含密码与设备令牌。
            覆盖恢复后所有 iPad 需重新配对。
          </p>
          <div class="row">
            <button :disabled="backupBusy" @click="exportBackup">
              {{ backupBusy ? '导出中…' : '导出备份' }}
            </button>
            <button :disabled="restoreBusy" @click="restoreInput && restoreInput.click()">
              {{ restoreBusy ? '恢复中…' : '从备份恢复' }}
            </button>
          </div>
          <input
            ref="restoreInput" type="file" accept="application/json,.json"
            class="hidden-file" @change="onRestoreFile"
          >
        </section>
        <section class="card form-card">
          <h3>修改密码</h3>
          <label>当前密码
            <input v-model="passwordForm.current" type="password" autocomplete="current-password">
          </label>
          <label>新密码（至少 8 位）
            <input v-model="passwordForm.next" type="password" autocomplete="new-password">
          </label>
          <label>再次输入新密码
            <input v-model="passwordForm.confirm" type="password" autocomplete="new-password">
          </label>
          <p v-if="passwordError" class="error">{{ passwordError }}</p>
          <button class="primary" :disabled="passwordBusy" @click="submitPassword">
            {{ passwordBusy ? '修改中…' : '修改密码' }}
          </button>
        </section>
        <button class="danger-ghost block" @click="logout">退出登录</button>
      </main>

      <nav class="bottom-nav">
        <button :class="{ active: route === 'home' }" @click="navigate('home')">首页</button>
        <button :class="{ active: route === 'messages' }" @click="navigate('messages')">消息</button>
        <button :class="{ active: route === 'reminders' }" @click="navigate('reminders')">提醒</button>
        <button :class="{ active: route === 'devices' }" @click="navigate('devices')">设备</button>
        <button :class="{ active: route === 'logs' }" @click="navigate('logs')">日志</button>
        <button :class="{ active: route === 'settings' }" @click="navigate('settings')">设置</button>
      </nav>
    </template>
  </div>
</template>
