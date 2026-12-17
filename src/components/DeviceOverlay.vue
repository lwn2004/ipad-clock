<script setup>
import { computed, onUnmounted, ref } from 'vue'
import { useDeviceSync } from '../hooks/useDeviceSync'

const sync = useDeviceSync()
const { paired, deviceName, paused, lastSyncAt, online, notice, showDeviceInfo, previewMode, serverOffsetMs, apiBase, needsApiBase } = sync

// 角落状态：未配对可点开配对；已配对显示暂停/断网/最后同步（断网显眼，正常弱化）
const cornerText = computed(() => {
  if (needsApiBase.value) return paired.value ? '需设置服务器地址' : '未配对'
  if (!paired.value) return '未配对'
  const parts = []
  if (paused.value) parts.push('已暂停')
  if (!online.value) parts.push('已断网')
  if (lastSyncAt.value) {
    const d = new Date(lastSyncAt.value + (serverOffsetMs.value || 0)
      + (480 + new Date().getTimezoneOffset()) * 60000)
    const hh = String(d.getHours()).padStart(2, '0')
    const mm = String(d.getMinutes()).padStart(2, '0')
    parts.push(`同步 ${hh}:${mm}`)
  }
  return parts.join(' · ')
})
const cornerAlert = computed(() => needsApiBase.value || (paired.value && !online.value))

// --- 配对弹层 ---
const showPairing = ref(false)
const pairingState = ref('idle') // idle | loading | code | error | expired
const pairingCode = ref('')
const pairingError = ref('')
const countdown = ref(0)
let pairingId = null
let provisionalSecret = null
let expiresAt = 0
let pollTimer = null
let countdownTimer = null

function stopPairingTimers() {
  if (pollTimer) clearInterval(pollTimer)
  if (countdownTimer) clearInterval(countdownTimer)
  pollTimer = null
  countdownTimer = null
}

function closePairing() {
  stopPairingTimers()
  showPairing.value = false
  pairingState.value = 'idle'
  pairingCode.value = ''
}

async function startPairing() {
  showPairing.value = true
  pairingState.value = 'loading'
  pairingError.value = ''
  stopPairingTimers()
  try {
    const data = await sync.createPairing()
    pairingId = data.pairing_id
    provisionalSecret = data.provisional_secret
    pairingCode.value = data.code
    expiresAt = data.expires_at
    pairingState.value = 'code'
    updateCountdown()
    countdownTimer = setInterval(updateCountdown, 1000)
    pollTimer = setInterval(pollPairing, 2000)
  }
  catch (error) {
    pairingState.value = 'error'
    const status = error && error.response && error.response.status
    pairingError.value = status === 429
      ? '申请过于频繁，请稍后再试'
      : '生成配对码失败，请检查网络后重试'
  }
}

function updateCountdown() {
  const nowMs = Date.now() + (serverOffsetMs.value || 0)
  countdown.value = Math.max(0, Math.round((expiresAt - nowMs) / 1000))
  if (countdown.value <= 0 && pairingState.value === 'code') {
    pairingState.value = 'expired'
    stopPairingTimers()
  }
}

const countdownText = computed(() => {
  const m = Math.floor(countdown.value / 60)
  const s = countdown.value % 60
  return `${m}:${String(s).padStart(2, '0')}`
})

async function pollPairing() {
  if (!pairingId) return
  try {
    const data = await sync.checkPairing(pairingId, provisionalSecret)
    if (data.status === 'claimed' && data.device_token) {
      const name = data.device && data.device.name
      closePairing()
      sync.completePairing(data.device_token, name)
    }
  }
  catch (error) {
    const status = error && error.response && error.response.status
    if (status === 410) {
      pairingState.value = 'expired'
      stopPairingTimers()
    }
    // 其他错误（断网等）继续轮询直到过期
  }
}

// --- 服务器地址设置（仓库不写死域名，运行时输入并存 localStorage） ---
const showApiSettings = ref(false)
const apiInput = ref('')
const apiError = ref('')
const apiThenPair = ref(false)

function openApiSettings(thenPair) {
  apiThenPair.value = !!thenPair
  apiInput.value = apiBase.value || 'https://'
  apiError.value = ''
  showApiSettings.value = true
}

function saveApiSettings() {
  const result = sync.setApiBase(apiInput.value)
  if (!result.ok) {
    apiError.value = result.error
    return
  }
  showApiSettings.value = false
  if (apiThenPair.value && !paired.value) startPairing()
  else sync.showNotice('服务器地址已保存')
}

function onCornerClick() {
  if (needsApiBase.value) openApiSettings(!paired.value)
  else if (!paired.value) startPairing()
  else showDeviceInfo.value = true
}

onUnmounted(stopPairingTimers)
</script>

<template>
  <div v-if="!previewMode">
    <!-- 角落状态 -->
    <div
      class="device-corner"
      :class="{ 'device-corner-alert': cornerAlert, 'device-corner-dim': paired && online && !paused }"
      @click="onCornerClick"
    >
      {{ cornerText }}
    </div>

    <!-- 提示 toast -->
    <div v-if="notice" class="device-notice">
      {{ notice }}
    </div>

    <!-- 配对弹层 -->
    <div v-if="showPairing" class="device-modal-mask" @click.self="closePairing">
      <div class="device-modal">
        <div class="device-modal-title">
          设备配对
        </div>
        <div v-if="pairingState === 'loading'" class="device-modal-text">
          正在生成配对码…
        </div>
        <div v-else-if="pairingState === 'code'">
          <div class="device-modal-text">
            在手机后台「设备」页输入配对码并填写设备名
          </div>
          <div class="pairing-code">
            {{ pairingCode }}
          </div>
          <div class="device-modal-text">
            {{ countdownText }} 后过期，等待认领…
          </div>
        </div>
        <div v-else-if="pairingState === 'expired'">
          <div class="device-modal-text">
            配对码已过期
          </div>
          <button class="device-btn device-btn-primary" @click="startPairing">
            重新生成
          </button>
        </div>
        <div v-else-if="pairingState === 'error'">
          <div class="device-modal-text">
            {{ pairingError }}
          </div>
          <button class="device-btn device-btn-primary" @click="startPairing">
            重试
          </button>
        </div>
        <button class="device-btn" @click="closePairing">
          取消
        </button>
      </div>
    </div>

    <!-- 服务器地址弹层 -->
    <div v-if="showApiSettings" class="device-modal-mask" @click.self="showApiSettings = false">
      <div class="device-modal">
        <div class="device-modal-title">
          服务器地址
        </div>
        <div class="device-modal-text">
          输入后台服务器地址（https），保存后继续{{ apiThenPair ? '配对' : '同步' }}。
          改地址不会清除配对令牌；换到另一台服务器时可能需重新配对。
        </div>
        <input
          v-model="apiInput" class="device-input" type="url" autocomplete="off"
          placeholder="https://clock.example.com"
        >
        <div v-if="apiError" class="device-modal-text device-error">
          {{ apiError }}
        </div>
        <button class="device-btn device-btn-primary" @click="saveApiSettings">
          保存
        </button>
        <button class="device-btn" @click="showApiSettings = false">
          取消
        </button>
      </div>
    </div>

    <!-- 已配对信息弹层（本地设置已锁定，只显示设备状态与解绑） -->
    <div v-if="showDeviceInfo && paired" class="device-modal-mask" @click.self="showDeviceInfo = false">
      <div class="device-modal">
        <div class="device-modal-title">
          {{ deviceName || '已配对设备' }}
        </div>
        <div class="device-modal-text">
          已配对，设置在手机后台管理
        </div>
        <div class="device-modal-text">
          {{ online ? '连接正常' : '当前断网，显示最后同步内容' }}
          <span v-if="paused"> · 已暂停显示消息</span>
        </div>
        <div class="device-modal-text">
          服务器：{{ apiBase || '未设置' }}
        </div>
        <button class="device-btn" @click="showDeviceInfo = false; openApiSettings(false)">
          修改服务器地址
        </button>
        <button class="device-btn device-btn-danger" @click="sync.unpair()">
          解绑本设备
        </button>
        <button class="device-btn" @click="showDeviceInfo = false">
          关闭
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.device-corner {
  position: fixed;
  right: 2vw;
  bottom: 1.5vh;
  z-index: 900;
  font-size: 2.4vh;
  color: rgba(255, 255, 255, 0.75);
  padding: 1vh 1.5vw;
  cursor: pointer;
  -webkit-touch-callout: none;
}

.device-corner-dim {
  color: rgba(255, 255, 255, 0.35);
}

.device-corner-alert {
  color: #ff9f0a;
}

.device-notice {
  position: fixed;
  left: 50%;
  bottom: 8vh;
  -webkit-transform: translateX(-50%);
  transform: translateX(-50%);
  z-index: 1000;
  background: rgba(40, 40, 40, 0.92);
  color: #ffffff;
  font-size: 2.8vh;
  padding: 1.5vh 3vw;
  border-radius: 1.5vh;
  white-space: nowrap;
}

.device-modal-mask {
  position: fixed;
  top: 0;
  right: 0;
  bottom: 0;
  left: 0;
  z-index: 950;
  background: rgba(0, 0, 0, 0.75);
  display: -webkit-box;
  display: -webkit-flex;
  display: flex;
  -webkit-box-align: center;
  -webkit-align-items: center;
  align-items: center;
  -webkit-box-pack: center;
  -webkit-justify-content: center;
  justify-content: center;
}

.device-modal {
  background: #1c1c1e;
  border-radius: 2.5vh;
  padding: 4vh 5vw;
  text-align: center;
  max-width: 80vw;
  color: #ffffff;
}

.device-modal-title {
  font-size: 4vh;
  font-weight: 600;
  margin-bottom: 2vh;
}

.device-modal-text {
  font-size: 2.8vh;
  color: rgba(255, 255, 255, 0.75);
  margin-bottom: 2vh;
  line-height: 1.5;
}

.pairing-code {
  font-size: 11vh;
  font-weight: 700;
  letter-spacing: 0.15em;
  margin: 2vh 0;
  font-family: 'SFCompactRounded', monospace;
}

.device-input {
  width: 100%;
  box-sizing: border-box;
  font-size: 3vh;
  padding: 1.6vh 2vw;
  border: none;
  border-radius: 1.5vh;
  background: rgba(255, 255, 255, 0.12);
  color: #ffffff;
  text-align: center;
  margin-bottom: 1vh;
}

.device-error {
  color: #ff6961;
}

.device-btn {
  display: block;
  width: 100%;
  font-size: 3vh;
  padding: 1.6vh 0;
  margin-top: 1.5vh;
  border: none;
  border-radius: 1.5vh;
  background: rgba(255, 255, 255, 0.12);
  color: #ffffff;
  cursor: pointer;
}

.device-btn-primary {
  background: #0a84ff;
}

.device-btn-danger {
  background: rgba(255, 69, 58, 0.25);
  color: #ff6961;
}
</style>
