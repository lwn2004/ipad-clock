<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import Digit from './Digit.vue'
import { useDeviceSync } from '../hooks/useDeviceSync'
import { useTime } from '../hooks/useTime'
import { mapWmoCode } from '../utils/weather'

const sync = useDeviceSync()
const { messages, reminders, weather, settings, previewMode, previewMessage, serverOffsetMs, paired } = sync

const { h1, h2, m1, m2, lunar, now } = useTime({
  is24Hour: true,
  offsetMs: serverOffsetMs,
  beijing: paired,
})

const weekdayNames = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六']
const weekdayLabel = computed(() => weekdayNames[now.value.getDay()])

// 统一轮播条目：消息在前（服务端已按发布时间倒序），提醒在后（按倒计时升序）
const items = computed(() => {
  if (previewMode) {
    if (!previewMessage.value) return []
    const m = previewMessage.value
    return [{
      key: 'preview',
      type: 'message',
      title: m.title,
      body: m.body,
      font_size: m.font_size,
      color: m.color,
      align: m.align,
      bold: m.bold,
    }]
  }
  const list = messages.value.map(m => ({
    key: `m:${m.publication_id}`,
    type: 'message',
    publication_id: m.publication_id,
    title: m.title,
    body: m.body,
    font_size: m.font_size,
    color: m.color,
    align: m.align,
    bold: m.bold,
  }))
  reminders.value.forEach((r) => {
    const countdown = r.days_until === 0 ? '就是今天' : `还有 ${r.days_until} 天`
    const lines = [countdown]
    if (r.age_text) lines.push(r.age_text)
    list.push({
      key: `r:${r.id}:${r.occurrence_date}`,
      type: 'reminder',
      id: r.id,
      occurrence_date: r.occurrence_date,
      title: r.title,
      body: lines.join(' · '),
      font_size: 'l',
      color: '#ffd60a',
      align: 'center',
      bold: true,
    })
  })
  return list
})

const index = ref(0)
const current = computed(() => {
  if (!items.value.length) return null
  return items.value[index.value % items.value.length]
})

let rotateTimer = null
function startRotate() {
  if (rotateTimer) clearInterval(rotateTimer)
  rotateTimer = setInterval(() => {
    if (items.value.length > 1 && !pressing.value) {
      index.value = (index.value + 1) % items.value.length
    }
  }, 8000)
}

watch(() => items.value.length, (len) => {
  if (index.value >= len) index.value = 0
})

const fontSizes = {
  s: { title: '5vh', body: '4vh' },
  m: { title: '7vh', body: '5.5vh' },
  l: { title: '9.5vh', body: '7.5vh' },
  xl: { title: '13vh', body: '10vh' },
}
const currentStyle = computed(() => {
  const item = current.value
  if (!item) return {}
  const sizes = fontSizes[item.font_size] || fontSizes.m
  return {
    color: item.color || '#ffffff',
    textAlign: item.align || 'center',
    fontWeight: item.bold ? 700 : 400,
    titleSize: sizes.title,
    bodySize: sizes.body,
  }
})

const weatherBrief = computed(() => {
  const w = weather.value
  if (!w) return ''
  const info = mapWmoCode(w.weather_code, w.is_day === 1)
  const city = (settings.value && settings.value.city_name) || w.city_name || ''
  const temp = typeof w.temperature === 'number' ? `${Math.round(w.temperature)}°C` : '--°C'
  return `${city} ${info.text} ${temp}`
})

// --- 长按 1 秒标记已读（触摸+鼠标，iOS 9 无 PointerEvent） ---
const pressing = ref(false)
const pressProgress = ref(0) // 0-100
const marking = ref(false)
let pressTimer = null
let pressStartAt = 0

function cancelPress() {
  pressing.value = false
  pressProgress.value = 0
  if (pressTimer) clearInterval(pressTimer)
  pressTimer = null
}

function onPressStart(event) {
  if (marking.value || !current.value) return
  if (event && event.preventDefault) event.preventDefault()
  pressing.value = true
  pressStartAt = Date.now()
  pressProgress.value = 0
  if (pressTimer) clearInterval(pressTimer)
  pressTimer = setInterval(() => {
    const elapsed = Date.now() - pressStartAt
    pressProgress.value = Math.min(100, Math.round(elapsed / 10))
    if (elapsed >= 1000) {
      const item = current.value
      cancelPress()
      marking.value = true
      sync.markRead(item).then(() => {
        marking.value = false
        if (index.value >= items.value.length) index.value = 0
      })
    }
  }, 50)
}

onMounted(startRotate)
onUnmounted(() => {
  if (rotateTimer) clearInterval(rotateTimer)
  cancelPress()
})

const Math = window.Math
</script>

<template>
  <div class="message-mode">
    <!-- 上方消息区：长按当前条 1 秒标记已读 -->
    <div
      v-if="current"
      class="message-area"
      @touchstart="onPressStart"
      @touchend="cancelPress"
      @touchcancel="cancelPress"
      @mousedown="onPressStart"
      @mouseup="cancelPress"
      @mouseleave="cancelPress"
    >
      <div
        class="message-content"
        :style="{ color: currentStyle.color, textAlign: currentStyle.textAlign, fontWeight: currentStyle.fontWeight }"
      >
        <div v-if="current.title" class="message-title" :style="{ fontSize: currentStyle.titleSize }">
          {{ current.title }}
        </div>
        <div v-if="current.body" class="message-body" :style="{ fontSize: currentStyle.bodySize }">
          {{ current.body }}
        </div>
      </div>
      <div class="message-hint">
        {{ marking ? '正在标记已读…' : '长按 1 秒标记已读' }}
        <span v-if="items.length > 1"> · {{ (index % items.length) + 1 }}/{{ items.length }}</span>
      </div>
      <div class="press-track">
        <div class="press-bar" :style="{ width: `${pressProgress}%` }" />
      </div>
    </div>

    <!-- 下方缩小时钟 + 日期天气简版 -->
    <div class="message-clock-row">
      <div class="mini-clock tabular-nums">
        <Digit :value="h1" :show-seconds="false" :enable-tilt="true" :trigger="Math.floor(now.getTime() / 60000)" :delay="300" />
        <Digit :value="h2" :show-seconds="false" :enable-tilt="true" :trigger="Math.floor(now.getTime() / 60000)" :delay="200" />
        <div class="mini-separator">
          :
        </div>
        <Digit :value="m1" :show-seconds="false" :enable-tilt="true" :trigger="Math.floor(now.getTime() / 60000)" :delay="100" />
        <Digit :value="m2" :show-seconds="false" :enable-tilt="true" :trigger="Math.floor(now.getTime() / 60000)" :delay="0" />
      </div>
      <div class="mini-info">
        <div>{{ now.getFullYear() }}年{{ now.getMonth() + 1 }}月{{ now.getDate() }}日 {{ weekdayLabel }}</div>
        <div>农历{{ lunar.month }}月{{ lunar.date }}<span v-if="weatherBrief"> · {{ weatherBrief }}</span></div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.message-mode {
  height: 100vh;
  width: 100%;
  display: -webkit-box;
  display: -webkit-flex;
  display: flex;
  -webkit-box-orient: vertical;
  -webkit-box-direction: normal;
  -webkit-flex-direction: column;
  flex-direction: column;
  color: #ffffff;
  overflow: hidden;
}

.message-area {
  -webkit-box-flex: 1;
  -webkit-flex: 1 1 auto;
  flex: 1 1 auto;
  display: -webkit-box;
  display: -webkit-flex;
  display: flex;
  -webkit-box-orient: vertical;
  -webkit-box-direction: normal;
  -webkit-flex-direction: column;
  flex-direction: column;
  -webkit-box-pack: center;
  -webkit-justify-content: center;
  justify-content: center;
  padding: 4vh 6vw 2vh;
  position: relative;
  -webkit-touch-callout: none;
}

.message-content {
  line-height: 1.25;
  word-break: break-word;
}

.message-title {
  margin-bottom: 2vh;
}

.message-body {
  white-space: pre-wrap;
  opacity: 0.95;
}

.message-hint {
  text-align: center;
  font-size: 2.4vh;
  color: rgba(255, 255, 255, 0.45);
  margin-top: 3vh;
}

.press-track {
  position: absolute;
  left: 6vw;
  right: 6vw;
  bottom: 1.5vh;
  height: 0.8vh;
  background: rgba(255, 255, 255, 0.15);
  border-radius: 0.4vh;
  overflow: hidden;
}

.press-bar {
  height: 100%;
  background: #30d158;
}

.message-clock-row {
  display: -webkit-box;
  display: -webkit-flex;
  display: flex;
  -webkit-box-align: center;
  -webkit-align-items: center;
  align-items: center;
  -webkit-box-pack: center;
  -webkit-justify-content: center;
  justify-content: center;
  padding: 1vh 4vw 3vh;
}

.mini-clock {
  display: -webkit-box;
  display: -webkit-flex;
  display: flex;
  -webkit-box-orient: horizontal;
  -webkit-box-direction: normal;
  -webkit-flex-direction: row;
  flex-direction: row;
  -webkit-flex-wrap: nowrap;
  flex-wrap: nowrap;
  -webkit-box-align: center;
  -webkit-align-items: center;
  align-items: center;
  font-family: 'SFCompactRounded', 'Huninn', sans-serif;
  font-size: 16vh;
  line-height: 1;
  margin-right: 4vw;
}

.mini-separator {
  font-size: 95%;
  margin: 0 -0.08em;
  line-height: 0.8em;
  position: relative;
  top: -0.05em;
}

.mini-info {
  font-size: 3.6vh;
  line-height: 1.5;
  color: rgba(255, 255, 255, 0.85);
  white-space: nowrap;
}
</style>
