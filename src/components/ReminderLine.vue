<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useDeviceSync } from '../hooks/useDeviceSync'

// 提醒只占日期行：正常布局时间+天气原样，日期（公历/星期/农历）完全不显示，
// 提醒文字黄色、与日期行同字号，多条 8 秒轮播，长按 1 秒标记已读。
// variant: normal（主视图日期区）/ compact（紧凑视图右侧日期块）
const props = defineProps({
  variant: { type: String, default: 'normal' },
})

const sync = useDeviceSync()
const { reminders } = sync

const index = ref(0)
const current = computed(() => {
  if (!reminders.value.length) return null
  return reminders.value[index.value % reminders.value.length]
})

const text = computed(() => {
  const r = current.value
  if (!r) return ''
  const countdown = r.days_until === 0 ? '就是今天' : `还有 ${r.days_until} 天`
  const parts = [r.title, countdown]
  if (r.age_text) parts.push(r.age_text)
  return parts.join(' · ')
})

let rotateTimer = null
function startRotate() {
  if (rotateTimer) clearInterval(rotateTimer)
  rotateTimer = setInterval(() => {
    if (reminders.value.length > 1 && !pressing.value) {
      index.value = (index.value + 1) % reminders.value.length
    }
  }, 8000)
}

watch(() => reminders.value.length, (len) => {
  if (index.value >= len) index.value = 0
})

// --- 长按 1 秒标记已读（与 MessageMode 同逻辑：触摸+鼠标，iOS 9 无 PointerEvent） ---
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
      const r = current.value
      cancelPress()
      marking.value = true
      // 成功本地立即移除该条（markRead 内处理），签名保留旧值等下轮同步校正；
      // 失败 markRead 内 toast。全部读完后父视图恢复显示日期。
      sync.markRead({ type: 'reminder', id: r.id, occurrence_date: r.occurrence_date }).then(() => {
        marking.value = false
        if (index.value >= reminders.value.length) index.value = 0
      })
    }
  }, 50)
}

onMounted(startRotate)
onUnmounted(() => {
  if (rotateTimer) clearInterval(rotateTimer)
  cancelPress()
})
</script>

<template>
  <div
    v-if="current"
    class="reminder-line"
    :class="props.variant"
    @touchstart="onPressStart"
    @touchend="cancelPress"
    @touchcancel="cancelPress"
    @mousedown="onPressStart"
    @mouseup="cancelPress"
    @mouseleave="cancelPress"
  >
    <div class="reminder-text">
      {{ marking ? '正在标记已读…' : text }}
      <span v-if="reminders.length > 1" class="reminder-count">{{ (index % reminders.length) + 1 }}/{{ reminders.length }}</span>
    </div>
    <div class="press-track">
      <div class="press-bar" :style="{ width: `${pressProgress}%` }" />
    </div>
  </div>
</template>

<style scoped>
.reminder-line {
  display: -webkit-box;
  display: -webkit-flex;
  display: flex;
  -webkit-box-orient: vertical;
  -webkit-box-direction: normal;
  -webkit-flex-direction: column;
  flex-direction: column;
  -webkit-box-align: center;
  -webkit-align-items: center;
  align-items: center;
  -webkit-box-pack: center;
  -webkit-justify-content: center;
  justify-content: center;
  width: 100%;
  -webkit-touch-callout: none;
  -webkit-user-select: none;
  user-select: none;
}

/* 主视图：占原日期区高度（大日 16vh 行高 1.1），防布局跳动；
   字号与日期行（星期/农历 6vh）一致 */
.reminder-line.normal {
  min-height: 17.6vh;
}

.reminder-line.normal .reminder-text {
  font-size: 6vh;
  letter-spacing: 0.1em;
}

/* 紧凑视图：占右侧日期块高度，右栏较窄，字号取月份/星期（8vh）与农历（4vh）之间，
   允许换行居中，避免长文案溢出右栏 */
.reminder-line.compact {
  min-height: 43vh;
  margin-bottom: 4vh;
  padding: 0 1vw;
  -webkit-box-sizing: border-box;
  box-sizing: border-box;
}

.reminder-line.compact .reminder-text {
  font-size: 5.5vh;
  letter-spacing: 0.05em;
  white-space: normal;
  word-break: break-word;
}

.reminder-text {
  color: #ffd60a;
  font-weight: 700;
  line-height: 1.2;
  text-align: center;
  max-width: 100%;
  /* 主视图单行：长标题截断省略，不撑破布局 */
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.reminder-count {
  font-size: 0.55em;
  font-weight: 400;
  color: rgba(255, 214, 10, 0.6);
  margin-left: 0.4em;
}

.press-track {
  width: 60%;
  max-width: 60vw;
  height: 0.6vh;
  margin-top: 1.2vh;
  background: rgba(255, 255, 255, 0.15);
  border-radius: 0.3vh;
  overflow: hidden;
}

.press-bar {
  height: 100%;
  background: #30d158;
}
</style>
