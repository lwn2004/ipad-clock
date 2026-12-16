import { onMounted, onUnmounted, ref } from 'vue'
import { getLunarDate } from '../utils/lunar'

export function useTime(options = {}) {
  const now = ref(new Date())
  const h1 = ref(0)
  const h2 = ref(0)
  const m1 = ref(0)
  const m2 = ref(0)
  const s1 = ref(0)
  const s2 = ref(0)
  const lunar = ref(getLunarDate(new Date()))
  const lastUpdateDate = ref(new Date().toDateString())

  let timer

  const update = () => {
    // 服务器时间校准：options.offsetMs 为 ref（服务器-本地偏差，null=未校准）；
    // options.beijing 为 ref，已配对时固定按北京时间显示（与设备时区无关），
    // 把 epoch 平移到「本地 getter 读出来正好是北京时间」的 Date。
    const offset = options.offsetMs && typeof options.offsetMs === 'object'
      ? options.offsetMs.value
      : options.offsetMs
    const beijing = options.beijing && typeof options.beijing === 'object'
      ? options.beijing.value
      : options.beijing
    let ts = Date.now() + (typeof offset === 'number' ? offset : 0)
    if (beijing) {
      ts += (480 + new Date(ts).getTimezoneOffset()) * 60000
    }
    const d = new Date(ts)
    now.value = d

    let hours = d.getHours()
    const is24 = typeof options.is24Hour === 'object' ? options.is24Hour.value : options.is24Hour
    if (is24 === false) {
      hours = hours % 12 || 12
    }

    const h = String(hours).padStart(2, '0')
    const m = String(d.getMinutes()).padStart(2, '0')
    const s = String(d.getSeconds()).padStart(2, '0')

    h1.value = Number.parseInt(h[0])
    h2.value = Number.parseInt(h[1])
    m1.value = Number.parseInt(m[0])
    m2.value = Number.parseInt(m[1])
    s1.value = Number.parseInt(s[0])
    s2.value = Number.parseInt(s[1])

    // Update lunar if date has changed
    const currentDateStr = d.toDateString()
    if (currentDateStr !== lastUpdateDate.value) {
      lunar.value = getLunarDate(d)
      lastUpdateDate.value = currentDateStr
    }
  }

  onMounted(() => {
    update()
    timer = window.setInterval(update, 1000)
    lunar.value = getLunarDate(now.value)
    lastUpdateDate.value = now.value.toDateString()
  })

  onUnmounted(() => {
    clearInterval(timer)
  })

  return {
    now,
    h1,
    h2,
    m1,
    m2,
    s1,
    s2,
    lunar,
  }
}
