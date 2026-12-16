<script setup>
import { Droplets, Leaf, PersonStanding, Sun } from 'lucide-vue'
import { storeToRefs } from 'pinia'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useDeviceSync } from '../hooks/useDeviceSync'
import { useWeatherStore } from '../stores/weather'
import { getAqiInfo, mapWmoCode } from '../utils/weather'
import WeatherSettingsModal from './WeatherSettingsModal.vue'

const weatherStore = useWeatherStore()
const { weatherData, loading, locationText, weatherInfo, refreshInterval, airQualityData } = storeToRefs(weatherStore)

const sync = useDeviceSync()
const { paired, weather: serverWeather, settings: serverSettings } = sync

const showSettings = ref(false)
let weatherTimer

function onWeatherClick() {
  // 已配对锁定本地设置：点天气只看设备信息
  if (paired.value) sync.showDeviceInfo.value = true
  else showSettings.value = true
}

// 统一展示字段：已配对用服务端 state.weather（null 时占位），未配对用直连数据
const display = computed(() => {
  if (paired.value) {
    const w = serverWeather.value
    const city = (serverSettings.value && serverSettings.value.city_name) || (w && w.city_name) || ''
    if (!w) {
      return {
        info: { text: '天气同步中', icon: mapWmoCode(-1).icon },
        location: city,
        precip: null, temp: null, tempMax: null, tempMin: null,
        humidity: null, apparent: null, aqi: null, uv: null,
      }
    }
    return {
      info: mapWmoCode(w.weather_code, w.is_day === 1),
      location: city,
      precip: w.precipitation_probability,
      temp: w.temperature,
      tempMax: w.temp_max,
      tempMin: w.temp_min,
      humidity: w.humidity,
      apparent: w.apparent_temperature,
      aqi: w.us_aqi,
      uv: w.uv_index,
    }
  }
  const wd = weatherData.value
  return {
    info: weatherInfo.value,
    location: locationText.value,
    precip: wd ? wd.hourly.precipitation_probability[wd.current_hour_index] : null,
    temp: wd ? wd.current.temperature_2m : null,
    tempMax: wd ? Math.max.apply(null, wd.hourly.temperature_2m) : null,
    tempMin: wd ? Math.min.apply(null, wd.hourly.temperature_2m) : null,
    humidity: wd ? wd.current.relative_humidity_2m : null,
    apparent: wd ? wd.current.apparent_temperature : null,
    aqi: airQualityData.value && airQualityData.value.current ? airQualityData.value.current.us_aqi : null,
    uv: wd ? wd.hourly.uv_index[wd.current_hour_index] : null,
  }
})

const aqiInfo = computed(() => getAqiInfo(display.value.aqi === null ? undefined : display.value.aqi))

function fmt(value) {
  return value === null || value === undefined ? '--' : Math.round(value)
}

function setupTimer() {
  if (weatherTimer) clearInterval(weatherTimer)
  if (paired.value) return // 已配对不再直连 Open-Meteo
  weatherTimer = window.setInterval(weatherStore.updateWeather, refreshInterval.value * 60 * 1000)
}

watch(refreshInterval, () => {
  setupTimer()
})

watch(paired, (isPaired) => {
  if (isPaired) {
    if (weatherTimer) clearInterval(weatherTimer)
  }
  else {
    weatherStore.updateWeather()
    setupTimer()
  }
})

onMounted(() => {
  if (!paired.value) weatherStore.updateWeather()
  setupTimer()
})

onUnmounted(() => {
  clearInterval(weatherTimer)
})

const Math = window.Math
</script>

<template>
  <div class="w-full">
    <div
      id="weather-container"
      class="weather-clickable px-12 flex justify-between w-full transition-opacity duration-700"
      :class="{ 'opacity-30': !paired && loading, 'opacity-100': paired || !loading }"
      @click="onWeatherClick"
    >
      <!-- 状态与定位 -->
      <div class="flex items-center justify-center md:justify-start">
        <div id="weather-icon" class="flex-shrink-0">
          <img :src="display.info.icon" :alt="display.info.text" class="w-full h-full object-contain" draggable="false">
        </div>
        <div>
          <div id="weather-text">
            {{ display.info.text }}
          </div>
          <div id="location-text" class="text-white/80 uppercase tracking-widest whitespace-nowrap">
            {{ display.location }}
            · 降雨 <span class="precipitation-probability-val text-blue-400 tabular-nums">{{ fmt(display.precip) }}%</span>
          </div>
        </div>
      </div>

      <!-- 温度显示 -->
      <div class="flex items-center justify-center px-4">
        <div class="temp-val-container flex items-end">
          <div id="temp-val" class="font-extralight">
            {{ fmt(display.temp) }}
          </div>
          <div class="temp-unit font-light opacity-70">
            °C
          </div>
        </div>
        <div class="flex flex-col items-end justify-between font-medium">
          <span id="temp-max" class="text-red-200">
            {{ fmt(display.tempMax) }}°
          </span>
          <span id="temp-min" class="text-blue-200">
            {{ fmt(display.tempMin) }}°
          </span>
        </div>
      </div>

      <!-- 环境数据 -->
      <div class="environment-data flex justify-end items-center text-white tabular-nums">
        <div class="flex flex-col left-data">
          <!-- 湿度 -->
          <div id="humidity-val" class="flex flex-row items-center justify-end">
            <span>
              {{ fmt(display.humidity) }}%
            </span>
            <Droplets class="environment-data-icon text-blue-500/60 flex-shrink-0 ml-1" />
          </div>

          <!-- 体感温度 -->
          <div id="apparent-temp-val" class="flex flex-row items-center justify-end">
            <span>
              {{ fmt(display.apparent) }}°C
            </span>
            <PersonStanding class="environment-data-icon text-orange-500/60 flex-shrink-0 ml-1" />
          </div>
        </div>

        <div class="flex flex-col">
          <!-- 空气质量 -->
          <div id="aqi-val" class="flex flex-row items-center justify-end">
            <div class="flex items-start">
              <span>
                {{ fmt(display.aqi) }}
              </span>
              <span id="aqi-label" class="opacity-60 whitespace-nowrap" :class="aqiInfo.color">
                {{ aqiInfo?.label || '-' }}<span v-if="paired"> 美标</span>
              </span>
            </div>
            <Leaf class="environment-data-icon text-green-300/60 flex-shrink-0 ml-1" />
          </div>

          <!-- 紫外线 -->
          <div id="uv-val" class="flex flex-row items-center justify-end">
            <span>
              {{ fmt(display.uv) }}
            </span>
            <Sun class="environment-data-icon text-purple-500/60 flex-shrink-0 ml-1" />
          </div>
        </div>
      </div>
    </div>

    <!-- 天气设置弹窗 -->
    <WeatherSettingsModal :show="showSettings" @close="showSettings = false" />
  </div>
</template>

<style scoped>
.weather-clickable {
  cursor: pointer;
  transition:
    transform 0.2s ease,
    opacity 0.5s ease;
}
.weather-clickable:active {
  transform: scale(0.98);
  background: rgba(255, 255, 255, 0.03);
}

#weather-icon {
  width: 14.2vh;
  height: 14.2vh;
  margin-right: 1vh;
}

#weather-text {
  font-size: 4.7vh;
  line-height: 1.1;
  letter-spacing: 0.025em;
  font-weight: 600;
}

#location-text {
  font-size: 2.3vh;
  margin-top: 1vh;
}

.precipitation-probability-val {
  font-size: 2.8vh;
}

.temp-val-container {
  margin-right: 2vh;
}

#temp-val {
  font-size: 12.5vh;
  line-height: 1.1;
  margin-right: 0.8vh;
}

.temp-unit {
  font-size: 3.6vh;
  margin-bottom: 7vh;
}

#temp-max,
#temp-min {
  font-size: 4vh;
  line-height: 1.1;
}
#temp-max {
  margin-bottom: 1.5vh;
}

.environment-data {
  font-size: 4vh;
  line-height: 1.1;
}

.environment-data .left-data {
  margin-right: 2vh;
}

.environment-data-icon {
  width: 4.2vh;
  height: 4.2vh;
}

#humidity-val,
#aqi-val {
  margin-bottom: 1.5vh;
}

#aqi-label {
  font-size: 2vh;
  line-height: 1.1;
}
</style>
