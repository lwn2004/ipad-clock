<script setup>
import { storeToRefs } from 'pinia'
import { onMounted } from 'vue'
import DeviceOverlay from './components/DeviceOverlay.vue'
import MessageMode from './components/MessageMode.vue'
import { useDeviceSync } from './hooks/useDeviceSync'
import { useConfigStore } from './stores/config'
import ClockWeatherView from './views/ClockWeatherView.vue'
import ClockWeatherViewCompact from './views/ClockWeatherViewCompact.vue'

const configStore = useConfigStore()
const { clockConfig } = storeToRefs(configStore)

const sync = useDeviceSync()
const { messageMode } = sync

onMounted(() => {
  sync.initDeviceSync()
})
</script>

<template>
  <div>
    <MessageMode v-if="messageMode" />
    <ClockWeatherViewCompact v-else-if="clockConfig.compactMode" />
    <ClockWeatherView v-else />
    <DeviceOverlay />
  </div>
</template>

<style scoped>
</style>
