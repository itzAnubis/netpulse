<script setup>
import { ref, onMounted, provide } from 'vue'
import { RouterView } from 'vue-router'
import AppSidebar from './components/AppSidebar.vue'
import AppHeader from './components/AppHeader.vue'
import ToastContainer from './components/ToastContainer.vue'
import { apiGet, apiPost } from './api/client'
import { useI18n } from './composables/useI18n'
import { useToast } from './composables/useToast'

const { setLang, lang } = useI18n()
const { showToast } = useToast()

const subnets = ref([])
const selectedSubnet = ref('')
const onlineCount = ref(0)
const offlineCount = ref(0)
const avgLatencyMs = ref(null)
const isScanning = ref(false)
const refreshTick = ref(0)

provide('refreshTick', refreshTick)
provide('selectedSubnet', selectedSubnet)

async function loadHeaderSummary() {
  try {
    const [data, settings] = await Promise.all([
      apiGet('/api/overview'),
      apiGet('/api/settings').catch(() => ({ ui_language: 'ar' })),
    ])
    setLang(settings.ui_language || 'ar', false)

    onlineCount.value = data.summary?.online ?? 0
    offlineCount.value = data.summary?.offline ?? 0
    avgLatencyMs.value = data.latency_stats?.avg_ms ?? null

    const dbSubnets = (data.subnets || []).map((s) => s.subnet)
    const configured = data.configured_cidrs || []
    const merged = Array.from(new Set([...dbSubnets, ...configured]))
    subnets.value = merged
    if (!selectedSubnet.value && merged.length) {
      selectedSubnet.value = merged[0]
    }
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function handleRescan() {
  if (isScanning.value) return
  isScanning.value = true
  showToast(lang.value === 'ar' ? 'بدأ فحص الشبكة...' : 'Starting subnet scan...', 'info', 2500)
  try {
    const body = selectedSubnet.value ? { cidrs: [selectedSubnet.value] } : {}
    const res = await apiPost('/api/scan', body)
    await loadHeaderSummary()
    refreshTick.value += 1
    showToast(
      lang.value === 'ar'
        ? `اكتمل الفحص: ${res.online_count} متصل، ${res.free_count} متاح`
        : `Scan complete: ${res.online_count} online, ${res.free_count} free`,
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    isScanning.value = false
  }
}

onMounted(loadHeaderSummary)
</script>

<template>
  <div class="min-h-screen bg-background text-on-surface">
    <AppSidebar />

    <div class="ps-64">
      <AppHeader
        v-model:selectedSubnet="selectedSubnet"
        :subnets="subnets"
        :onlineCount="onlineCount"
        :offlineCount="offlineCount"
        :avgLatencyMs="avgLatencyMs"
        :isScanning="isScanning"
        @rescan="handleRescan"
      />

      <main class="w-full pt-20 bg-background px-gutter min-h-screen">
        <RouterView />
      </main>
    </div>

    <ToastContainer />
  </div>
</template>
