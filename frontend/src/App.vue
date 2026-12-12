<script setup>
import { ref, onMounted, onUnmounted, provide, watch, nextTick } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import AppSidebar from './components/AppSidebar.vue'
import AppHeader from './components/AppHeader.vue'
import ToastContainer from './components/ToastContainer.vue'
import ConfirmDialog from './components/ConfirmDialog.vue'
import GlobalSearchModal from './components/GlobalSearchModal.vue'
import { apiGet, apiPost, setUnauthorizedHandler } from './api/client'
import { useAuth } from './composables/useAuth'
import { useI18n } from './composables/useI18n'
import { useToast } from './composables/useToast'

const route = useRoute()
const router = useRouter()
const { isAuthenticated, clearUser } = useAuth()
const { setLang, lang } = useI18n()
const { showToast } = useToast()

const subnets = ref([])
const selectedSubnet = ref('')
const onlineCount = ref(0)
const offlineCount = ref(0)
const unconfirmedCount = ref(0)
const avgLatencyMs = ref(null)
const isScanning = ref(false)
const refreshTick = ref(0)
const unreadAlerts = ref(0)
const liveHealth = ref({ running: true, stale: false, jobs: {} })
const searchOpen = ref(false)
const sidebarOpen = ref(false)
const mainRef = ref(null)
let eventSource = null
let sseErrorCount = 0

provide('refreshTick', refreshTick)
provide('selectedSubnet', selectedSubnet)

setUnauthorizedHandler(() => {
  clearUser()
  if (route.path !== '/login') {
    router.replace('/login')
  }
})

async function loadHeaderSummary() {
  if (!isAuthenticated.value) return
  try {
    const [data, settings, live] = await Promise.all([
      apiGet('/api/overview'),
      apiGet('/api/settings').catch(() => ({ ui_language: 'ar' })),
      apiGet('/api/health/live').catch(() => ({ running: true, stale: false, unread_alerts: 0, jobs: {} })),
    ])
    setLang(settings.ui_language || 'ar', false)

    onlineCount.value = data.summary?.online ?? 0
    offlineCount.value = data.summary?.offline ?? 0
    unconfirmedCount.value = data.unconfirmed_count ?? 0
    avgLatencyMs.value = data.latency_stats?.avg_ms ?? null
    unreadAlerts.value = live.unread_alerts ?? 0
    liveHealth.value = live

    const dbSubnets = (data.subnets || []).map((s) => s.subnet)
    const configured = data.configured_cidrs || []
    subnets.value = Array.from(new Set([...dbSubnets, ...configured]))
  } catch (err) {
    if (isAuthenticated.value) {
      showToast(err.message, 'error')
    }
  }
}

function startSse() {
  stopSse()
  if (!isAuthenticated.value) return
  sseErrorCount = 0
  try {
    eventSource = new EventSource('/api/stream/events')
    eventSource.onmessage = (ev) => {
      sseErrorCount = 0
      try {
        const payload = JSON.parse(ev.data)
        if (payload.unread_alerts !== undefined) unreadAlerts.value = payload.unread_alerts
        if (payload.unconfirmed_count !== undefined) unconfirmedCount.value = payload.unconfirmed_count
        if (payload.summary) {
          onlineCount.value = payload.summary.online ?? onlineCount.value
          offlineCount.value = payload.summary.offline ?? offlineCount.value
        }
        if (payload.live) liveHealth.value = payload.live
      } catch {
        // ignore parse errors
      }
    }
    eventSource.onerror = async () => {
      sseErrorCount += 1
      if (sseErrorCount >= 2) {
        try {
          const res = await fetch('/api/auth/me', { credentials: 'same-origin' })
          if (res.status === 401) {
            stopSse()
            clearUser()
            if (route.path !== '/login') router.replace('/login')
          }
        } catch {
          // server unreachable; EventSource will auto-retry
        }
      }
    }
  } catch {
    // ignore SSE errors
  }
}

function stopSse() {
  if (eventSource) {
    eventSource.close()
    eventSource = null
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
    if (res.notify && res.diff?.new_devices?.length) {
      showToast(
        lang.value === 'ar'
          ? `تنبيه: تم اكتشاف ${res.diff.new_devices.length} جهاز جديد!`
          : `Alert: ${res.diff.new_devices.length} new device(s) discovered!`,
        'warning',
        6000
      )
    } else {
      showToast(
        lang.value === 'ar'
          ? `اكتمل الفحص: ${res.online_count} متصل، ${res.free_count} متاح`
          : `Scan complete: ${res.online_count} online, ${res.free_count} free`,
        'success'
      )
    }
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    isScanning.value = false
  }
}

function onKeyDown(e) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    if (isAuthenticated.value) searchOpen.value = !searchOpen.value
  }
}

// Move focus to the new page on SPA navigation so screen readers announce it.
watch(
  () => route.path,
  async () => {
    await nextTick()
    mainRef.value?.focus()
  }
)

watch(isAuthenticated, (authed) => {
  if (authed) {
    loadHeaderSummary()
    startSse()
  } else {
    stopSse()
  }
})

onMounted(() => {
  window.addEventListener('keydown', onKeyDown)
  if (isAuthenticated.value) {
    loadHeaderSummary()
    startSse()
  }
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKeyDown)
  stopSse()
})
</script>

<template>
  <div v-if="route.path === '/login'" class="min-h-dvh bg-background text-on-surface">
    <RouterView />
    <ToastContainer />
  </div>

  <div v-else class="min-h-dvh bg-background text-on-surface">
    <a
      href="#main-content"
      class="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:start-2 focus:z-[100] focus:px-3 focus:py-2 focus:rounded-lg focus:bg-primary focus:text-on-primary"
    >
      {{ lang === 'ar' ? 'تخطَّ إلى المحتوى' : 'Skip to content' }}
    </a>
    <div
      v-if="sidebarOpen"
      aria-hidden="true"
      class="fixed inset-0 bg-black/40 z-40 lg:hidden"
      @click="sidebarOpen = false"
    ></div>
    <AppSidebar :open="sidebarOpen" @close="sidebarOpen = false" />

    <div class="lg:ps-64 transition-[padding]" :inert="sidebarOpen">
      <AppHeader
        :sidebar-open="sidebarOpen"
        v-model:selectedSubnet="selectedSubnet"
        :subnets="subnets"
        :onlineCount="onlineCount"
        :offlineCount="offlineCount"
        :avgLatencyMs="avgLatencyMs"
        :isScanning="isScanning"
        :unreadAlerts="unreadAlerts"
        :liveHealth="liveHealth"
        @rescan="handleRescan"
        @open-search="searchOpen = true"
        @toggle-sidebar="sidebarOpen = !sidebarOpen"
      />

      <main id="main-content" ref="mainRef" tabindex="-1" class="w-full pt-20 bg-background px-gutter min-h-dvh focus:outline-none">
        <!-- Persistent Unconfirmed Devices Banner -->
        <div
          v-if="unconfirmedCount > 0"
          class="mt-4 px-4 py-2.5 rounded-xl bg-amber-50 border border-amber-300 flex items-center justify-between gap-3 text-xs"
        >
          <div class="flex items-center gap-2 text-amber-900 font-medium">
            <span class="material-symbols-outlined text-[18px] text-amber-700" aria-hidden="true">warning</span>
            <span>
              {{
                lang === 'ar'
                  ? `يوجد ${unconfirmedCount} جهاز غير مؤكد على الشبكة`
                  : `${unconfirmedCount} unconfirmed device(s) detected on the LAN`
              }}
            </span>
          </div>
          <button
            type="button"
            @click="$router.push('/')"
            class="px-2.5 py-1 rounded bg-amber-200/80 text-amber-950 hover:bg-amber-300 font-semibold cursor-pointer"
          >
            {{ lang === 'ar' ? 'مراجعة الأجهزة' : 'Review Devices' }}
          </button>
        </div>

        <RouterView />
      </main>
    </div>

    <GlobalSearchModal :open="searchOpen" @close="searchOpen = false" />
    <ConfirmDialog />
    <ToastContainer />
  </div>
</template>
