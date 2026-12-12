<script setup>
import { ref, nextTick, onMounted, onUnmounted } from 'vue'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'

const { isAdmin } = useAuth()
const { t, lang, toggleLang } = useI18n()

defineProps({
  subnets: {
    type: Array,
    default: () => [],
  },
  selectedSubnet: {
    type: String,
    default: '',
  },
  onlineCount: {
    type: Number,
    default: 0,
  },
  offlineCount: {
    type: Number,
    default: 0,
  },
  avgLatencyMs: {
    type: Number,
    default: null,
  },
  isScanning: {
    type: Boolean,
    default: false,
  },
  unreadAlerts: {
    type: Number,
    default: 0,
  },
  liveHealth: {
    type: Object,
    default: () => ({ running: true, stale: false, jobs: {} }),
  },
  sidebarOpen: {
    type: Boolean,
    default: false,
  },
})

const emit = defineEmits(['update:selectedSubnet', 'rescan', 'open-search', 'toggle-sidebar'])

const denseMode = ref(localStorage.getItem('netpulse_density') === 'compact')

const overflowOpen = ref(false)
const overflowRef = ref(null)
const overflowButton = ref(null)
const overflowMenu = ref(null)

function toggleDensity() {
  denseMode.value = !denseMode.value
  localStorage.setItem('netpulse_density', denseMode.value ? 'compact' : 'comfortable')
  document.documentElement.dataset.density = denseMode.value ? 'compact' : 'comfortable'
}

async function toggleOverflow() {
  overflowOpen.value = !overflowOpen.value
  if (overflowOpen.value) {
    await nextTick()
    overflowMenu.value?.querySelector('[role="menuitem"]')?.focus()
  }
}

function closeOverflow(returnFocus = false) {
  overflowOpen.value = false
  if (returnFocus) overflowButton.value?.focus()
}

function onOverflowMenuKeydown(event) {
  const items = [...(overflowMenu.value?.querySelectorAll('[role="menuitem"]') || [])]
  if (!items.length) return
  const idx = items.indexOf(document.activeElement)
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    items[(idx + 1) % items.length].focus()
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    items[(idx - 1 + items.length) % items.length].focus()
  } else if (event.key === 'Home') {
    event.preventDefault()
    items[0].focus()
  } else if (event.key === 'End') {
    event.preventDefault()
    items[items.length - 1].focus()
  }
}

function onOverflowFocusOut(event) {
  if (!overflowRef.value?.contains(event.relatedTarget)) closeOverflow(false)
}

function onDocumentClick(event) {
  if (overflowOpen.value && overflowRef.value && !overflowRef.value.contains(event.target)) {
    closeOverflow(false)
  }
}

function onDocumentKeydown(event) {
  if (event.key === 'Escape' && overflowOpen.value) {
    closeOverflow(true)
  }
}

onMounted(() => {
  document.documentElement.dataset.density = denseMode.value ? 'compact' : 'comfortable'
  document.addEventListener('click', onDocumentClick)
  document.addEventListener('keydown', onDocumentKeydown)
})

onUnmounted(() => {
  document.removeEventListener('click', onDocumentClick)
  document.removeEventListener('keydown', onDocumentKeydown)
})
</script>

<template>
  <header
    class="fixed top-0 start-0 lg:start-64 end-0 h-16 bg-surface/90 backdrop-blur-xl shadow-[0_1px_8px_rgba(0,0,0,0.04)] z-40 flex items-center justify-between gap-2 px-gutter-mobile md:px-gutter"
  >
    <div class="flex items-center gap-space-sm md:gap-space-md min-w-0">
      <!-- Mobile Sidebar Toggle -->
      <button
        id="sidebar-toggle"
        type="button"
        @click="emit('toggle-sidebar')"
        class="lg:hidden p-2 rounded-lg bg-surface-container-lowest text-on-surface hover:bg-surface-container-high cursor-pointer"
        :aria-label="lang === 'ar' ? 'القائمة الجانبية' : 'Navigation menu'"
        :aria-expanded="sidebarOpen"
        aria-controls="app-sidebar"
      >
        <span class="material-symbols-outlined text-[20px]">menu</span>
      </button>

      <!-- Subnet Selector -->
      <div
        class="flex items-center gap-space-xs min-w-0 bg-surface-container-lowest px-space-md py-space-xs rounded-lg shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
      >
        <span class="material-symbols-outlined text-outline text-[18px] shrink-0">dns</span>
        <select
          :value="selectedSubnet"
          @change="emit('update:selectedSubnet', $event.target.value)"
          dir="ltr"
          :aria-label="lang === 'ar' ? 'تصفية الشبكة الفرعية' : 'Subnet filter'"
          class="min-w-0 max-w-[8rem] sm:max-w-[14rem] bg-transparent font-data-mono text-data-mono text-on-surface focus:outline-none cursor-pointer truncate"
        >
          <option value="">{{ t('All Configured Subnets') }}</option>
          <option v-for="s in subnets" :key="s" :value="s">
            {{ s }}
          </option>
        </select>
      </div>

      <!-- Online / Offline Pill -->
      <div
        class="hidden md:flex items-center gap-space-xs bg-surface-container-lowest px-space-md py-space-xs rounded-full shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
      >
        <span class="w-2 h-2 rounded-full bg-primary-container animate-pulse"></span>
        <span class="font-label-sm text-label-sm text-primary font-semibold">
          {{ onlineCount }} {{ t('Online') }}
        </span>
        <span class="text-outline font-label-sm text-label-sm" aria-hidden="true">/</span>
        <span class="font-label-sm text-label-sm text-on-surface-variant">
          {{ offlineCount }} {{ t('Offline') }}
        </span>
      </div>

      <!-- Latency Pill -->
      <div
        class="hidden lg:flex items-center gap-1.5 bg-surface-container-lowest px-space-md py-space-xs rounded-full shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
      >
        <span class="w-1.5 h-1.5 rounded-full bg-tertiary"></span>
        <span class="font-label-sm text-label-sm text-on-surface-variant">
          {{ t('Avg Latency:') }}
        </span>
        <span class="font-data-mono text-data-mono text-tertiary" dir="ltr">
          {{ avgLatencyMs !== null ? `${avgLatencyMs}ms` : '--' }}
        </span>
      </div>
    </div>

    <!-- Right Action Buttons -->
    <div class="flex items-center gap-space-sm shrink-0">
      <!-- Live Monitor Heartbeat -->
      <div
        v-if="liveHealth"
        class="hidden xl:flex items-center gap-1.5 px-2.5 h-8 rounded-lg bg-surface-container-lowest text-xs"
        :title="liveHealth.jobs?.inventory_scan?.last_run || 'Monitor active'"
      >
        <span
          class="w-2 h-2 rounded-full"
          :class="liveHealth.stale ? 'bg-error' : 'bg-emerald-400'"
        ></span>
        <span class="text-on-surface-variant">
          {{ liveHealth.stale ? (lang === 'ar' ? 'متوقف' : 'Stale') : (lang === 'ar' ? 'نشط' : 'Monitor OK') }}
        </span>
      </div>

      <!-- Ctrl+K Search -->
      <button
        type="button"
        @click="emit('open-search')"
        :title="lang === 'ar' ? 'بحث سريع (Ctrl+K)' : 'Quick Search (Ctrl+K)'"
        class="flex items-center gap-1.5 px-2.5 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container text-xs cursor-pointer shrink-0"
      >
        <svg aria-hidden="true" viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <circle cx="11" cy="11" r="7" />
          <path d="m20 20-3.5-3.5" />
        </svg>
        <kbd class="hidden sm:inline text-xs">Ctrl+K</kbd>
        <span class="sr-only">{{ lang === 'ar' ? 'بحث سريع' : 'Quick search' }}</span>
      </button>

      <!-- Alerts Bell -->
      <button
        type="button"
        @click="$router.push('/alerts')"
        :title="lang === 'ar' ? 'التنبيهات' : 'Alerts'"
        :aria-label="unreadAlerts > 0 ? (lang === 'ar' ? `التنبيهات، ${unreadAlerts} غير مقروء` : `Alerts, ${unreadAlerts} unread`) : (lang === 'ar' ? 'التنبيهات' : 'Alerts')"
        class="relative flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container cursor-pointer shrink-0"
      >
        <span class="material-symbols-outlined text-[18px]" aria-hidden="true">notifications</span>
        <span
          v-if="unreadAlerts > 0"
          class="absolute -top-1 -end-1 min-w-[18px] h-[18px] px-1 rounded-full bg-error text-on-error text-xs font-bold flex items-center justify-center"
        >
          {{ unreadAlerts > 99 ? '99+' : unreadAlerts }}
        </span>
      </button>

      <button
        v-if="isAdmin"
        type="button"
        @click="emit('rescan')"
        :disabled="isScanning"
        :aria-label="isScanning ? t('Scanning...') : t('Quick Scan / Rescan')"
        class="flex items-center gap-space-xs bg-primary text-on-primary hover:bg-secondary hover:text-on-secondary disabled:opacity-75 px-space-md py-space-xs rounded-lg font-label-md text-label-md shadow-[0_1px_3px_rgba(15,23,42,0.04)] transition-colors cursor-pointer shrink-0"
      >
        <span
          class="material-symbols-outlined text-[16px]"
          :class="{ 'animate-spin': isScanning }"
          aria-hidden="true"
        >
          sync
        </span>
        <span class="hidden sm:inline">{{ isScanning ? t('Scanning...') : t('Quick Scan / Rescan') }}</span>
      </button>

      <!-- Density Toggle -->
      <button
        type="button"
        @click="toggleDensity"
        :title="lang === 'ar' ? 'كثافة العرض' : 'Toggle Density'"
        :aria-label="lang === 'ar' ? 'كثافة العرض' : 'Toggle density'"
        class="hidden md:flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]" aria-hidden="true">{{ denseMode ? 'density_small' : 'density_medium' }}</span>
      </button>

      <!-- Language Toggle (AR / EN) -->
      <button
        type="button"
        @click="toggleLang"
        title="Switch Language / تغيير اللغة"
        :aria-label="lang === 'ar' ? 'EN — Switch to English' : 'عربي — التبديل إلى العربية'"
        class="hidden md:flex items-center justify-center px-space-sm h-8 rounded-lg bg-surface-container-lowest text-primary hover:bg-surface-container font-label-sm text-label-sm transition-colors shadow-[0_1px_3px_rgba(15,23,42,0.04)] cursor-pointer"
      >
        {{ lang === 'ar' ? 'EN' : 'عربي' }}
      </button>

      <button
        type="button"
        :title="t('Settings')"
        :aria-label="t('Settings')"
        @click="$router.push('/settings')"
        class="hidden md:flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors shadow-[0_1px_3px_rgba(15,23,42,0.04)] cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]" aria-hidden="true">tune</span>
      </button>

      <!-- Mobile overflow menu -->
      <div ref="overflowRef" class="relative md:hidden" @focusout="onOverflowFocusOut">
        <button
          ref="overflowButton"
          type="button"
          @click="toggleOverflow"
          :aria-label="lang === 'ar' ? 'خيارات إضافية' : 'More options'"
          aria-haspopup="menu"
          :aria-expanded="overflowOpen"
          class="flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container cursor-pointer"
        >
          <span class="material-symbols-outlined text-[18px]" aria-hidden="true">more_vert</span>
        </button>
        <div
          v-if="overflowOpen"
          ref="overflowMenu"
          role="menu"
          :aria-label="lang === 'ar' ? 'خيارات إضافية' : 'More options'"
          class="absolute end-0 top-full mt-2 w-48 rounded-xl bg-surface-container-lowest border border-outline-variant/40 shadow-lg p-1 z-50"
          @keydown="onOverflowMenuKeydown"
        >
          <button
            type="button"
            role="menuitem"
            @click="toggleDensity(); closeOverflow(true)"
            class="w-full flex items-center gap-space-sm px-space-sm py-space-sm rounded-lg text-body-sm text-on-surface hover:bg-surface-container text-start cursor-pointer"
          >
            <span class="material-symbols-outlined text-[18px]" aria-hidden="true">{{ denseMode ? 'density_small' : 'density_medium' }}</span>

            {{ lang === 'ar' ? 'كثافة العرض' : 'Toggle density' }}
          </button>
          <button
            type="button"
            role="menuitem"
            @click="toggleLang(); closeOverflow(true)"
            class="w-full flex items-center gap-space-sm px-space-sm py-space-sm rounded-lg text-body-sm text-on-surface hover:bg-surface-container text-start cursor-pointer"
          >
            <span class="material-symbols-outlined text-[18px]" aria-hidden="true">translate</span>
            {{ lang === 'ar' ? 'English' : 'عربي' }}
          </button>
          <button
            type="button"
            role="menuitem"
            @click="$router.push('/settings'); closeOverflow(true)"
            class="w-full flex items-center gap-space-sm px-space-sm py-space-sm rounded-lg text-body-sm text-on-surface hover:bg-surface-container text-start cursor-pointer"
          >
            <span class="material-symbols-outlined text-[18px]" aria-hidden="true">tune</span>
            {{ t('Settings') }}
          </button>
        </div>
      </div>
    </div>
  </header>
</template>
