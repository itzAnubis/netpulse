<script setup>
import { ref, onMounted } from 'vue'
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
})

const emit = defineEmits(['update:selectedSubnet', 'rescan', 'open-search', 'toggle-sidebar'])

const denseMode = ref(localStorage.getItem('netpulse_density') === 'compact')

function toggleDensity() {
  denseMode.value = !denseMode.value
  localStorage.setItem('netpulse_density', denseMode.value ? 'compact' : 'comfortable')
  document.documentElement.dataset.density = denseMode.value ? 'compact' : 'comfortable'
}

onMounted(() => {
  document.documentElement.dataset.density = denseMode.value ? 'compact' : 'comfortable'
})
</script>

<template>
  <header
    class="fixed top-0 start-0 lg:start-64 end-0 h-16 bg-surface/90 backdrop-blur-xl shadow-[0_1px_8px_rgba(0,0,0,0.04)] z-40 flex items-center justify-between px-gutter"
  >
    <div class="flex items-center gap-space-md">
      <!-- Mobile Sidebar Toggle -->
      <button
        type="button"
        @click="emit('toggle-sidebar')"
        class="lg:hidden p-2 rounded-lg bg-surface-container-lowest text-on-surface hover:bg-surface-container-high cursor-pointer"
        aria-label="Toggle navigation menu"
      >
        <span class="material-symbols-outlined text-[20px]">menu</span>
      </button>

      <!-- Subnet Selector -->
      <div
        class="flex items-center gap-space-xs bg-surface-container-lowest px-space-md py-space-xs rounded-lg shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
      >
        <span class="material-symbols-outlined text-outline text-[18px]">dns</span>
        <select
          :value="selectedSubnet"
          @change="emit('update:selectedSubnet', $event.target.value)"
          dir="ltr"
          class="bg-transparent font-data-mono text-data-mono text-on-surface focus:outline-none cursor-pointer"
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
        <span class="text-outline-variant font-label-sm text-label-sm">/</span>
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
    <div class="flex items-center gap-space-sm">
      <!-- Live Monitor Heartbeat -->
      <div
        v-if="liveHealth"
        class="hidden xl:flex items-center gap-1.5 px-2.5 h-8 rounded-lg bg-surface-container-lowest text-[11px]"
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
        class="flex items-center gap-1.5 px-2.5 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container text-xs cursor-pointer"
      >
        <span class="material-symbols-outlined text-[16px]">search</span>
        <kbd class="hidden sm:inline text-[10px] opacity-70">Ctrl+K</kbd>
      </button>

      <!-- Alerts Bell -->
      <button
        type="button"
        @click="$router.push('/alerts')"
        :title="lang === 'ar' ? 'التنبيهات' : 'Alerts'"
        class="relative flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]">notifications</span>
        <span
          v-if="unreadAlerts > 0"
          class="absolute -top-1 -end-1 min-w-4 h-4 px-1 rounded-full bg-error text-on-error text-[10px] font-bold flex items-center justify-center"
        >
          {{ unreadAlerts > 99 ? '99+' : unreadAlerts }}
        </span>
      </button>

      <button
        v-if="isAdmin"
        type="button"
        @click="emit('rescan')"
        :disabled="isScanning"
        class="flex items-center gap-space-xs bg-primary text-on-primary hover:bg-secondary hover:text-on-secondary disabled:opacity-75 px-space-md py-space-xs rounded-lg font-label-md text-label-md shadow-[0_1px_3px_rgba(15,23,42,0.04)] transition-colors cursor-pointer"
      >
        <span
          class="material-symbols-outlined text-[16px]"
          :class="{ 'animate-spin': isScanning }"
        >
          sync
        </span>
        <span>{{ isScanning ? t('Scanning...') : t('Quick Scan / Rescan') }}</span>
      </button>

      <!-- Density Toggle -->
      <button
        type="button"
        @click="toggleDensity"
        :title="lang === 'ar' ? 'كثافة العرض' : 'Toggle Density'"
        class="flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]">{{ denseMode ? 'density_small' : 'density_medium' }}</span>
      </button>

      <!-- Language Toggle (AR / EN) -->
      <button
        type="button"
        @click="toggleLang"
        title="Switch Language / تغيير اللغة"
        class="flex items-center justify-center px-space-sm h-8 rounded-lg bg-surface-container-lowest text-primary hover:bg-surface-container font-label-sm text-label-sm transition-colors shadow-[0_1px_3px_rgba(15,23,42,0.04)] cursor-pointer"
      >
        {{ lang === 'ar' ? 'EN' : 'عربي' }}
      </button>

      <button
        type="button"
        :title="t('Settings')"
        @click="$router.push('/settings')"
        class="flex items-center justify-center w-8 h-8 rounded-lg bg-surface-container-lowest text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors shadow-[0_1px_3px_rgba(15,23,42,0.04)] cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]">tune</span>
      </button>
    </div>
  </header>
</template>
