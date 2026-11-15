<script setup>
import { useI18n } from '../composables/useI18n'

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
})

const emit = defineEmits(['update:selectedSubnet', 'rescan'])
</script>

<template>
  <header
    class="fixed top-0 start-64 end-0 h-16 bg-surface/90 backdrop-blur-xl shadow-[0_1px_8px_rgba(0,0,0,0.04)] z-40 flex items-center justify-between px-gutter"
  >
    <div class="flex items-center gap-space-md">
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
          <option v-if="!subnets.length" value="">{{ t('All Configured Subnets') }}</option>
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
      <button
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
