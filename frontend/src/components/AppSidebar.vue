<script setup>
import { RouterLink } from 'vue-router'
import { useI18n } from '../composables/useI18n'

const { t } = useI18n()

const navItems = [
  { to: '/', icon: 'hub', labelKey: 'IP Devices & Topology' },
  { to: '/latency', icon: 'radar', labelKey: 'Latency Map & Proximity' },
  { to: '/ports', icon: 'lan', labelKey: 'Port Scanner & Services' },
  { to: '/health', icon: 'notifications_active', labelKey: 'Subnet Health & Alerts' },
  { to: '/manual', icon: 'menu_book', labelKey: 'User Manual' },
  { to: '/settings', icon: 'settings', labelKey: 'Settings' },
]
</script>

<template>
  <aside
    class="fixed start-0 top-0 h-full w-64 bg-surface-container-lowest shadow-[0_1px_8px_rgba(0,0,0,0.04)] z-50 flex flex-col justify-between"
  >
    <div class="flex flex-col">
      <!-- Brand Logo -->
      <div class="h-16 px-space-md flex items-center gap-space-sm bg-surface-container-lowest">
        <div
          class="h-8 w-8 rounded-lg bg-primary-container/15 text-primary flex items-center justify-center"
        >
          <span class="material-symbols-outlined text-[20px]">radar</span>
        </div>
        <span class="font-headline-md text-headline-md text-primary tracking-tight">
          {{ t('NetPulse IP') }}
        </span>
      </div>

      <!-- Live Subnet Status Pill -->
      <div class="px-space-md py-space-sm">
        <div
          class="flex items-center justify-between px-space-sm py-space-xs bg-surface-container-low rounded-lg"
        >
          <span class="font-label-sm text-label-sm text-on-surface-variant uppercase tracking-wider">
            {{ t('Subnet Scan') }}
          </span>
          <span class="flex items-center gap-1 font-data-mono-sm text-data-mono-sm text-tertiary">
            <span class="w-1.5 h-1.5 rounded-full bg-tertiary animate-pulse"></span>
            {{ t('Live') }}
          </span>
        </div>
      </div>

      <!-- Navigation Links -->
      <nav class="flex flex-col gap-1 px-space-md mt-space-xs">
        <RouterLink
          v-for="item in navItems"
          :key="item.to"
          :to="item.to"
          v-slot="{ isExactActive }"
          custom
        >
          <a
            :href="item.to"
            @click.prevent="$router.push(item.to)"
            class="flex items-center gap-space-sm px-space-md py-space-sm rounded-lg transition-colors"
            :class="
              isExactActive
                ? 'bg-primary-container text-on-primary font-label-md shadow-sm'
                : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
            "
          >
            <span class="material-symbols-outlined text-[20px]">{{ item.icon }}</span>
            <span class="font-body-md text-body-md">{{ t(item.labelKey) }}</span>
          </a>
        </RouterLink>
      </nav>
    </div>

    <!-- Active NIC Footer Card -->
    <div
      class="p-space-md bg-surface-container-low m-space-md rounded-xl shadow-[0_1px_4px_rgba(0,0,0,0.02)]"
    >
      <div class="flex items-center justify-between">
        <div class="flex flex-col">
          <span class="font-label-sm text-label-sm text-on-surface-variant uppercase">
            {{ t('Active NIC') }}
          </span>
          <span class="font-data-mono-sm text-data-mono-sm text-on-surface" dir="ltr">
            LAN · Localhost
          </span>
        </div>
        <span class="material-symbols-outlined text-primary text-[20px]">wifi_tethering</span>
      </div>
    </div>
  </aside>
</template>
