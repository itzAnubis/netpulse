<script setup>
import { RouterLink, useRouter } from 'vue-router'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'

const props = defineProps({
  open: { type: Boolean, default: false },
})
const emit = defineEmits(['close'])

const router = useRouter()
const { user, logout } = useAuth()
const { t, lang } = useI18n()

const navItems = [
  { to: '/', icon: 'hub', labelKey: 'IP Devices & Topology' },
  { to: '/groups', icon: 'devices', labelKey: 'PC Groups & Labs' },
  { to: '/latency', icon: 'radar', labelKey: 'Latency Map & Proximity' },
  { to: '/ports', icon: 'lan', labelKey: 'Port Scanner & Services' },
  { to: '/health', icon: 'health_and_safety', labelKey: 'Subnet Health & Alerts' },
  { to: '/access', icon: 'security', labelKey: 'Access Control' },
  { to: '/alerts', icon: 'notifications_active', labelKey: 'Alerts Center' },
  { to: '/analytics', icon: 'monitoring', labelKey: 'Uptime & Analytics' },
  { to: '/manual', icon: 'menu_book', labelKey: 'User Manual' },
  { to: '/settings', icon: 'settings', labelKey: 'Settings' },
]

async function handleLogout() {
  await logout()
  router.replace('/login')
}
</script>

<template>
  <aside
    class="fixed start-0 top-0 h-full w-64 bg-surface-container-lowest shadow-[0_1px_8px_rgba(0,0,0,0.04)] z-50 flex flex-col justify-between transition-transform duration-200 lg:translate-x-0"
    :class="open ? 'translate-x-0' : (lang === 'ar' ? 'translate-x-full' : '-translate-x-full')"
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
            @click.prevent="$router.push(item.to); emit('close')"
            class="flex items-center gap-space-sm px-space-md py-space-sm rounded-lg transition-colors"
            :class="
              isExactActive
                ? 'bg-primary-container text-on-primary font-label-md shadow-sm'
                : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
            "
          >
            <span class="material-symbols-outlined text-[20px]">{{ item.icon }}</span>
            <span class="font-body-md text-body-md">{{ t(item.labelKey) === item.labelKey && lang === 'ar' ? (
              item.to === '/access' ? 'التحكم بالوصول' :
              item.to === '/alerts' ? 'مركز التنبيهات' :
              item.to === '/analytics' ? 'التحليلات والاستقرار' : t(item.labelKey)
            ) : t(item.labelKey) }}</span>
          </a>
        </RouterLink>
      </nav>
    </div>

    <!-- Signed-in User & Active NIC Footer Card -->
    <div
      class="p-space-md bg-surface-container-low m-space-md rounded-xl shadow-[0_1px_4px_rgba(0,0,0,0.02)] space-y-3"
    >
      <div class="flex items-center justify-between">
        <div class="flex flex-col">
          <span class="font-label-sm text-label-sm text-on-surface-variant uppercase">
            {{ user?.role || 'user' }}
          </span>
          <span class="font-data-mono-sm text-data-mono-sm text-on-surface" dir="ltr">
            {{ user?.username || 'LAN · Localhost' }}
          </span>
        </div>
        <button
          @click="handleLogout"
          :title="lang === 'ar' ? 'تسجيل الخروج' : 'Sign Out'"
          class="p-1.5 rounded-lg bg-surface-container hover:bg-error/15 hover:text-error text-on-surface-variant transition-colors cursor-pointer"
        >
          <span class="material-symbols-outlined text-[18px]">logout</span>
        </button>
      </div>
    </div>
  </aside>
</template>
