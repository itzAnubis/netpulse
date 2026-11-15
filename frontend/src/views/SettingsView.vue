<script setup>
import { ref, onMounted } from 'vue'
import { apiGet, apiPost } from '../api/client'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'

const { t, lang, setLang } = useI18n()
const { showToast } = useToast()

const defaultCidrs = ref('')
const pingCount = ref(4)
const pruneDays = ref(30)
const wolPort = ref(9)
const notifyNewDevices = ref(false)
const uiLanguage = ref('ar')
const dbPath = ref('')

async function loadSettings() {
  try {
    const s = await apiGet('/api/settings')
    defaultCidrs.value = s.default_cidrs || ''
    pingCount.value = s.ping_count ?? 4
    pruneDays.value = s.prune_days ?? 30
    wolPort.value = s.wol_port ?? 9
    notifyNewDevices.value = s.notify_new_devices === 'on'
    uiLanguage.value = s.ui_language || 'ar'
    dbPath.value = s.db_path || ''
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function saveSettings() {
  try {
    await apiPost('/api/settings', {
      default_cidrs: defaultCidrs.value,
      ping_count: Number(pingCount.value),
      prune_days: Number(pruneDays.value),
      wol_port: Number(wolPort.value),
      notify_new_devices: notifyNewDevices.value ? 'on' : 'off',
      ui_language: uiLanguage.value,
    })
    setLang(uiLanguage.value, false)
    showToast(
      lang.value === 'ar' ? 'تم حفظ الإعدادات في قاعدة البيانات' : 'Settings saved to SQLite.',
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function createBackup() {
  try {
    const res = await apiPost('/api/database/backup')
    showToast(
      lang.value === 'ar' ? `تم إنشاء نسخة احتياطية: ${res.path}` : `Backup created: ${res.path}`,
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  }
}

onMounted(loadSettings)
</script>

<template>
  <div class="flex flex-col w-full pb-margin max-w-4xl">
    <div class="py-space-md">
      <div
        class="flex items-center gap-space-xs text-primary font-label-sm text-label-sm uppercase tracking-wider mb-1"
      >
        <span class="material-symbols-outlined text-[16px]">settings</span>
        <span>{{ t('SQLite Settings & Database Maintenance') }}</span>
      </div>
      <h1 class="font-headline-lg text-headline-lg text-on-surface">{{ t('Settings') }}</h1>
      <p class="font-body-md text-body-md text-on-surface-variant mt-0.5" dir="ltr">
        {{ dbPath || 'devices_cache.db' }}
      </p>
    </div>

    <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg flex flex-col gap-space-md">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
        <div class="md:col-span-2">
          <label class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ t('Configured Subnets (comma-separated CIDRs)') }}
          </label>
          <input
            v-model="defaultCidrs"
            type="text"
            dir="ltr"
            placeholder="192.168.1.0/24"
            class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none"
          />
        </div>

        <div>
          <label class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ t('Live Ping Count') }}
          </label>
          <input
            v-model.number="pingCount"
            type="number"
            min="1"
            max="20"
            dir="ltr"
            class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none"
          />
        </div>

        <div>
          <label class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ t('Prune Offline Devices After (days)') }}
          </label>
          <input
            v-model.number="pruneDays"
            type="number"
            min="1"
            max="365"
            dir="ltr"
            class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none"
          />
        </div>

        <div>
          <label class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ t('Wake-on-LAN UDP Port') }}
          </label>
          <input
            v-model.number="wolPort"
            type="number"
            min="1"
            max="65535"
            dir="ltr"
            class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none"
          />
        </div>

        <div>
          <label class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            Language / اللغة
          </label>
          <select
            v-model="uiLanguage"
            class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-body-md text-body-md text-on-surface focus:outline-none"
          >
            <option value="ar">العربية (RTL)</option>
            <option value="en">English (LTR)</option>
          </select>
        </div>
      </div>

      <label class="flex items-center gap-space-sm p-space-sm bg-surface-container-low rounded-lg cursor-pointer">
        <input v-model="notifyNewDevices" type="checkbox" class="accent-primary" />
        <span class="font-body-md text-body-md text-on-surface">
          {{ t('Flag newly discovered devices') }}
        </span>
      </label>

      <div class="flex flex-wrap items-center justify-between gap-space-sm pt-space-sm">
        <button
          type="button"
          @click="createBackup"
          class="bg-surface-container hover:bg-surface-container-high text-on-surface px-space-md py-space-sm rounded-lg font-label-md text-label-md transition-colors cursor-pointer"
        >
          {{ t('Backup Database (VACUUM INTO)') }}
        </button>

        <button
          type="button"
          @click="saveSettings"
          class="bg-primary text-on-primary hover:bg-secondary px-space-lg py-space-sm rounded-lg font-label-md text-label-md shadow-sm transition-colors cursor-pointer"
        >
          {{ t('Save Configuration') }}
        </button>
      </div>
    </div>
  </div>
</template>
