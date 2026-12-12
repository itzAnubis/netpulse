<script setup>
import { ref, onMounted } from 'vue'
import { apiGet, apiPost, apiDelete } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import { confirmAction } from '../composables/useConfirm'
import InlineError from '../components/InlineError.vue'

const { isAdmin, user } = useAuth()
const { t, lang, setLang } = useI18n()
const { showToast } = useToast()

const loading = ref(true)
const loadError = ref('')
const defaultCidrs = ref('')
const pingCount = ref(4)
const pruneDays = ref(30)
const wolPort = ref(9)
const notifyNewDevices = ref(false)
const autoReconcile = ref(false)
const uiLanguage = ref('ar')
const dbPath = ref('')

// Tier 1 & 2 settings
const autoScanMinutes = ref(0)
const autoLatencyMinutes = ref(0)
const quarantineEnabled = ref(false)
const quarantineDryRun = ref(true)
const quarantineVendorAllowlist = ref('')
const snmpCommunity = ref('')

// Admin-only sections
const usersList = ref([])
const newUser = ref({ username: '', password: '', role: 'viewer' })
const backupsList = ref([])
const selectedBackup = ref('')
const restoreConfirm = ref(false)
const pruneTarget = ref('offline_devices')
const prunePreviewCount = ref(null)
const pruneConfirm = ref(false)

async function loadSettings() {
  loading.value = true
  loadError.value = ''
  try {
    const s = await apiGet('/api/settings')
    defaultCidrs.value = s.default_cidrs || ''
    pingCount.value = s.ping_count ?? 4
    pruneDays.value = s.prune_days ?? 30
    wolPort.value = s.wol_port ?? 9
    notifyNewDevices.value = s.notify_new_devices === 'on'
    autoReconcile.value = s.auto_reconcile === 'on'
    uiLanguage.value = s.ui_language || 'ar'
    dbPath.value = s.db_path || ''
    autoScanMinutes.value = s.auto_scan_minutes ?? 0
    autoLatencyMinutes.value = s.auto_latency_minutes ?? 0
    quarantineEnabled.value = s.quarantine_enabled === 'on'
    quarantineDryRun.value = s.quarantine_dry_run !== 'off'
    quarantineVendorAllowlist.value = s.quarantine_vendor_allowlist || ''
    snmpCommunity.value = s.snmp_community || ''

    if (isAdmin.value) {
      await Promise.all([loadUsers(), loadBackups(), loadPrunePreview()])
    }
  } catch (err) {
    loadError.value = err.message
  } finally {
    loading.value = false
  }
}

async function loadUsers() {
  try {
    const res = await apiGet('/api/users')
    usersList.value = res.users || []
  } catch {
    usersList.value = []
  }
}

async function loadBackups() {
  try {
    const res = await apiGet('/api/database/backups')
    backupsList.value = res.backups || []
    if (!selectedBackup.value && backupsList.value.length) {
      selectedBackup.value = backupsList.value[0].name
    }
  } catch {
    backupsList.value = []
  }
}

async function loadPrunePreview() {
  try {
    const res = await apiGet(`/api/maintenance/prune-preview?target=${pruneTarget.value}&days=${pruneDays.value}`)
    prunePreviewCount.value = res.count
  } catch {
    prunePreviewCount.value = null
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
      auto_reconcile: autoReconcile.value ? 'on' : 'off',
      ui_language: uiLanguage.value,
      auto_scan_minutes: Number(autoScanMinutes.value),
      auto_latency_minutes: Number(autoLatencyMinutes.value),
      quarantine_enabled: quarantineEnabled.value ? 'on' : 'off',
      quarantine_dry_run: quarantineDryRun.value ? 'on' : 'off',
      quarantine_vendor_allowlist: quarantineVendorAllowlist.value,
      snmp_community: snmpCommunity.value,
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
      lang.value === 'ar' ? `تم إنشاء نسخة احتياطية: ${res.filename}` : `Backup created: ${res.filename}`,
      'success'
    )
    await loadBackups()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function restoreBackup() {
  if (!selectedBackup.value || !restoreConfirm.value) return
  try {
    const res = await apiPost('/api/database/restore', {
      filename: selectedBackup.value,
      confirm: restoreConfirm.value,
    })
    showToast(res.message || 'Database restored', 'success')
    restoreConfirm.value = false
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function runPrune() {
  if (!pruneConfirm.value) return
  try {
    const res = await apiPost('/api/maintenance/prune', {
      target: pruneTarget.value,
      days: Number(pruneDays.value),
      confirm: true,
    })
    showToast(
      lang.value === 'ar' ? `تمت إزالة ${res.removed} سجل` : `Pruned ${res.removed} record(s)`,
      'success'
    )
    pruneConfirm.value = false
    await loadPrunePreview()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function createUser() {
  try {
    await apiPost('/api/users', newUser.value)
    newUser.value = { username: '', password: '', role: 'viewer' }
    showToast(lang.value === 'ar' ? 'تم إنشاء المستخدم' : 'User created', 'success')
    await loadUsers()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function toggleUserRole(u) {
  const next = u.role === 'admin' ? 'viewer' : 'admin'
  try {
    await apiPost(`/api/users/${u.username}/role`, { role: next })
    await loadUsers()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function toggleUserDisabled(u) {
  try {
    await apiPost(`/api/users/${u.username}/disabled`, { disabled: !u.disabled })
    await loadUsers()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function removeUser(u) {
  const msg = lang.value === 'ar'
    ? `هل تريد حذف المستخدم "${u.username}" نهائياً؟`
    : `Permanently delete user "${u.username}"?`
  if (!(await confirmAction({ message: msg, danger: true }))) return
  try {
    await apiDelete(`/api/users/${u.username}`)
    await loadUsers()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

onMounted(loadSettings)
</script>

<template>
  <div class="flex flex-col w-full pb-margin max-w-5xl space-y-6" :aria-busy="loading">
    <div v-if="loading" class="py-2 text-xs text-on-surface-variant">
      {{ lang === 'ar' ? 'جاري تحميل الإعدادات...' : 'Loading settings…' }}
    </div>
    <div class="py-space-md">
      <div class="flex items-center gap-space-xs text-primary font-label-sm text-label-sm uppercase tracking-wider mb-1">
        <span class="material-symbols-outlined text-[16px]">settings</span>
        <span>{{ t('SQLite Settings & Database Maintenance') }}</span>
      </div>
      <h1 class="font-headline-lg text-headline-lg text-on-surface">{{ t('Settings') }}</h1>
      <p v-if="dbPath" class="font-body-md text-body-md text-on-surface-variant mt-0.5" dir="ltr">
        {{ dbPath }}
      </p>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="loadSettings" />

    <!-- Core + Scheduler + Quarantine Settings -->
    <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg flex flex-col gap-space-md">
      <div class="grid grid-cols-1 md:grid-cols-3 gap-space-md">
        <div class="md:col-span-3">
          <label for="set-cidrs" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ t('Configured Subnets (comma-separated CIDRs)') }}
          </label>
          <input id="set-cidrs" v-model="defaultCidrs" :disabled="!isAdmin" type="text" dir="ltr" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none" />
        </div>

        <div>
          <label for="set-ping-count" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">{{ t('Live Ping Count') }}</label>
          <input id="set-ping-count" v-model.number="pingCount" :disabled="!isAdmin" type="number" min="1" max="20" dir="ltr" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono" />
        </div>

        <div>
          <label for="set-prune-days" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">{{ t('Prune Offline Devices After (days)') }}</label>
          <input id="set-prune-days" v-model.number="pruneDays" :disabled="!isAdmin" @change="loadPrunePreview" type="number" min="1" max="365" dir="ltr" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono" />
        </div>

        <div>
          <label for="set-wol-port" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">{{ t('Wake-on-LAN UDP Port') }}</label>
          <input id="set-wol-port" v-model.number="wolPort" :disabled="!isAdmin" type="number" min="1" max="65535" dir="ltr" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono" />
        </div>

        <div>
          <label for="set-auto-scan" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ lang === 'ar' ? 'الفحص التلقائي (دقائق، 0 = معطّل)' : 'Auto Scan Interval (min, 0=off)' }}
          </label>
          <input id="set-auto-scan" v-model.number="autoScanMinutes" :disabled="!isAdmin" type="number" min="0" max="1440" dir="ltr" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono" />
        </div>

        <div>
          <label for="set-auto-latency" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ lang === 'ar' ? 'مسح الكمون التلقائي (دقائق، 0 = معطّل)' : 'Auto Latency Sweep (min, 0=off)' }}
          </label>
          <input id="set-auto-latency" v-model.number="autoLatencyMinutes" :disabled="!isAdmin" type="number" min="0" max="1440" dir="ltr" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-data-mono" />
        </div>

        <div>
          <label for="set-language" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">Language / اللغة</label>
          <select id="set-language" v-model="uiLanguage" :disabled="!isAdmin" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-body-md text-body-md">
            <option value="ar">العربية (RTL)</option>
            <option value="en">English (LTR)</option>
          </select>
        </div>

        <div class="md:col-span-2">
          <label for="set-vendor-allowlist" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ lang === 'ar' ? 'قائمة الشركات المسموحة للعزل' : 'Quarantine Vendor Allowlist (comma-separated)' }}
          </label>
          <input id="set-vendor-allowlist" v-model="quarantineVendorAllowlist" :disabled="!isAdmin" type="text" placeholder="Apple, Dell, HP" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg text-xs" />
        </div>

        <div>
          <label for="set-snmp" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
            {{ lang === 'ar' ? 'مجتمع SNMP v2c (اختياري)' : 'SNMP v2c Community (optional)' }}
          </label>
          <input id="set-snmp" v-model="snmpCommunity" :disabled="!isAdmin" type="text" dir="ltr" placeholder="public" class="w-full bg-surface-container-low px-space-md py-space-sm rounded-lg font-data-mono text-xs" />
        </div>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label class="flex items-center gap-space-sm p-space-sm bg-surface-container-low rounded-lg cursor-pointer">
          <input v-model="notifyNewDevices" :disabled="!isAdmin" type="checkbox" class="accent-primary" />
          <span class="text-xs text-on-surface">{{ t('Flag newly discovered devices') }}</span>
        </label>
        <label class="flex items-center gap-space-sm p-space-sm bg-surface-container-low rounded-lg cursor-pointer">
          <input v-model="autoReconcile" :disabled="!isAdmin" type="checkbox" class="accent-primary" />
          <span class="text-xs text-on-surface">{{ lang === 'ar' ? 'مزامنة الجدار الناري تلقائياً' : 'Auto-reconcile firewall policies' }}</span>
        </label>
        <label class="flex items-center gap-space-sm p-space-sm bg-surface-container-low rounded-lg cursor-pointer">
          <input v-model="quarantineEnabled" :disabled="!isAdmin" type="checkbox" class="accent-primary" />
          <span class="text-xs text-on-surface">{{ lang === 'ar' ? 'تفعيل عزل الأجهزة المجهولة' : 'Enable rogue-device quarantine' }}</span>
        </label>
        <label class="flex items-center gap-space-sm p-space-sm bg-surface-container-low rounded-lg cursor-pointer">
          <input v-model="quarantineDryRun" :disabled="!isAdmin" type="checkbox" class="accent-primary" />
          <span class="text-xs text-on-surface">{{ lang === 'ar' ? 'وضع التجربة للعزل (Dry-Run بدون حظر فعلي)' : 'Quarantine Dry-Run mode (recommended)' }}</span>
        </label>
      </div>

      <div v-if="isAdmin" class="flex flex-wrap items-center justify-between gap-space-sm pt-space-sm">
        <button type="button" @click="createBackup" class="bg-surface-container hover:bg-surface-container-high text-on-surface px-space-md py-space-sm rounded-lg text-xs font-semibold cursor-pointer">
          {{ t('Backup Database (VACUUM INTO)') }}
        </button>
        <button type="button" @click="saveSettings" class="bg-primary text-on-primary hover:bg-secondary px-space-lg py-space-sm rounded-lg text-xs font-semibold shadow-sm cursor-pointer">
          {{ t('Save Configuration') }}
        </button>
      </div>
    </div>

    <!-- Admin-only: Local Users Management -->
    <div v-if="isAdmin" class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg space-y-4">
      <h2 class="text-sm font-bold text-on-surface">
        {{ lang === 'ar' ? 'المستخدمون المحليون' : 'Local Users' }}
      </h2>

      <form @submit.prevent="createUser" class="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
        <input v-model="newUser.username" required :placeholder="lang === 'ar' ? 'اسم المستخدم' : 'Username'" :aria-label="lang === 'ar' ? 'اسم المستخدم' : 'Username'" class="px-3 py-2 rounded-lg bg-surface-container-low text-xs" />
        <input v-model="newUser.password" required type="password" :placeholder="lang === 'ar' ? 'كلمة المرور (10+)' : 'Password (10+ chars)'" :aria-label="lang === 'ar' ? 'كلمة المرور' : 'Password'" class="px-3 py-2 rounded-lg bg-surface-container-low text-xs" />
        <select v-model="newUser.role" :aria-label="lang === 'ar' ? 'الدور' : 'Role'" class="px-3 py-2 rounded-lg bg-surface-container-low text-xs">
          <option value="viewer">viewer</option>
          <option value="admin">admin</option>
        </select>
        <button type="submit" class="px-4 py-2 rounded-lg bg-primary text-on-primary text-xs font-semibold">
          {{ lang === 'ar' ? 'إضافة مستخدم' : 'Add User' }}
        </button>
      </form>

      <div class="overflow-x-auto">
        <table class="w-full text-xs">
          <thead class="text-on-surface-variant border-b border-outline-variant/20">
            <tr>
              <th scope="col" class="py-2 text-start">{{ lang === 'ar' ? 'المستخدم' : 'Username' }}</th>
              <th scope="col" class="py-2 text-start">{{ lang === 'ar' ? 'الدور' : 'Role' }}</th>
              <th scope="col" class="py-2 text-start">{{ lang === 'ar' ? 'الحالة' : 'Status' }}</th>
              <th scope="col" class="py-2 text-start">{{ lang === 'ar' ? 'آخر دخول' : 'Last Login' }}</th>
              <th scope="col" class="py-2 text-end">{{ lang === 'ar' ? 'إجراءات' : 'Actions' }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-outline-variant/10">
            <tr v-for="u in usersList" :key="u.username">
              <td class="py-2 font-mono font-semibold">{{ u.username }}</td>
              <td class="py-2">{{ u.role }}</td>
              <td class="py-2">{{ u.disabled ? (lang === 'ar' ? 'معطّل' : 'Disabled') : (lang === 'ar' ? 'نشط' : 'Active') }}</td>
              <td class="py-2 font-mono text-on-surface-variant">{{ u.last_login || '-' }}</td>
              <td class="py-2 text-end space-x-2 rtl:space-x-reverse">
                <button v-if="u.username !== user?.username" type="button" @click="toggleUserRole(u)" class="px-2 py-1 rounded bg-surface-container text-xs">
                  {{ u.role === 'admin' ? 'Make Viewer' : 'Make Admin' }}
                </button>
                <button v-if="u.username !== user?.username" type="button" @click="toggleUserDisabled(u)" class="px-2 py-1 rounded bg-surface-container text-xs">
                  {{ u.disabled ? 'Enable' : 'Disable' }}
                </button>
                <button v-if="u.username !== user?.username" type="button" @click="removeUser(u)" class="px-2 py-1 rounded bg-error/15 text-error text-xs">
                  Delete
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Admin-only: Database Restore & Prune -->
    <div v-if="isAdmin" class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg space-y-3">
        <h2 class="text-sm font-bold text-on-surface">{{ lang === 'ar' ? 'استعادة نسخة احتياطية' : 'Restore Database Backup' }}</h2>
        <select v-model="selectedBackup" :aria-label="lang === 'ar' ? 'ملف النسخة الاحتياطية' : 'Backup file'" class="w-full px-3 py-2 rounded-lg bg-surface-container-low text-xs font-mono">
          <option v-if="backupsList.length === 0" value="">No backups found</option>
          <option v-for="b in backupsList" :key="b.name" :value="b.name">{{ b.name }} ({{ b.size_kb }} KB)</option>
        </select>
        <label class="flex items-center gap-2 text-xs text-on-surface-variant cursor-pointer">
          <input type="checkbox" v-model="restoreConfirm" />
          {{ lang === 'ar' ? 'أؤكد استبدال قاعدة البيانات الحالية' : 'I confirm replacing the live database' }}
        </label>
        <button type="button" @click="restoreBackup" :disabled="!selectedBackup || !restoreConfirm" class="px-4 py-2 rounded-lg bg-amber-100 text-amber-900 border border-amber-300 text-xs font-semibold disabled:opacity-40 cursor-pointer">
          {{ lang === 'ar' ? 'استعادة الآن' : 'Restore Selected' }}
        </button>
      </div>

      <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg space-y-3">
        <h2 class="text-sm font-bold text-on-surface">{{ lang === 'ar' ? 'تنظيف السجلات القديمة' : 'Maintenance Prune' }}</h2>
        <div class="flex gap-2">
          <select v-model="pruneTarget" @change="loadPrunePreview" :aria-label="lang === 'ar' ? 'هدف التنظيف' : 'Prune target'" class="flex-1 px-3 py-2 rounded-lg bg-surface-container-low text-xs">
            <option value="offline_devices">{{ lang === 'ar' ? 'الأجهزة غير المتصلة القديمة' : 'Stale Offline Devices' }}</option>
            <option value="events">{{ lang === 'ar' ? 'سجل الأحداث القديم' : 'Old Audit Events' }}</option>
          </select>
          <button type="button" @click="loadPrunePreview" class="px-3 py-2 rounded-lg bg-surface-container text-xs cursor-pointer">Preview</button>
        </div>
        <div v-if="prunePreviewCount !== null" class="text-xs font-semibold text-amber-800">
          {{ lang === 'ar' ? `عدد السجلات المطابقة للحذف: ${prunePreviewCount}` : `Records matching deletion: ${prunePreviewCount}` }}
        </div>
        <label class="flex items-center gap-2 text-xs text-on-surface-variant cursor-pointer">
          <input type="checkbox" v-model="pruneConfirm" />
          {{ lang === 'ar' ? 'تأكيد الحذف النهائي' : 'Confirm permanent deletion' }}
        </label>
        <button type="button" @click="runPrune" :disabled="!pruneConfirm" class="px-4 py-2 rounded-lg bg-error/15 text-error border border-error/30 text-xs font-semibold disabled:opacity-40">
          {{ lang === 'ar' ? 'تنفيذ التنظيف' : 'Prune Now' }}
        </button>
      </div>
    </div>
  </div>
</template>
