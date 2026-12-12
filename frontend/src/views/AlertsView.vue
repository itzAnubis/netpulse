<script setup>
import { ref, onMounted } from 'vue'
import { apiGet, apiPost } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import InlineError from '../components/InlineError.vue'

const { isAdmin } = useAuth()
const { lang } = useI18n()
const { showToast } = useToast()

const alertsList = ref([])
const unreadCount = ref(0)
const includeAck = ref(false)
const loading = ref(true)
const loadError = ref('')

async function loadAlerts() {
  loading.value = true
  loadError.value = ''
  try {
    const res = await apiGet(`/api/alerts?include_acknowledged=${includeAck.value}`)
    alertsList.value = res.alerts || []
    unreadCount.value = res.unread_count || 0
  } catch (err) {
    loadError.value = err.message
  } finally {
    loading.value = false
  }
}

async function ackAlert(id) {
  try {
    await apiPost(`/api/alerts/${id}/ack`, {})
    await loadAlerts()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function snoozeAlert(id, minutes) {
  try {
    await apiPost(`/api/alerts/${id}/snooze`, { minutes })
    showToast(lang.value === 'ar' ? 'تم تأجيل التنبيه' : 'Alert snoozed', 'info')
    await loadAlerts()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function ackAll() {
  try {
    await apiPost('/api/alerts/ack-all', {})
    await loadAlerts()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

function sevClass(sev) {
  if (sev === 'critical') return 'bg-error/15 text-error border-error/30'
  if (sev === 'warning') return 'bg-warning-container text-on-warning-container border-warning/30'
  return 'bg-primary/15 text-primary border-primary/30'
}

onMounted(loadAlerts)
</script>

<template>
  <div class="py-6 space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-bold text-on-surface">
          {{ lang === 'ar' ? 'مركز التنبيهات' : 'Alerts Center' }}
        </h1>
        <p aria-live="polite" class="text-xs text-on-surface-variant mt-1">
          {{ lang === 'ar' ? `تنبيهات غير مقروءة: ${unreadCount}` : `Unread alerts: ${unreadCount}` }}
        </p>
      </div>
      <div class="flex items-center gap-3">
        <label class="flex items-center gap-2 text-xs text-on-surface-variant cursor-pointer">
          <input type="checkbox" v-model="includeAck" @change="loadAlerts" />
          {{ lang === 'ar' ? 'عرض المؤكدة' : 'Show acknowledged' }}
        </label>
        <button
          v-if="isAdmin && unreadCount > 0"
          type="button"
          @click="ackAll"
          class="px-3 py-2 rounded-lg bg-primary text-on-primary text-xs font-semibold"
        >
          {{ lang === 'ar' ? 'تأكيد الكل' : 'Acknowledge All' }}
        </button>
      </div>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="loadAlerts" />

    <div class="space-y-3">
      <div v-if="loading" class="p-8 text-center bg-surface-container-low rounded-xl border border-outline-variant/20 text-sm text-on-surface-variant">
        {{ lang === 'ar' ? 'جاري التحميل...' : 'Loading alerts…' }}
      </div>
      <div v-else-if="alertsList.length === 0" class="p-8 text-center bg-surface-container-low rounded-xl border border-outline-variant/20 text-sm text-on-surface-variant">
        {{ lang === 'ar' ? 'لا توجد تنبيهات حالياً' : 'No alerts to display.' }}
      </div>

      <div
        v-for="a in alertsList"
        :key="a.id"
        class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20 flex flex-wrap items-center justify-between gap-4"
        :class="a.acknowledged ? 'opacity-60' : ''"
      >
        <div class="space-y-1">
          <div class="flex items-center gap-2">
            <span class="px-2 py-0.5 rounded border text-xs uppercase font-semibold" :class="sevClass(a.severity)">
              {{ a.severity }}
            </span>
            <span class="text-sm font-semibold text-on-surface">{{ a.title }}</span>
          </div>
          <p class="text-xs text-on-surface-variant">{{ a.message }}</p>
          <div class="text-xs text-on-surface-variant font-mono flex flex-wrap gap-4">
            <span>{{ a.last_seen }}</span>
            <button
              v-if="a.mac_address"
              type="button"
              @click="$router.push({ path: '/', query: { mac: a.mac_address } })"
              class="text-primary hover:underline cursor-pointer"
            >
              MAC: {{ a.mac_address }}
            </button>
            <button
              v-if="a.ip_address"
              type="button"
              @click="$router.push({ path: '/ports', query: { ip: a.ip_address } })"
              class="text-primary hover:underline cursor-pointer"
            >
              IP: {{ a.ip_address }}
            </button>
          </div>
        </div>

        <div v-if="isAdmin && !a.acknowledged" class="flex items-center gap-2">
          <button type="button" @click="snoozeAlert(a.id, 60)" class="px-2.5 py-1.5 rounded-lg bg-surface-container border border-outline-variant/30 text-xs">
            {{ lang === 'ar' ? 'تأجيل 1س' : 'Snooze 1h' }}
          </button>
          <button type="button" @click="ackAlert(a.id)" class="px-3 py-1.5 rounded-lg bg-primary/15 text-primary border border-primary/30 text-xs font-semibold">
            {{ lang === 'ar' ? 'تأكيد' : 'Acknowledge' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
