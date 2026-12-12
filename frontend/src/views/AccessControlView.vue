<script setup>
import { ref, onMounted } from 'vue'
import { apiGet, apiPost, apiDelete } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import { confirmAction } from '../composables/useConfirm'
import InlineError from '../components/InlineError.vue'

const { isAdmin } = useAuth()
const { lang } = useI18n()
const { showToast } = useToast()

const policies = ref([])
const summary = ref({})
const isWindowsAdmin = ref(false)
const drift = ref({})
const loading = ref(true)
const loadError = ref('')
const reconciling = ref(false)

const newPolicy = ref({
  ip_address: '',
  mac_address: '',
  port: '',
  note: '',
  apply_now: true,
})

async function loadData() {
  loading.value = true
  loadError.value = ''
  try {
    const [polRes, fwRes] = await Promise.all([
      apiGet('/api/policies'),
      apiGet('/api/firewall/rules'),
    ])
    policies.value = polRes.policies || []
    summary.value = polRes.summary || {}
    isWindowsAdmin.value = Boolean(fwRes.is_windows_admin)
    drift.value = fwRes.drift || {}
  } catch (err) {
    loadError.value = err.message
  } finally {
    loading.value = false
  }
}

async function createPolicy() {
  if (!newPolicy.value.ip_address.trim()) return
  try {
    const payload = {
      ip_address: newPolicy.value.ip_address.trim(),
      mac_address: newPolicy.value.mac_address.trim(),
      port: newPolicy.value.port ? Number(newPolicy.value.port) : null,
      note: newPolicy.value.note.trim(),
      apply_now: newPolicy.value.apply_now,
    }
    const res = await apiPost('/api/policies', payload)
    showToast(
      res.applied
        ? (lang.value === 'ar' ? 'تم إنشاء القاعدة وتطبيقها في الجدار الناري' : 'Policy created and applied to firewall')
        : (lang.value === 'ar' ? 'تم حفظ القاعدة في قاعدة البيانات' : 'Policy saved to database'),
      'success'
    )
    newPolicy.value = { ip_address: '', mac_address: '', port: '', note: '', apply_now: true }
    await loadData()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function togglePolicy(p) {
  try {
    await apiPost(`/api/policies/${p.id}/toggle`, { enabled: !p.enabled })
    await loadData()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function removePolicy(p) {
  const msg = lang.value === 'ar'
    ? `هل تريد حذف قاعدة الجدار الناري للجهاز ${p.ip_address || p.mac_address}؟`
    : `Delete firewall policy for ${p.ip_address || p.mac_address}?`
  if (!(await confirmAction({ message: msg, danger: true }))) return
  try {
    await apiDelete(`/api/policies/${p.id}`)
    showToast(lang.value === 'ar' ? 'تم حذف القاعدة' : 'Policy deleted', 'info')
    await loadData()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function reconcile() {
  reconciling.value = true
  try {
    const res = await apiPost('/api/policies/reconcile', {})
    showToast(
      lang.value === 'ar'
        ? `تمت المزامنة: ${res.applied} مطبّقة، ${res.removed_orphans} يتيمة أُزيلت`
        : `Reconciled: ${res.applied} applied, ${res.removed_orphans} orphans removed`,
      'success'
    )
    await loadData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    reconciling.value = false
  }
}

function driftBadge(id) {
  const s = drift.value[id] || drift.value[String(id)] || 'unknown'
  if (s === 'applied') return { label: lang.value === 'ar' ? 'مطبّق' : 'Applied', cls: 'bg-success-container text-on-success-container border-success/30' }
  if (s === 'missing') return { label: lang.value === 'ar' ? 'مفقود' : 'Missing', cls: 'bg-warning-container text-on-warning-container border-warning/30' }
  if (s === 'orphaned') return { label: lang.value === 'ar' ? 'يتيم' : 'Orphaned', cls: 'bg-error/15 text-error border-error/30' }
  if (s === 'off') return { label: lang.value === 'ar' ? 'معطّل' : 'Disabled', cls: 'bg-surface-container-highest text-on-surface-variant border-outline-variant/30' }
  return { label: lang.value === 'ar' ? 'غير معروف' : 'Unknown', cls: 'bg-surface-container-highest text-on-surface-variant border-outline-variant/30' }
}

onMounted(loadData)
</script>

<template>
  <div class="py-6 space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-bold text-on-surface">
          {{ lang === 'ar' ? 'التحكم بالوصول (جدار حماية ويندوز)' : 'Access Control (Windows Firewall)' }}
        </h1>
        <p class="text-xs text-on-surface-variant mt-1">
          {{
            isWindowsAdmin
              ? (lang === 'ar' ? 'الخادم يعمل بصلاحيات المسؤول — تطبيق القواعد متاح' : 'Server running elevated — live firewall control enabled')
              : (lang === 'ar' ? 'الخادم لا يعمل بصلاحيات المسؤول — وضع القراءة فقط لقواعد ويندوز' : 'Server not elevated — read-only mode for live firewall rules')
          }}
        </p>
      </div>

      <div class="flex items-center gap-2">
        <button
          @click="loadData"
          class="px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs font-medium hover:bg-surface-container-high"
        >
          {{ lang === 'ar' ? 'تحديث الحالة' : 'Refresh Drift' }}
        </button>
        <button
          v-if="isAdmin"
          @click="reconcile"
          :disabled="reconciling || !isWindowsAdmin"
          class="px-4 py-2 rounded-lg bg-primary text-on-primary text-xs font-semibold disabled:opacity-50"
        >
          {{ reconciling ? '...' : (lang === 'ar' ? 'مزامنة القواعد' : 'Reconcile Rules') }}
        </button>
      </div>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="loadData" />

    <!-- Add policy form (Admin only) -->
    <div v-if="isAdmin" class="bg-surface-container-low border border-outline-variant/20 rounded-xl p-4">
      <h3 class="text-sm font-semibold mb-3">
        {{ lang === 'ar' ? 'إضافة قاعدة حظر جديدة' : 'Add Block Policy' }}
      </h3>
      <form @submit.prevent="createPolicy" class="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
        <div>
          <label for="ac-ip" class="block text-xs text-on-surface-variant mb-1">IP</label>
          <input id="ac-ip" v-model="newPolicy.ip_address" required placeholder="192.168.1.50" class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs" />
        </div>
        <div>
          <label for="ac-mac" class="block text-xs text-on-surface-variant mb-1">MAC ({{ lang === 'ar' ? 'اختياري' : 'Optional' }})</label>
          <input id="ac-mac" v-model="newPolicy.mac_address" placeholder="aa-bb-cc-dd-ee-ff" class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs" />
        </div>
        <div>
          <label for="ac-port" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'المنفذ (فارغ = الكل)' : 'Port (blank = All)' }}</label>
          <input id="ac-port" v-model="newPolicy.port" type="number" min="1" max="65535" placeholder="3389" class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs" />
        </div>
        <div>
          <label for="ac-note" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'ملاحظة' : 'Note' }}</label>
          <input id="ac-note" v-model="newPolicy.note" placeholder="Reason..." class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs" />
        </div>
        <button type="submit" class="px-4 py-2 rounded-lg bg-error text-on-error text-xs font-semibold">
          {{ lang === 'ar' ? 'حظر العنوان' : 'Block IP' }}
        </button>
      </form>
    </div>

    <!-- Policies table -->
    <div class="bg-surface-container-low border border-outline-variant/20 rounded-xl overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-start">
          <thead class="bg-surface-container text-on-surface-variant">
            <tr>
              <th scope="col" class="p-3 text-start">ID</th>
              <th scope="col" class="p-3 text-start">IP</th>
              <th scope="col" class="p-3 text-start">MAC</th>
              <th scope="col" class="p-3 text-start">{{ lang === 'ar' ? 'المنفذ' : 'Port' }}</th>
              <th scope="col" class="p-3 text-start">{{ lang === 'ar' ? 'الحالة' : 'Drift State' }}</th>
              <th scope="col" class="p-3 text-start">{{ lang === 'ar' ? 'ملاحظة' : 'Note' }}</th>
              <th v-if="isAdmin" scope="col" class="p-3 text-end">{{ lang === 'ar' ? 'إجراءات' : 'Actions' }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-outline-variant/15">
            <tr v-if="loading">
              <td :colspan="isAdmin ? 7 : 6" class="p-6 text-center text-on-surface-variant">…</td>
            </tr>
            <tr v-else-if="policies.length === 0">
              <td :colspan="isAdmin ? 7 : 6" class="p-6 text-center text-on-surface-variant">
                {{ lang === 'ar' ? 'لا توجد قواعد حظر مسجلة' : 'No access policies defined.' }}
              </td>
            </tr>
            <tr v-for="p in policies" :key="p.id" class="hover:bg-surface-container/50">
              <td class="p-3 font-mono">#{{ p.id }}</td>
              <td class="p-3 font-mono font-semibold">{{ p.ip_address }}</td>
              <td class="p-3 font-mono text-on-surface-variant">{{ p.mac_address || '-' }}</td>
              <td class="p-3 font-mono">{{ p.port ? `TCP/${p.port}` : (lang === 'ar' ? 'الكل' : 'All') }}</td>
              <td class="p-3">
                <span class="px-2 py-0.5 rounded border text-xs" :class="driftBadge(p.id).cls">
                  {{ driftBadge(p.id).label }}
                </span>
                <div v-if="p.last_error" class="text-xs text-error mt-1">{{ p.last_error }}</div>
              </td>
              <td class="p-3 text-on-surface-variant">{{ p.note || '-' }}</td>
              <td v-if="isAdmin" class="p-3 text-end space-x-2 rtl:space-x-reverse">
                <button type="button" @click="togglePolicy(p)" class="px-2.5 py-1 rounded bg-surface-container border border-outline-variant/30 hover:bg-surface-container-high">
                  {{ p.enabled ? (lang === 'ar' ? 'تعطيل' : 'Disable') : (lang === 'ar' ? 'تفعيل' : 'Enable') }}
                </button>
                <button type="button" @click="removePolicy(p)" class="px-2.5 py-1 rounded bg-error/15 text-error border border-error/30 hover:bg-error/25">
                  {{ lang === 'ar' ? 'حذف' : 'Delete' }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
