<script setup>
import { ref, computed, onMounted, inject, watch } from 'vue'
import { useRoute } from 'vue-router'
import { apiGet, apiPost } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import InlineError from '../components/InlineError.vue'

const route = useRoute()
const { isAdmin } = useAuth()
const { t, lang } = useI18n()
const { showToast } = useToast()
const refreshTick = inject('refreshTick')

const devices = ref([])
const loadError = ref('')
const selectedIp = ref('')
const customIp = ref('')
const selectedProfile = ref('admin')
const portFilter = ref('')
const isProbing = ref(false)
const portResults = ref([])
const portBaseline = ref(null)
const localServices = ref([])

const profiles = [
  { key: 'admin', label: 'Common Admin (21,22,23,53,80,443,445,3389,8080,8443,9100)', ports: null },
  { key: 'web', label: 'Web Stack (80, 443, 8000, 8080, 8443, 8501)', ports: [80, 443, 8000, 8080, 8443, 8501] },
  { key: 'db', label: 'Databases (3306, 5432, 6379, 27017)', ports: [3306, 5432, 6379, 27017] },
  { key: 'files', label: 'Storage & Shares (21, 139, 445, 2049)', ports: [21, 139, 445, 2049] },
]

const targetIp = computed(() => customIp.value.trim() || selectedIp.value)

const selectedDevice = computed(() =>
  devices.value.find((d) => d.ip_address === targetIp.value) || null
)

const filteredPorts = computed(() => {
  const q = portFilter.value.trim().toLowerCase()
  if (!q) return portResults.value
  return portResults.value.filter(
    (p) =>
      String(p.port).includes(q) ||
      p.service.toLowerCase().includes(q) ||
      p.state.toLowerCase().includes(q)
  )
})

const openCount = computed(() => portResults.value.filter((p) => p.state === 'OPEN').length)

async function loadInitial() {
  loadError.value = ''
  try {
    const [devRes, sessRes] = await Promise.all([
      apiGet('/api/devices'),
      apiGet('/api/sessions').catch(() => ({ listeners: [] })),
    ])
    devices.value = (devRes.devices || []).filter((d) => d.ip_address)
    if (!selectedIp.value && devices.value.length) {
      const online = devices.value.find((d) => d.status === 'Online')
      selectedIp.value = (online || devices.value[0]).ip_address
    }
    localServices.value = sessRes.listeners || []
  } catch (err) {
    loadError.value = err.message
  }
}

async function runProbe() {
  if (!targetIp.value || isProbing.value) return
  isProbing.value = true
  showToast(
    lang.value === 'ar'
      ? `جاري فحص المنافذ على ${targetIp.value}...`
      : `Probing ports on ${targetIp.value}...`,
    'info',
    2500
  )
  try {
    const prof = profiles.find((p) => p.key === selectedProfile.value) || profiles[0]
    const res = await apiPost('/api/ports/scan', {
      ip: targetIp.value,
      ports: prof.ports,
    })
    portResults.value = res.results || []
    portBaseline.value = res.baseline || null
    const open = portResults.value.filter((p) => p.state === 'OPEN').length
    showToast(
      lang.value === 'ar'
        ? `اكتمل فحص ${targetIp.value}: ${open} منفذ مفتوح من أصل ${portResults.value.length}`
        : `Probe complete on ${targetIp.value}: ${open}/${portResults.value.length} open`,
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    isProbing.value = false
  }
}

onMounted(() => {
  if (typeof route.query.ip === 'string' && route.query.ip.trim()) {
    customIp.value = route.query.ip.trim()
  }
  loadInitial()
})
watch(() => route.query.ip, (ip) => {
  if (typeof ip === 'string' && ip.trim()) {
    customIp.value = ip.trim()
  }
})
watch(() => refreshTick?.value, loadInitial)
</script>

<template>
  <div class="flex flex-col w-full pb-margin">
    <div class="flex flex-col md:flex-row md:items-center justify-between gap-space-md py-space-lg">
      <div>
        <h1 class="font-headline-xl text-headline-xl text-on-surface font-semibold tracking-tight">
          {{ t('Port Audit & Service Discovery') }}
        </h1>
        <p class="font-body-md text-body-md text-on-surface-variant mt-0.5">
          {{ t('Real TCP socket probing against discovered LAN hosts plus live local Windows TCP listeners.') }}
        </p>
      </div>

      <button
        v-if="isAdmin"
        type="button"
        @click="runProbe"
        :disabled="isProbing || !targetIp"
        class="flex items-center gap-space-xs bg-primary text-on-primary hover:bg-secondary disabled:opacity-60 px-space-lg py-space-sm rounded-lg font-label-md text-label-md shadow-sm transition-colors cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]" :class="{ 'animate-spin': isProbing }" aria-hidden="true">
          {{ isProbing ? 'refresh' : 'security_update_good' }}
        </span>
        <span>{{ isProbing ? t('Probing Sockets...') : t('Initiate Port Probe') }}</span>
      </button>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="loadInitial" />

    <div class="grid grid-cols-12 gap-gutter mb-gutter">
      <div class="col-span-12 lg:col-span-5 bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col justify-between">
        <div>
          <div class="flex items-center justify-between mb-space-md">
            <span class="font-headline-md text-headline-md text-on-surface">{{ t('Target Host') }}</span>
            <span class="font-data-mono-sm text-data-mono-sm text-tertiary bg-surface-container-low px-space-sm py-space-xs rounded-full">
              {{ selectedDevice ? selectedDevice.status : 'Custom IP' }}
            </span>
          </div>

          <div class="space-y-space-sm mb-space-md">
            <div>
              <label for="port-scan-host" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
                {{ t('Select Discovered Host') }}
              </label>
              <select
                id="port-scan-host"
                v-model="selectedIp"
                @change="customIp = ''"
                dir="ltr"
                class="w-full bg-surface-container-low rounded-lg px-space-md py-space-sm font-data-mono text-data-mono text-on-surface focus:outline-none cursor-pointer"
              >
                <option value="" disabled>-- Choose --</option>
                <option v-for="d in devices" :key="d.mac_address" :value="d.ip_address">
                  {{ d.ip_address }} — {{ d.custom_name || d.hostname || d.vendor }} ({{ d.status }})
                </option>
              </select>
            </div>

            <div>
              <label for="port-scan-custom-ip" class="block font-label-sm text-label-sm text-on-surface-variant uppercase mb-1">
                {{ t('Or Enter Custom IP') }}
              </label>
              <input
                id="port-scan-custom-ip"
                v-model="customIp"
                type="text"
                dir="ltr"
                placeholder="192.168.1.1"
                class="w-full bg-surface-container-low rounded-lg px-space-md py-space-sm font-data-mono text-data-mono text-on-surface focus:outline-none"
              />
            </div>
          </div>
        </div>
      </div>

      <div class="col-span-12 lg:col-span-7 bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col justify-between">
        <div>
          <div class="font-headline-md text-headline-md text-on-surface mb-space-md">
            {{ t('Port Scan Profiles') }}
          </div>
          <div class="flex flex-wrap gap-space-xs mb-space-lg" dir="ltr">
            <button
              v-for="prof in profiles"
              :key="prof.key"
              type="button"
              @click="selectedProfile = prof.key"
              class="px-space-md py-space-xs rounded-lg font-label-md text-label-md transition-colors cursor-pointer"
              :aria-pressed="selectedProfile === prof.key"
              :class="
                selectedProfile === prof.key
                  ? 'bg-primary text-on-primary shadow-sm'
                  : 'bg-surface-container-low text-on-surface-variant hover:bg-surface-container hover:text-on-surface'
              "
            >
              {{ prof.label }}
            </button>
          </div>
        </div>

        <div class="flex items-center justify-between pt-space-sm border-t border-outline-variant/20" dir="ltr">
          <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
            {{ t('TARGET:') }} {{ targetIp || '--' }}
          </span>
          <span class="font-label-sm text-label-sm text-on-primary-fixed-variant bg-primary-fixed px-space-sm py-0.5 rounded">
            {{ portResults.length ? `${openCount} Open / ${portResults.length} Probed` : 'Ready' }}
          </span>
        </div>
      </div>
    </div>

    <div class="grid grid-cols-12 gap-gutter">
      <div class="col-span-12 xl:col-span-7 bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-space-sm mb-space-md">
          <h2 class="font-headline-md text-headline-md text-on-surface font-semibold">
            {{ t('Port Probe Results') }}
          </h2>
          <input
            v-model="portFilter"
            type="text"
            placeholder="Filter..."
            :aria-label="lang === 'ar' ? 'تصفية المنافذ' : 'Filter ports'"
            class="bg-surface-container-low text-on-surface placeholder:text-outline text-body-sm px-space-md py-space-xs rounded-lg focus:outline-none w-48"
          />
        </div>

        <div
          v-if="portBaseline && portBaseline.audits_count >= 2"
          class="mb-3 p-3 rounded-lg bg-surface-container-low border border-outline-variant/20 text-xs flex flex-wrap gap-4"
        >
          <span>
            <strong>{{ lang === 'ar' ? 'خط الأساس:' : 'Baseline:' }}</strong>
            {{ portBaseline.baseline_ports.join(', ') || 'None' }}
          </span>
          <span v-if="portBaseline.newly_open.length" class="text-error font-semibold">
            {{ lang === 'ar' ? 'مفتوحة حديثاً:' : 'Newly Open:' }} {{ portBaseline.newly_open.join(', ') }}
          </span>
          <span v-if="portBaseline.now_closed.length" class="text-amber-800">
            {{ lang === 'ar' ? 'مغلقة الآن:' : 'Now Closed:' }} {{ portBaseline.now_closed.join(', ') }}
          </span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-start border-collapse" dir="ltr">
            <thead>
              <tr class="bg-surface-container-low text-on-surface-variant font-label-sm text-label-sm uppercase">
                <th scope="col" class="py-space-sm px-space-md rounded-s-lg">{{ t('Port / Proto') }}</th>
                <th scope="col" class="py-space-sm px-space-md">{{ t('State') }}</th>
                <th scope="col" class="py-space-sm px-space-md rounded-e-lg">{{ t('Service') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-surface-container-low">
              <tr v-if="!portResults.length">
                <td colspan="3" class="py-space-lg px-space-md text-center text-on-surface-variant font-body-md">
                  {{ lang === 'ar' ? 'لم يتم فحص أي منفذ بعد. اختر جهازاً وشغّل الفحص.' : 'No ports probed yet. Pick a host and start a probe.' }}
                </td>
              </tr>
              <tr v-for="row in filteredPorts" :key="row.port" class="hover:bg-surface-container-low/60">
                <td class="py-space-sm px-space-md font-data-mono text-data-mono font-bold text-on-surface">
                  {{ row.port }} / {{ row.proto }}
                </td>
                <td class="py-space-sm px-space-md">
                  <span
                    class="inline-flex items-center gap-1.5 px-space-sm py-0.5 rounded-full font-label-sm text-label-sm bg-surface-container"
                    :class="row.state === 'OPEN' ? 'text-tertiary font-semibold' : 'text-outline'"
                  >
                    <span class="w-1.5 h-1.5 rounded-full" :class="row.state === 'OPEN' ? 'bg-tertiary' : 'bg-outline'"></span>
                    {{ row.state }}
                  </span>
                </td>
                <td class="py-space-sm px-space-md font-body-md text-body-md text-on-surface">
                  {{ row.service }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="col-span-12 xl:col-span-5 bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col">
        <div class="flex items-center justify-between mb-space-md">
          <h2 class="font-headline-md text-headline-md text-on-surface font-semibold">
            {{ t('Local Host Listeners') }}
          </h2>
          <span class="font-data-mono-sm text-data-mono-sm text-primary">{{ localServices.length }}</span>
        </div>

        <div class="space-y-space-xs max-h-96 overflow-y-auto" dir="ltr">
          <div
            v-for="svc in localServices"
            :key="`${svc.local_address}-${svc.local_port}`"
            class="flex items-center justify-between p-space-sm rounded-lg bg-surface-container-low"
          >
            <div>
              <div class="font-data-mono text-data-mono text-on-surface font-semibold">
                :{{ svc.local_port }} · {{ svc.service }}
              </div>
              <div class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
                {{ svc.process }} (PID {{ svc.pid }}) · {{ svc.exposure }}
              </div>
            </div>
            <span class="font-data-mono-sm text-data-mono-sm px-2 py-0.5 rounded bg-surface-container text-primary">
              {{ svc.client_count }} clients
            </span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
