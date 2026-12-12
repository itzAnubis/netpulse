<script setup>
import { ref, onMounted, inject, watch } from 'vue'
import { apiGet } from '../api/client'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import InlineError from '../components/InlineError.vue'

const { t, lang } = useI18n()
const { showToast } = useToast()
const refreshTick = inject('refreshTick')
const selectedSubnet = inject('selectedSubnet', ref(''))

const targetSubnet = ref('')
const subnets = ref([])
const conflicts = ref([])
const events = ref([])
const matrix = ref([])
const healthScore = ref(100)
const summary = ref({})
const inspectedCell = ref(null)
const loadError = ref('')

async function fetchHealth(subnet = '', notify = false) {
  loadError.value = ''
  try {
    const query = subnet ? `?subnet=${encodeURIComponent(subnet)}` : ''
    const data = await apiGet(`/api/health${query}`)
    targetSubnet.value = data.target_subnet || ''
    subnets.value = data.subnets || []
    conflicts.value = data.conflicts || []
    events.value = data.events || []
    matrix.value = data.matrix || []
    healthScore.value = data.health_score ?? 100
    summary.value = data.summary || {}
    inspectedCell.value = matrix.value[0] || null
    if (notify) {
      showToast(
        lang.value === 'ar'
          ? `تم تحديث صحة الشبكة (${conflicts.value.length} تعارض)`
          : `Health refreshed (${conflicts.value.length} conflicts)`,
        conflicts.value.length ? 'error' : 'success'
      )
    }
  } catch (err) {
    loadError.value = err.message
  }
}

function cellLabel(cell) {
  const state = cell.conflict ? 'conflict' : cell.state
  const host = cell.hostname || cell.role || 'unknown host'
  const ping = cell.ping ? `, ${cell.ping}` : ''
  return `${cell.ip}, ${host}, ${state}${ping}`
}

function cellColor(cell) {
  if (cell.state === 'conflict' || cell.conflict) {
    return 'bg-error ring-2 ring-error/50 animate-pulse'
  }
  if (cell.state === 'online') return 'bg-primary'
  if (cell.state === 'offline') return 'bg-surface-variant'
  if (cell.state === 'free') return 'bg-surface-container'
  return 'bg-surface-container-low border border-outline-variant/40'
}

onMounted(() => fetchHealth(selectedSubnet?.value || ''))
watch(() => refreshTick?.value, () => fetchHealth(targetSubnet.value))
watch(
  () => selectedSubnet?.value,
  (val) => {
    if (val !== undefined) fetchHealth(val)
  }
)
</script>

<template>
  <div class="flex flex-col w-full pb-margin">
    <div class="flex flex-col md:flex-row md:items-end justify-between gap-space-md mb-space-lg">
      <div>
        <div
          class="flex items-center gap-space-xs text-primary font-label-sm text-label-sm uppercase tracking-wider mb-1"
        >
          <span class="material-symbols-outlined text-[16px]">verified_user</span>
          <span dir="ltr">{{ targetSubnet || 'LAN' }}</span>
        </div>
        <h1 class="font-headline-xl text-headline-xl text-on-surface">
          {{ t('Subnet Health & Alerts') }}
        </h1>
        <p class="font-body-md text-body-md text-on-surface-variant mt-1">
          {{ t('Real-time address allocation matrix, IP/MAC conflict checks, and audit event feed from SQLite.') }}
        </p>
      </div>

      <div class="flex items-center gap-space-sm">
        <select
          v-if="subnets.length"
          :value="targetSubnet"
          @change="fetchHealth($event.target.value, true)"
          dir="ltr"
          :aria-label="lang === 'ar' ? 'الشبكة الفرعية' : 'Subnet'"
          class="bg-surface-container-lowest px-space-md py-space-sm rounded-xl shadow-sm font-data-mono text-data-mono text-on-surface"
        >
          <option v-for="s in subnets" :key="s.subnet" :value="s.subnet">
            {{ s.subnet }} ({{ s.used }}/{{ s.total }})
          </option>
        </select>

        <button
          type="button"
          @click="fetchHealth(targetSubnet, true)"
          :aria-label="lang === 'ar' ? 'تحديث صحة الشبكة' : 'Refresh subnet health'"
          class="w-10 h-10 rounded-xl bg-surface-container-lowest text-primary flex items-center justify-center hover:bg-surface-container-high shadow-sm transition-colors cursor-pointer"
        >
          <span class="material-symbols-outlined text-[20px]" aria-hidden="true">cached</span>
        </button>
      </div>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="fetchHealth(targetSubnet)" />

    <!-- Active IP Conflicts Banner -->
    <div
      v-if="conflicts.length"
      class="mb-gutter p-space-md rounded-xl bg-error-container text-on-error-container shadow-sm space-y-1"
    >
      <div class="font-label-md text-label-md font-bold flex items-center gap-1.5">
        <span class="material-symbols-outlined text-[18px]">warning</span>
        <span>{{ t('Conflicts Detected') }} ({{ conflicts.length }})</span>
      </div>
      <div
        v-for="c in conflicts"
        :key="c.ip_address"
        class="font-data-mono-sm text-data-mono-sm"
        dir="ltr"
      >
        {{ c.ip_address }} → {{ c.conflicting_macs }} ({{ c.device_names }})
      </div>
    </div>

    <!-- Top KPI Cards -->
    <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-gutter mb-gutter">
      <div class="bg-surface-container-lowest rounded-xl p-space-lg shadow-sm">
        <span class="font-label-sm text-label-sm text-on-surface-variant uppercase tracking-wider">
          {{ t('Online / Total') }}
        </span>
        <div class="flex items-baseline gap-space-xs mt-space-xs" dir="ltr">
          <span class="font-headline-xl text-headline-xl text-on-surface">
            {{ summary.online ?? 0 }}
          </span>
          <span class="font-data-mono text-data-mono text-on-surface-variant">
            / {{ summary.total_devices ?? 0 }}
          </span>
        </div>
      </div>

      <div class="bg-surface-container-lowest rounded-xl p-space-lg shadow-sm">
        <span class="font-label-sm text-label-sm text-on-surface-variant uppercase tracking-wider">
          {{ t('IP / MAC Conflicts') }}
        </span>
        <div class="flex items-baseline gap-space-xs mt-space-xs">
          <span
            class="font-headline-xl text-headline-xl"
            :class="conflicts.length ? 'text-error' : 'text-tertiary'"
          >
            {{ conflicts.length }}
          </span>
          <span class="font-label-md text-label-md text-on-surface-variant">
            {{ conflicts.length ? t('Conflicts Detected') : t('Clear') }}
          </span>
        </div>
      </div>

      <div class="bg-surface-container-lowest rounded-xl p-space-lg shadow-sm">
        <span class="font-label-sm text-label-sm text-on-surface-variant uppercase tracking-wider">
          {{ t('New Devices (24h)') }}
        </span>
        <div class="flex items-baseline gap-space-xs mt-space-xs">
          <span class="font-headline-xl text-headline-xl text-on-surface">
            {{ summary.new_24h ?? 0 }}
          </span>
          <span class="font-label-md text-label-md text-secondary" dir="ltr">
            ({{ summary.new_7d ?? 0 }} / 7d)
          </span>
        </div>
      </div>

      <div class="bg-surface-container-lowest rounded-xl p-space-lg shadow-sm">
        <span class="font-label-sm text-label-sm text-on-surface-variant uppercase tracking-wider">
          {{ t('Subnet Health Score') }}
        </span>
        <div class="flex items-baseline gap-space-xs mt-space-xs" dir="ltr">
          <span class="font-headline-xl text-headline-xl text-tertiary">{{ healthScore }}</span>
          <span class="font-label-md text-label-md text-on-surface-variant">/ 100</span>
        </div>
      </div>
    </div>

    <!-- Main Split Grid -->
    <div class="grid grid-cols-1 lg:grid-cols-12 gap-gutter">
      <!-- Left 8 cols: IP Allocation Matrix -->
      <div class="lg:col-span-8 flex flex-col gap-gutter">
        <div class="bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col">
          <div class="flex flex-col sm:flex-row sm:items-center justify-between pb-space-md gap-space-sm">
            <div>
              <div class="flex items-center gap-space-xs">
                <span class="material-symbols-outlined text-primary text-[20px]">grid_view</span>
                <h2 class="font-headline-md text-headline-md text-on-surface">
                  {{ t('IP Allocation Matrix') }} (<span dir="ltr">{{ targetSubnet }}</span>)
                </h2>
              </div>
              <p class="font-body-sm text-body-sm text-on-surface-variant">
                {{ t('Select any IP cell to inspect its real database state.') }}
              </p>
            </div>
            <div class="flex flex-wrap items-center gap-space-md bg-surface-container-low px-space-md py-space-xs rounded-lg">
              <div class="flex items-center gap-1.5">
                <span class="w-3 h-3 rounded bg-primary"></span>
                <span class="font-label-sm text-label-sm text-on-surface-variant">{{ t('Online') }}</span>
              </div>
              <div class="flex items-center gap-1.5">
                <span class="w-3 h-3 rounded bg-surface-variant"></span>
                <span class="font-label-sm text-label-sm text-on-surface-variant">{{ t('Offline') }}</span>
              </div>
              <div class="flex items-center gap-1.5">
                <span class="w-3 h-3 rounded bg-surface-container"></span>
                <span class="font-label-sm text-label-sm text-on-surface-variant">{{ t('Free') }}</span>
              </div>
              <div class="flex items-center gap-1.5">
                <span class="w-3 h-3 rounded bg-error"></span>
                <span class="font-label-sm text-label-sm text-error font-semibold">{{ t('Conflict') }}</span>
              </div>
            </div>
          </div>

          <div
            class="grid grid-cols-[repeat(auto-fill,minmax(20px,1fr))] gap-1.5 p-space-sm bg-surface-container-low rounded-xl"
            dir="ltr"
          >
            <button
              v-for="cell in matrix"
              :key="cell.ip"
              type="button"
              class="w-full aspect-square rounded-sm transition-transform duration-150 cursor-pointer hover:scale-125 hover:z-20 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary focus-visible:z-30"
              :class="cellColor(cell)"
              :title="`${cell.ip} · ${cell.hostname} (${cell.ping})`"
              :aria-label="cellLabel(cell)"
              :aria-pressed="inspectedCell?.ip === cell.ip"
              @mouseenter="inspectedCell = cell"
              @focus="inspectedCell = cell"
              @click="inspectedCell = cell"
            ></button>
          </div>

          <div
            v-if="inspectedCell"
            class="mt-space-md p-space-md rounded-xl flex items-center justify-between"
            :class="inspectedCell.conflict ? 'bg-error-container text-on-error-container' : 'bg-surface-container-low'"
          >
            <div class="flex flex-col">
              <div class="flex items-center gap-space-xs">
                <span class="font-data-mono text-data-mono font-semibold" dir="ltr">
                  {{ inspectedCell.ip }}
                </span>
                <span
                  class="px-2 py-0.5 rounded-full font-data-mono-sm text-data-mono-sm"
                  :class="inspectedCell.conflict ? 'bg-error text-on-error' : 'bg-surface-container text-primary'"
                >
                  {{ inspectedCell.role }}
                </span>
              </div>
              <span class="font-body-sm text-body-sm">
                {{ inspectedCell.hostname }} · {{ inspectedCell.vendor }}
              </span>
            </div>
            <div class="text-end" dir="ltr">
              <span class="font-data-mono-sm text-data-mono-sm block">
                {{ inspectedCell.mac }}
              </span>
              <span
                class="font-data-mono text-data-mono font-semibold"
                :class="inspectedCell.conflict ? 'text-error' : 'text-tertiary'"
              >
                {{ inspectedCell.ping }}
              </span>
            </div>
          </div>
        </div>
      </div>

      <!-- Right 4 cols: Audit Event Feed -->
      <div class="lg:col-span-4 flex flex-col gap-gutter">
        <div class="bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col flex-1">
          <div class="flex items-center justify-between pb-space-md">
            <div class="flex items-center gap-space-xs">
              <span class="material-symbols-outlined text-primary text-[20px]">
                notifications_active
              </span>
              <h3 class="font-headline-md text-headline-md text-on-surface">
                {{ t('Audit Event Feed') }}
              </h3>
            </div>
            <span class="font-label-sm text-label-sm text-on-surface-variant uppercase">
              {{ events.length }}
            </span>
          </div>

          <div class="flex flex-col gap-space-sm max-h-[520px] overflow-y-auto">
            <div v-if="!events.length" class="p-space-md text-center font-body-sm text-body-sm text-on-surface-variant">
              {{ lang === 'ar' ? 'لا توجد أحداث مسجلة بعد' : 'No audit events yet.' }}
            </div>
            <div
              v-for="(ev, idx) in events"
              :key="ev.id || idx"
              class="p-space-md rounded-xl bg-surface-container-low flex flex-col gap-1"
            >
              <div class="flex items-center justify-between">
                <span class="font-label-sm text-label-sm text-primary uppercase">
                  {{ ev.category || ev.level }}
                </span>
                <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant" dir="ltr">
                  {{ ev.ts }}
                </span>
              </div>
              <p class="font-body-sm text-body-sm text-on-surface">
                {{ ev.message }}
              </p>
              <span v-if="ev.mac_address" class="font-data-mono-sm text-data-mono-sm text-outline" dir="ltr">
                {{ ev.mac_address }}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
