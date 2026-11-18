<script setup>
import { ref, computed, onMounted } from 'vue'
import { apiGet } from '../api/client'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'

const { lang } = useI18n()
const { showToast } = useToast()

const data = ref({
  timeline: [],
  daily_new: [],
  ip_churn: [],
  flapping: [],
  total_devices: 0,
  confirmed_devices: 0,
})

async function loadAnalytics() {
  try {
    data.value = await apiGet('/api/analytics')
  } catch (err) {
    showToast(err.message, 'error')
  }
}

const confirmPct = computed(() => {
  if (!data.value.total_devices) return 0
  return Math.round((data.value.confirmed_devices / data.value.total_devices) * 100)
})

const chartPoints = computed(() => {
  const tl = data.value.timeline || []
  if (tl.length === 0) return ''
  const maxVal = Math.max(1, ...tl.map((p) => p.online + p.offline))
  return tl
    .map((p, idx) => {
      const x = tl.length === 1 ? 300 : (idx / (tl.length - 1)) * 600
      const y = 140 - (p.online / maxVal) * 120
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
})

onMounted(loadAnalytics)
</script>

<template>
  <div class="py-6 space-y-6">
    <div class="flex items-center justify-between">
      <h2 class="text-xl font-bold text-on-surface">
        {{ lang === 'ar' ? 'تحليلات الاستقرار وتغير العناوين' : 'Uptime & Churn Analytics' }}
      </h2>
      <button @click="loadAnalytics" class="px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs">
        {{ lang === 'ar' ? 'تحديث' : 'Refresh' }}
      </button>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <div class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'نسبة تأكيد الأجهزة' : 'Device Confirmation Rate' }}</div>
        <div class="text-2xl font-bold text-primary mt-1">{{ confirmPct }}%</div>
        <div class="text-xs text-on-surface-variant mt-1">{{ data.confirmed_devices }} / {{ data.total_devices }}</div>
      </div>
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <div class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'أجهزة متذبذبة (24 ساعة)' : 'Flapping Devices (24h)' }}</div>
        <div class="text-2xl font-bold text-amber-400 mt-1">{{ data.flapping.length }}</div>
      </div>
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <div class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'أجهزة بتغير IP متكرر' : 'Multi-IP Churn MACs' }}</div>
        <div class="text-2xl font-bold text-on-surface mt-1">{{ data.ip_churn.length }}</div>
      </div>
    </div>

    <!-- Fleet Heartbeat SVG Timeline -->
    <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
      <h3 class="text-sm font-semibold mb-3">
        {{ lang === 'ar' ? 'الخط الزمني للأجهزة المتصلة' : 'Fleet Online Heartbeat Timeline' }}
      </h3>
      <div v-if="data.timeline.length === 0" class="text-xs text-on-surface-variant py-6 text-center">
        {{ lang === 'ar' ? 'لا توجد لقطات كافية بعد' : 'Not enough scan snapshots yet.' }}
      </div>
      <svg v-else viewBox="0 0 600 150" class="w-full h-40 overflow-visible">
        <polyline
          fill="none"
          stroke="currentColor"
          class="text-primary"
          stroke-width="2.5"
          :points="chartPoints"
        />
      </svg>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <h3 class="text-sm font-semibold mb-3">{{ lang === 'ar' ? 'تغير عناوين IP لكل MAC' : 'IP Churn per MAC' }}</h3>
        <div v-if="data.ip_churn.length === 0" class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'لا يوجد' : 'None' }}</div>
        <table v-else class="w-full text-xs">
          <thead class="text-on-surface-variant">
            <tr><th class="text-start py-1">Device</th><th class="text-start py-1">IPs</th></tr>
          </thead>
          <tbody>
            <tr v-for="c in data.ip_churn" :key="c.mac_address" class="border-t border-outline-variant/15">
              <td class="py-1.5 font-medium">{{ c.name }}</td>
              <td class="py-1.5 font-mono text-on-surface-variant">{{ c.ips }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <h3 class="text-sm font-semibold mb-3">{{ lang === 'ar' ? 'كاشف التذبذب (≥3 انقطاعات/يوم)' : 'Flapping Detector (≥3 drops/day)' }}</h3>
        <div v-if="data.flapping.length === 0" class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'لا توجد أجهزة متذبذبة' : 'No flapping devices' }}</div>
        <table v-else class="w-full text-xs">
          <thead class="text-on-surface-variant">
            <tr><th class="text-start py-1">MAC</th><th class="text-start py-1">Drops</th></tr>
          </thead>
          <tbody>
            <tr v-for="f in data.flapping" :key="f.mac_address" class="border-t border-outline-variant/15">
              <td class="py-1.5 font-mono">{{ f.mac_address }}</td>
              <td class="py-1.5 font-bold text-amber-400">{{ f.offline_transitions }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
