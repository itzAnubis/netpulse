<script setup>
import { ref, computed, onMounted } from 'vue'
import { apiGet } from '../api/client'
import { useI18n } from '../composables/useI18n'
import InlineError from '../components/InlineError.vue'

const { lang } = useI18n()

const data = ref({
  timeline: [],
  daily_new: [],
  ip_churn: [],
  flapping: [],
  total_devices: 0,
  confirmed_devices: 0,
})

const loadError = ref('')

async function loadAnalytics() {
  loadError.value = ''
  try {
    data.value = await apiGet('/api/analytics')
  } catch (err) {
    loadError.value = err.message
  }
}

const confirmPct = computed(() => {
  if (!data.value.total_devices) return 0
  return Math.round((data.value.confirmed_devices / data.value.total_devices) * 100)
})

const hoveredPoint = ref(null)

const chartNodes = computed(() => {
  const tl = data.value.timeline || []
  if (tl.length === 0) return []
  const maxVal = Math.max(1, ...tl.map((p) => (p.online || 0) + (p.offline || 0)))
  return tl.map((p, idx) => {
    const x = tl.length === 1 ? 300 : 20 + (idx / (tl.length - 1)) * 560
    const y = 135 - ((p.online || 0) / maxVal) * 115
    return { ...p, x: Number(x.toFixed(1)), y: Number(y.toFixed(1)), maxVal }
  })
})

const chartPoints = computed(() => chartNodes.value.map((p) => `${p.x},${p.y}`).join(' '))

const maxDailyNew = computed(() => Math.max(1, ...(data.value.daily_new || []).map((d) => d.count || 0)))

onMounted(loadAnalytics)
</script>

<template>
  <div class="py-6 space-y-6">
    <div class="flex items-center justify-between">
      <h1 class="text-xl font-bold text-on-surface">
        {{ lang === 'ar' ? 'تحليلات الاستقرار وتغير العناوين' : 'Uptime & Churn Analytics' }}
      </h1>
      <button type="button" @click="loadAnalytics" class="px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-xs">
        {{ lang === 'ar' ? 'تحديث' : 'Refresh' }}
      </button>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="loadAnalytics" />

    <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <div class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'نسبة تأكيد الأجهزة' : 'Device Confirmation Rate' }}</div>
        <div class="text-2xl font-bold text-primary mt-1">{{ confirmPct }}%</div>
        <div class="text-xs text-on-surface-variant mt-1">{{ data.confirmed_devices }} / {{ data.total_devices }}</div>
      </div>
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <div class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'أجهزة متذبذبة (24 ساعة)' : 'Flapping Devices (24h)' }}</div>
        <div class="text-2xl font-bold text-amber-700 mt-1">{{ data.flapping.length }}</div>
      </div>
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <div class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'أجهزة بتغير IP متكرر' : 'Multi-IP Churn MACs' }}</div>
        <div class="text-2xl font-bold text-on-surface mt-1">{{ data.ip_churn.length }}</div>
      </div>
    </div>

    <!-- Fleet Heartbeat SVG Timeline -->
    <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
      <div class="flex items-center justify-between mb-3">
        <h2 class="text-sm font-semibold">
          {{ lang === 'ar' ? 'الخط الزمني للأجهزة المتصلة' : 'Fleet Online Heartbeat Timeline' }}
        </h2>
        <span v-if="hoveredPoint" class="text-xs font-mono text-primary font-semibold">
          {{ hoveredPoint.ts || hoveredPoint.day }} — {{ hoveredPoint.online }} online / {{ hoveredPoint.offline }} offline
        </span>
      </div>
      <div v-if="data.timeline.length === 0" class="text-xs text-on-surface-variant py-6 text-center">
        {{ lang === 'ar' ? 'لا توجد لقطات كافية بعد' : 'Not enough scan snapshots yet.' }}
      </div>
      <div v-else>
        <svg
          viewBox="0 0 600 160"
          class="w-full h-44 overflow-visible"
          role="img"
          :aria-label="`Fleet online heartbeat timeline: ${chartNodes.length} snapshots, latest ${chartNodes[chartNodes.length - 1]?.online ?? 0} online and ${chartNodes[chartNodes.length - 1]?.offline ?? 0} offline.`"
        >
          <line x1="20" y1="20" x2="580" y2="20" stroke="currentColor" class="text-outline-variant/25" stroke-dasharray="3 3" />
          <line x1="20" y1="77" x2="580" y2="77" stroke="currentColor" class="text-outline-variant/25" stroke-dasharray="3 3" />
          <line x1="20" y1="135" x2="580" y2="135" stroke="currentColor" class="text-outline-variant/40" />
          <polyline
            fill="none"
            stroke="currentColor"
            class="text-primary"
            stroke-width="2.5"
            :points="chartPoints"
          />
          <circle
            v-for="(pt, idx) in chartNodes"
            :key="idx"
            :cx="pt.x"
            :cy="pt.y"
            r="4.5"
            class="fill-primary cursor-pointer"
            @mouseenter="hoveredPoint = pt"
            @mouseleave="hoveredPoint = null"
          />
        </svg>
        <table class="sr-only">
          <caption>Fleet online heartbeat timeline data</caption>
          <thead>
            <tr><th scope="col">Time</th><th scope="col">Online</th><th scope="col">Offline</th></tr>
          </thead>
          <tbody>
            <tr v-for="(pt, idx) in chartNodes" :key="idx">
              <td>{{ pt.ts || pt.day || idx + 1 }}</td>
              <td>{{ pt.online ?? 0 }}</td>
              <td>{{ pt.offline ?? 0 }}</td>
            </tr>
          </tbody>
        </table>
        <div class="flex justify-between text-xs font-mono text-on-surface-variant px-2 mt-1">
          <span>{{ chartNodes[0]?.ts || chartNodes[0]?.day || '' }}</span>
          <span>{{ chartNodes[chartNodes.length - 1]?.ts || chartNodes[chartNodes.length - 1]?.day || '' }}</span>
        </div>
      </div>
    </div>

    <!-- Daily New Devices Bar Chart -->
    <div v-if="data.daily_new && data.daily_new.length" class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
      <h2 class="text-sm font-semibold mb-3">
        {{ lang === 'ar' ? 'الأجهزة الجديدة يومياً' : 'Daily New Devices Discovered' }}
      </h2>
      <div class="flex items-end gap-2 h-28 pt-2">
        <div
          v-for="d in data.daily_new"
          :key="d.day"
          class="flex-1 flex flex-col items-center gap-1 min-w-0"
          :title="`${d.day}: ${d.count}`"
        >
          <span class="text-xs font-mono text-on-surface-variant">{{ d.count }}</span>
          <div
            class="w-full max-w-[28px] rounded-t bg-primary/80 transition-[height]"
            :style="{ height: `${Math.max(8, Math.round((d.count / maxDailyNew) * 76))}px` }"
          ></div>
          <span class="text-xs font-mono text-on-surface-variant truncate w-full text-center">{{ String(d.day || '').slice(5) }}</span>
        </div>
      </div>
      <table class="sr-only">
        <caption>Daily new devices discovered</caption>
        <thead>
          <tr><th scope="col">Day</th><th scope="col">New devices</th></tr>
        </thead>
        <tbody>
          <tr v-for="d in data.daily_new" :key="d.day">
            <td>{{ d.day }}</td>
            <td>{{ d.count }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <h2 class="text-sm font-semibold mb-3">{{ lang === 'ar' ? 'تغير عناوين IP لكل MAC' : 'IP Churn per MAC' }}</h2>
        <div v-if="data.ip_churn.length === 0" class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'لا يوجد' : 'None' }}</div>
        <table v-else class="w-full text-xs">
          <thead class="text-on-surface-variant">
            <tr><th class="text-start py-1">Device</th><th class="text-start py-1">IPs</th></tr>
          </thead>
          <tbody>
            <tr v-for="c in data.ip_churn" :key="c.mac_address" class="border-t border-outline-variant/15">
              <td class="py-1.5 font-medium">
                <button
                  type="button"
                  @click="$router.push({ path: '/', query: { mac: c.mac_address } })"
                  class="text-primary hover:underline cursor-pointer"
                >
                  {{ c.name || c.mac_address }}
                </button>
              </td>
              <td class="py-1.5 font-mono text-on-surface-variant">{{ c.ips }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/20">
        <h2 class="text-sm font-semibold mb-3">{{ lang === 'ar' ? 'كاشف التذبذب (≥3 انقطاعات/يوم)' : 'Flapping Detector (≥3 drops/day)' }}</h2>
        <div v-if="data.flapping.length === 0" class="text-xs text-on-surface-variant">{{ lang === 'ar' ? 'لا توجد أجهزة متذبذبة' : 'No flapping devices' }}</div>
        <table v-else class="w-full text-xs">
          <thead class="text-on-surface-variant">
            <tr><th class="text-start py-1">MAC</th><th class="text-start py-1">Drops</th></tr>
          </thead>
          <tbody>
            <tr v-for="f in data.flapping" :key="f.mac_address" class="border-t border-outline-variant/15">
              <td class="py-1.5 font-mono">
                <button
                  type="button"
                  @click="$router.push({ path: '/', query: { mac: f.mac_address } })"
                  class="text-primary hover:underline cursor-pointer"
                >
                  {{ f.mac_address }}
                </button>
              </td>
              <td class="py-1.5 font-bold text-amber-700">{{ f.offline_transitions }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
