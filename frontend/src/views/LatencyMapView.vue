<script setup>
import { ref, computed, onMounted, inject, watch } from 'vue'
import { apiGet, apiPost } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import { ipInCidr } from '../utils/network'
import InlineError from '../components/InlineError.vue'

const { isAdmin } = useAuth()
const { t, lang } = useI18n()
const { showToast } = useToast()
const refreshTick = inject('refreshTick')
const selectedSubnet = inject('selectedSubnet', ref(''))

const loading = ref(true)
const loadError = ref('')
const sweeping = ref(false)
const nodes = ref([])
const clusters = ref([])
const neighborsMap = ref({})
const selectedMac = ref('')
const hoveredMac = ref('')
const showAllLabels = ref(false)
const showOffline = ref(false)
const pingResult = ref('')

// Interactive Pan & Zoom state
const radarScale = ref(1)
const panX = ref(0)
const panY = ref(0)
const isDragging = ref(false)
let dragStartX = 0
let dragStartY = 0
let startPanX = 0
let startPanY = 0

const selectedNode = computed(
  () => nodes.value.find((n) => n.mac === selectedMac.value) || nodes.value[0] || null
)

const visibleNodes = computed(() => {
  const subnet = selectedSubnet?.value || ''
  const scoped = subnet ? nodes.value.filter((n) => ipInCidr(n.ip, subnet)) : nodes.value
  if (showOffline.value) return scoped
  const active = scoped.filter(
    (n) => n.rtt_median !== null || n.status === 'Online' || n.is_infra
  )
  return active.length ? active : scoped
})

function isLabelVisible(node) {
  return (
    selectedMac.value === node.mac ||
    hoveredMac.value === node.mac ||
    showAllLabels.value ||
    radarScale.value >= 1.75 ||
    visibleNodes.value.length <= 10
  )
}

const selectedNeighbors = computed(() => {
  if (!selectedNode.value) return []
  return neighborsMap.value[selectedNode.value.mac] || []
})

async function fetchLatency() {
  loading.value = true
  loadError.value = ''
  try {
    const data = await apiGet('/api/latency')
    nodes.value = data.nodes || []
    clusters.value = data.clusters || []
    neighborsMap.value = data.neighbors || {}
    if (!selectedMac.value && nodes.value.length) {
      selectedMac.value = nodes.value[0].mac
    }
  } catch (err) {
    loadError.value = err.message
  } finally {
    loading.value = false
  }
}

async function runSweep() {
  if (sweeping.value) return
  sweeping.value = true
  showToast(
    lang.value === 'ar' ? 'جاري قياس زمن الاستجابة للأجهزة...' : 'Running latency sweep...',
    'info',
    2500
  )
  try {
    const res = await apiPost('/api/latency/sweep', { count: 3, max_hosts: 32 })
    await fetchLatency()
    showToast(
      lang.value === 'ar'
        ? `تم قياس ${res.swept} جهاز وحفظ ${res.saved} عينة`
        : `Swept ${res.swept} hosts (${res.saved} samples saved)`,
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    sweeping.value = false
  }
}

async function pingSelected() {
  if (!selectedNode.value) return
  pingResult.value = '...'
  showToast(
    lang.value === 'ar'
      ? `جاري فحص Ping لـ ${selectedNode.value.ip}...`
      : `Pinging ${selectedNode.value.ip}...`,
    'info',
    2000
  )
  try {
    const res = await apiPost(
      `/api/devices/${encodeURIComponent(selectedNode.value.mac)}/ping`,
      { ip: selectedNode.value.ip, count: 4 }
    )
    if (res.stats?.rtt_median !== undefined) {
      const msg = `${res.stats.rtt_median} ms · ±${res.stats.jitter ?? 0} ms · ${res.stats.replies ?? 0}/4`
      pingResult.value = msg
      showToast(`${selectedNode.value.ip}: ${msg}`, res.alive ? 'success' : 'error')
      await fetchLatency()
    } else {
      pingResult.value = res.alive ? 'Online' : 'Unreachable'
      showToast(`${selectedNode.value.ip}: ${pingResult.value}`, res.alive ? 'success' : 'error')
    }
  } catch (err) {
    pingResult.value = err.message
    showToast(err.message, 'error')
  }
}

function adjustZoom(factor) {
  radarScale.value = Math.min(3.5, Math.max(0.6, Number((radarScale.value * factor).toFixed(2))))
}

function onWheelZoom(e) {
  const factor = e.deltaY < 0 ? 1.12 : 0.89
  adjustZoom(factor)
}

function onMouseDown(e) {
  isDragging.value = true
  dragStartX = e.clientX
  dragStartY = e.clientY
  startPanX = panX.value
  startPanY = panY.value
}

function onMouseMove(e) {
  if (!isDragging.value) return
  panX.value = startPanX + (e.clientX - dragStartX)
  panY.value = startPanY + (e.clientY - dragStartY)
}

function stopDragging() {
  isDragging.value = false
}

function resetView() {
  radarScale.value = 1
  panX.value = 0
  panY.value = 0
}

function onCanvasKeydown(e) {
  const step = 24
  if (e.key === 'ArrowUp') {
    panY.value -= step
  } else if (e.key === 'ArrowDown') {
    panY.value += step
  } else if (e.key === 'ArrowLeft') {
    panX.value -= step
  } else if (e.key === 'ArrowRight') {
    panX.value += step
  } else if (e.key === '+' || e.key === '=') {
    adjustZoom(1.15)
  } else if (e.key === '-') {
    adjustZoom(0.85)
  } else if (e.key === '0') {
    resetView()
  } else {
    return
  }
  e.preventDefault()
}

function nodeLabel(node) {
  const rtt = node.rtt_median !== null ? `${node.rtt_median} ms` : node.status
  return `${node.name}, ${node.ip}, ${rtt}`
}

onMounted(fetchLatency)
watch(() => refreshTick?.value, fetchLatency)
</script>

<template>
  <div class="flex flex-col w-full pb-margin">
    <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md py-space-md">
      <div class="flex flex-col">
        <div
          class="flex items-center gap-space-xs text-on-surface-variant font-label-sm text-label-sm uppercase tracking-wider"
        >
          <span class="material-symbols-outlined text-[16px] text-tertiary">radar</span>
          <span>{{ t('Proximity Engine') }}</span>
          <span>/</span>
          <span class="text-primary font-semibold">{{ nodes.length }} {{ t('Nodes') }}</span>
        </div>
        <h1 class="font-headline-lg text-headline-lg text-on-surface tracking-tight mt-0.5">
          {{ t('Local Latency Proximity Map & Cluster Graph') }}
        </h1>
        <p class="font-body-md text-body-md text-on-surface-variant">
          {{ t('Interactive radar: scroll to zoom, drag to pan, click any node to inspect.') }}
        </p>
      </div>

      <div class="flex flex-wrap items-center gap-space-sm">
        <button
          type="button"
          @click="showOffline = !showOffline"
          class="flex items-center gap-1.5 px-space-md py-space-sm rounded-lg font-label-md text-label-md border transition-colors cursor-pointer"
          :class="showOffline ? 'bg-secondary-container/30 border-primary/40 text-primary' : 'bg-surface-container-lowest border-outline-variant/40 text-on-surface-variant hover:text-on-surface'"
        >
          <span class="material-symbols-outlined text-[16px]">visibility</span>
          <span>{{ showOffline ? (lang === 'ar' ? 'إظهار الكل' : 'All Nodes') : (lang === 'ar' ? 'المتصلون والمقاسون فقط' : 'Active & Measured') }}</span>
        </button>

        <button
          type="button"
          @click="showAllLabels = !showAllLabels"
          class="flex items-center gap-1.5 px-space-md py-space-sm rounded-lg font-label-md text-label-md border transition-colors cursor-pointer"
          :class="showAllLabels ? 'bg-secondary-container/30 border-primary/40 text-primary' : 'bg-surface-container-lowest border-outline-variant/40 text-on-surface-variant hover:text-on-surface'"
        >
          <span class="material-symbols-outlined text-[16px]">label</span>
          <span>{{ showAllLabels ? (lang === 'ar' ? 'إخفاء الأسماء' : 'Hide Labels') : (lang === 'ar' ? 'إظهار كل الأسماء' : 'Show All Labels') }}</span>
        </button>

        <button
          v-if="isAdmin"
          type="button"
          @click="runSweep"
          :disabled="sweeping"
          class="flex items-center gap-1.5 px-space-md py-space-sm rounded-lg bg-primary text-on-primary hover:bg-secondary font-label-md text-label-md shadow-sm transition-colors cursor-pointer"
        >
          <span class="material-symbols-outlined text-[16px]" :class="{ 'animate-spin': sweeping }">
            radar
          </span>
          <span>{{ sweeping ? t('Running Latency Sweep...') : t('Run Latency Sweep') }}</span>
        </button>
      </div>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="fetchLatency" />

    <div class="grid grid-cols-1 xl:grid-cols-12 gap-gutter mt-space-sm">
      <!-- LEFT: Interactive Zoom/Pan Concentric Latency Radar -->
      <div class="xl:col-span-8 flex flex-col gap-space-md">
        <div
          class="relative bg-surface-container-lowest rounded-xl shadow-[0_1px_3px_rgba(15,23,42,0.04)] p-space-md overflow-hidden flex flex-col"
        >
          <div class="flex items-center justify-between z-20 pb-space-sm">
            <div class="flex items-center gap-space-sm">
              <span class="flex h-2.5 w-2.5 relative">
                <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary-container opacity-75"></span>
                <span class="relative inline-flex rounded-full h-2.5 w-2.5 bg-primary"></span>
              </span>
              <span class="font-label-md text-label-md text-on-surface font-semibold">
                {{ t('Radial Latency Convergence') }}
              </span>
              <span class="font-data-mono-sm text-data-mono-sm text-outline" dir="ltr">
                {{ Math.round(radarScale * 100) }}%
              </span>
            </div>

            <div class="flex items-center gap-1 bg-surface-container-low/80 p-1 rounded-lg">
              <span class="hidden sm:inline text-xs text-on-surface-variant px-2">
                {{ t('Scroll to zoom · Drag to pan') }} · {{ lang === 'ar' ? 'الأسهم للتحريك، +/− للتكبير' : 'arrows to pan, +/− to zoom' }}
              </span>
              <button
                type="button"
                @click="adjustZoom(0.85)"
                class="w-7 h-7 flex items-center justify-center rounded text-on-surface-variant hover:text-on-surface hover:bg-surface-container-lowest cursor-pointer"
                title="Zoom Out"
                aria-label="Zoom out"
              >
                <span class="material-symbols-outlined text-[16px]" aria-hidden="true">remove</span>
              </button>
              <button
                type="button"
                @click="adjustZoom(1.15)"
                class="w-7 h-7 flex items-center justify-center rounded text-on-surface-variant hover:text-on-surface hover:bg-surface-container-lowest cursor-pointer"
                title="Zoom In"
                aria-label="Zoom in"
              >
                <span class="material-symbols-outlined text-[16px]" aria-hidden="true">add</span>
              </button>
              <button
                type="button"
                @click="resetView"
                class="w-7 h-7 flex items-center justify-center rounded text-on-surface-variant hover:text-on-surface hover:bg-surface-container-lowest cursor-pointer"
                title="Reset View"
                aria-label="Reset view"
              >
                <span class="material-symbols-outlined text-[16px]" aria-hidden="true">restart_alt</span>
              </button>
            </div>
          </div>

          <!-- Viewport with wheel zoom + mouse drag, keyboard pan/zoom -->
          <div
            class="relative w-full aspect-[4/3] sm:aspect-[16/10] bg-surface-container-low/40 rounded-xl overflow-hidden select-none focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            :class="isDragging ? 'cursor-grabbing' : 'cursor-grab'"
            tabindex="0"
            role="region"
            :aria-label="lang === 'ar' ? 'منطقة خريطة زمن الاستجابة. استخدم الأسهم للتحريك، و+ و− للتكبير، و0 لإعادة الضبط.' : 'Latency radar viewport. Use arrow keys to pan, plus and minus to zoom, 0 to reset.'"
            @wheel.prevent="onWheelZoom"
            @mousedown="onMouseDown"
            @mousemove="onMouseMove"
            @mouseup="stopDragging"
            @mouseleave="stopDragging"
            @keydown="onCanvasKeydown"
          >
            <!-- Transformable Canvas -->
            <div
              class="absolute inset-0 flex items-center justify-center origin-center"
              :style="{
                transform: `translate(${panX}px, ${panY}px) scale(${radarScale})`,
                transition: isDragging ? 'none' : 'transform 0.12s ease-out',
              }"
            >
              <!-- Concentric Rings -->
              <div class="absolute inset-0 flex items-center justify-center pointer-events-none">
                <div class="absolute w-[92%] h-[92%] rounded-full border border-dashed border-outline-variant/50 flex items-start justify-center pt-2">
                  <span class="font-data-mono-sm text-data-mono-sm text-outline bg-surface-container-lowest/80 px-2 rounded" dir="ltr">
                    &gt; 50 ms
                  </span>
                </div>
                <div class="absolute w-[70%] h-[70%] rounded-full border border-surface-container-highest flex items-start justify-center pt-2">
                  <span class="font-data-mono-sm text-data-mono-sm text-secondary bg-surface-container-lowest/80 px-2 rounded" dir="ltr">
                    10 - 45 ms
                  </span>
                </div>
                <div class="absolute w-[46%] h-[46%] rounded-full border border-primary-fixed-dim/60 bg-primary-fixed/5 flex items-start justify-center pt-2">
                  <span class="font-data-mono-sm text-data-mono-sm text-primary bg-surface-container-lowest/90 px-2 rounded" dir="ltr">
                    2 - 10 ms
                  </span>
                </div>
                <div class="absolute w-[22%] h-[22%] rounded-full border-2 border-primary-container/40 bg-surface-container/60 flex items-center justify-center">
                  <span class="absolute -top-3 font-data-mono-sm text-data-mono-sm text-on-primary-container font-semibold bg-surface-container-lowest px-2 py-0.5 rounded shadow-sm" dir="ltr">
                    &lt; 2 ms
                  </span>
                </div>
              </div>

              <!-- Edges -->
              <svg class="absolute inset-0 w-full h-full pointer-events-none">
                <line
                  v-for="node in visibleNodes"
                  :key="'edge-' + node.mac"
                  x1="50%"
                  y1="50%"
                  :x2="node.x_pct + '%'"
                  :y2="node.y_pct + '%'"
                  :stroke="node.rtt_median !== null && node.rtt_median > 45 ? '#ba1a1a' : '#0ea5e9'"
                  stroke-width="1.2"
                  stroke-dasharray="3 3"
                  opacity="0.45"
                />
              </svg>

              <!-- Center Hub -->
              <div
                class="absolute z-30 w-10 h-10 rounded-xl bg-on-primary-container text-on-primary shadow-lg flex items-center justify-center"
                style="top: 50%; left: 50%; transform: translate(-50%, -50%)"
              >
                <span class="material-symbols-outlined text-[20px]" aria-hidden="true">radar</span>
              </div>

              <!-- Real Device Nodes -->
              <button
                v-for="node in visibleNodes"
                :key="node.mac"
                type="button"
                @click.stop="selectedMac = node.mac; pingResult = ''"
                @mouseenter="hoveredMac = node.mac"
                @mouseleave="hoveredMac = ''"
                @focus="hoveredMac = node.mac"
                @blur="hoveredMac = ''"
                @mousedown.stop
                class="absolute group cursor-pointer bg-transparent border-0 p-0 rounded-lg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
                :class="selectedMac === node.mac || hoveredMac === node.mac ? 'z-40' : 'z-20'"
                :style="{ top: node.y_pct + '%', left: node.x_pct + '%', transform: 'translate(-50%, -50%)' }"
                :aria-label="nodeLabel(node)"
                :aria-pressed="selectedMac === node.mac"
              >
                <span
                  class="w-8 h-8 rounded-lg flex items-center justify-center transition-transform group-hover:scale-110 shadow-sm"
                  :class="
                    selectedMac === node.mac
                      ? 'bg-primary-container text-on-primary-container ring-4 ring-primary-container/30'
                      : node.rtt_median !== null && node.rtt_median > 45
                        ? 'bg-error-container text-on-error-container'
                        : 'bg-surface-container-lowest border border-primary/40 text-primary'
                  "
                >
                  <span class="material-symbols-outlined text-[16px]" aria-hidden="true">
                    {{ node.is_infra ? 'router' : 'devices' }}
                  </span>
                </span>
                <span
                  v-if="isLabelVisible(node)"
                  class="absolute left-1/2 -translate-x-1/2 max-w-[140px] truncate whitespace-nowrap px-1.5 py-0.5 rounded shadow-sm text-center pointer-events-none"
                  :class="[
                    node.y_pct < 50 ? '-top-6' : '-bottom-6',
                    selectedMac === node.mac || hoveredMac === node.mac
                      ? 'bg-on-surface text-on-primary'
                      : 'bg-surface-container-lowest/95 border border-outline-variant/40 text-on-surface',
                  ]"
                  dir="ltr"
                >
                  <span class="font-data-mono-sm text-data-mono-sm font-semibold">
                    {{ node.name }} · {{ node.rtt_median !== null ? `${node.rtt_median}ms` : node.status }}
                  </span>
                </span>
              </button>
            </div>
          </div>
        </div>

        <!-- Dynamic Clusters Row -->
        <div v-if="clusters.length" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-space-md">
          <div
            v-for="c in clusters.slice(0, 4)"
            :key="c.id"
            class="bg-surface-container-lowest p-space-md rounded-xl shadow-sm flex flex-col justify-between"
          >
            <span class="font-label-sm text-label-sm uppercase text-on-surface-variant">
              {{ t('Cluster #') }}{{ c.id + 1 }}
            </span>
            <div class="my-space-xs">
              <div class="font-headline-md text-headline-md text-on-surface">{{ c.count }}</div>
              <div class="font-data-mono-sm text-data-mono-sm text-primary font-medium" dir="ltr">
                {{ t('Avg RTT:') }} {{ c.avg_rtt !== null ? `${c.avg_rtt} ms` : '--' }}
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- RIGHT: Selected Node Inspector -->
      <div class="xl:col-span-4 flex flex-col gap-space-md">
        <div
          v-if="selectedNode"
          class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg flex flex-col gap-space-md"
        >
          <div class="flex items-start justify-between">
            <div class="flex items-center gap-space-sm">
              <div class="w-11 h-11 rounded-xl bg-surface-container-high text-primary flex items-center justify-center">
                <span class="material-symbols-outlined text-[24px]">
                  {{ selectedNode.is_infra ? 'router' : 'devices' }}
                </span>
              </div>
              <div>
                <h2 class="font-headline-md text-headline-md text-on-surface font-bold leading-tight">
                  {{ selectedNode.name }}
                </h2>
                <span class="font-data-mono text-data-mono text-on-surface-variant" dir="ltr">
                  {{ selectedNode.ip }}
                </span>
              </div>
            </div>
            <span class="font-data-mono-sm text-data-mono-sm px-2 py-0.5 rounded bg-primary-fixed text-on-primary-fixed font-semibold" dir="ltr">
              {{ selectedNode.rtt_median !== null ? `${selectedNode.rtt_median} ms` : selectedNode.status }}
            </span>
          </div>

          <div class="bg-surface-container-low p-space-md rounded-xl flex flex-col gap-space-xs">
            <div class="font-body-md text-body-md text-on-surface font-medium">
              {{ selectedNode.vendor }}
            </div>
            <div class="flex items-center justify-between text-outline text-body-sm pt-1" dir="ltr">
              <span>Subnet: <strong class="text-on-surface font-data-mono-sm">{{ selectedNode.subnet }}</strong></span>
              <span>Hops: <strong class="text-on-surface font-data-mono-sm">{{ selectedNode.hops ?? '--' }}</strong></span>
            </div>
          </div>

          <div class="grid grid-cols-4 text-center bg-surface-container-low p-space-sm rounded-lg font-data-mono-sm text-data-mono-sm" dir="ltr">
            <div><span class="block text-outline text-xs">MIN</span>{{ selectedNode.rtt_min ?? '--' }}</div>
            <div><span class="block text-outline text-xs">MED</span>{{ selectedNode.rtt_median ?? '--' }}</div>
            <div><span class="block text-outline text-xs">MAX</span>{{ selectedNode.rtt_max ?? '--' }}</div>
            <div><span class="block text-outline text-xs">JITTER</span>{{ selectedNode.jitter ?? '--' }}</div>
          </div>

          <div class="flex flex-col gap-space-xs">
            <span class="font-label-sm text-label-sm uppercase tracking-wider text-on-surface-variant">
              {{ t('Nearest Network Neighbors') }}
            </span>
            <div class="flex flex-col gap-1.5">
              <button
                v-for="nbr in selectedNeighbors"
                :key="nbr.mac"
                type="button"
                @click="selectedMac = nbr.mac"
                class="flex items-center justify-between w-full p-2 rounded-lg bg-surface-container-low hover:bg-surface-container transition-colors cursor-pointer border-0 text-start focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
                :aria-label="`${nbr.name}, ${nbr.ip}, ${nbr.rtt_median !== null ? nbr.rtt_median + ' ms' : 'no latency'}`"
              >
                <span class="flex flex-col">
                  <span class="font-body-md text-body-md font-medium text-on-surface">{{ nbr.name }}</span>
                  <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant" dir="ltr">{{ nbr.ip }}</span>
                </span>
                <span class="text-end" dir="ltr">
                  <span class="font-data-mono text-data-mono-sm text-tertiary font-semibold">
                    {{ nbr.rtt_median !== null ? `${nbr.rtt_median} ms` : '--' }}
                  </span>
                  <span class="block text-xs text-outline">dist {{ nbr.distance }}</span>
                </span>
              </button>
            </div>
          </div>

          <button
            v-if="isAdmin"
            type="button"
            @click="pingSelected"
            class="flex items-center justify-center gap-1.5 py-2 px-space-sm rounded-lg bg-primary text-on-primary font-label-md text-label-md hover:bg-secondary transition-colors shadow-sm cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]" aria-hidden="true">sync_alt</span>
            <span>{{ t('Live Ping (4 ICMP)') }}</span>
          </button>

          <div
            v-if="pingResult"
            class="p-space-sm rounded-lg bg-primary-fixed/40 text-on-primary-fixed font-data-mono-sm text-data-mono-sm"
            dir="ltr"
          >
            {{ pingResult }}
          </div>

          <div class="flex items-center justify-between pt-1 border-t border-outline-variant/20 font-label-sm text-label-sm text-on-surface-variant" dir="ltr">
            <span>MAC: <span class="font-data-mono-sm">{{ selectedNode.mac }}</span></span>
            <span>{{ selectedNode.status }}</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
