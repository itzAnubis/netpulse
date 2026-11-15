<script setup>
import { ref, computed, onMounted, inject, watch } from 'vue'
import { apiGet, apiPost } from '../api/client'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import { ipInCidr } from '../utils/network'

const { t, lang } = useI18n()
const { showToast } = useToast()
const refreshTick = inject('refreshTick')
const selectedSubnet = inject('selectedSubnet', ref(''))

const loading = ref(true)
const overview = ref(null)
const devices = ref([])
const searchQuery = ref('')
const activeFilter = ref('all')
const copiedIp = ref(null)

// Credentials / Edit modal state
const editingDevice = ref(null)
const editForm = ref({
  custom_name: '',
  remote_user: '',
  remote_password: '',
  notes: '',
  tags: '',
})
const savingCredentials = ref(false)

const summary = computed(() => overview.value?.summary || {})
const subnets = computed(() => overview.value?.subnets || [])
const topVendors = computed(() => overview.value?.top_vendors || [])
const latencyStats = computed(() => overview.value?.latency_stats || {})

const totalCapacity = computed(() =>
  subnets.value.reduce((acc, s) => acc + (s.total || 0), 0)
)
const usedCapacity = computed(() =>
  subnets.value.reduce((acc, s) => acc + (s.used || 0), 0)
)

const filterTabs = computed(() => [
  { key: 'all', label: `${t('All')} (${devices.value.length})` },
  {
    key: 'online',
    label: `${t('Online')} (${devices.value.filter((d) => d.status === 'Online').length})`,
  },
  {
    key: 'offline',
    label: `${t('Offline')} (${devices.value.filter((d) => d.status !== 'Online').length})`,
  },
  {
    key: 'high_ping',
    label: t('High Ping (>20ms)'),
  },
  {
    key: 'unconfirmed',
    label: `${t('Unconfirmed')} (${devices.value.filter((d) => !d.confirmed).length})`,
  },
])

const filteredDevices = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  const subnet = selectedSubnet?.value || ''
  return devices.value.filter((d) => {
    if (subnet && !ipInCidr(d.current_ip || d.ip_address, subnet)) return false
    if (activeFilter.value === 'online' && d.status !== 'Online') return false
    if (activeFilter.value === 'offline' && d.status === 'Online') return false
    if (activeFilter.value === 'high_ping' && (d.rtt_median === null || d.rtt_median <= 20)) {
      return false
    }
    if (activeFilter.value === 'unconfirmed' && d.confirmed) return false

    if (!q) return true
    return (
      (d.hostname || '').toLowerCase().includes(q) ||
      (d.custom_name || '').toLowerCase().includes(q) ||
      (d.ip_address || '').toLowerCase().includes(q) ||
      (d.mac_address || '').toLowerCase().includes(q) ||
      (d.vendor || '').toLowerCase().includes(q) ||
      (d.tags || '').toLowerCase().includes(q)
    )
  })
})

async function fetchData(showNotice = false) {
  loading.value = true
  try {
    const [ov, dev] = await Promise.all([apiGet('/api/overview'), apiGet('/api/devices')])
    overview.value = ov
    devices.value = dev.devices || []
    if (showNotice) {
      showToast(
        lang.value === 'ar'
          ? `تم تحديث القائمة (${devices.value.length} جهاز)`
          : `Refreshed (${devices.value.length} devices)`,
        'success'
      )
    }
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    loading.value = false
  }
}

function copyIp(ip) {
  if (!ip) return
  if (navigator.clipboard) {
    navigator.clipboard.writeText(ip).catch(() => {})
  }
  copiedIp.value = ip
  showToast(lang.value === 'ar' ? `تم نسخ ${ip}` : `Copied ${ip}`, 'success', 1800)
  setTimeout(() => {
    if (copiedIp.value === ip) copiedIp.value = null
  }, 1500)
}

async function pingDevice(device) {
  const target = device.ip_address || device.mac_address
  showToast(
    lang.value === 'ar' ? `جاري فحص Ping لـ ${target}...` : `Pinging ${target}...`,
    'info',
    2000
  )
  try {
    const res = await apiPost(`/api/devices/${encodeURIComponent(device.mac_address)}/ping`, {
      ip: device.ip_address,
    })
    if (res.stats?.rtt_median !== undefined) {
      showToast(
        `${res.ip}: ${res.stats.rtt_median} ms (${res.stats.replies ?? 0} replies)`,
        res.alive ? 'success' : 'error'
      )
    } else {
      showToast(
        `${res.ip}: ${res.alive ? 'Responding' : 'Unreachable'}`,
        res.alive ? 'success' : 'error'
      )
    }
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function sendWol(device) {
  try {
    const res = await apiPost(`/api/devices/${encodeURIComponent(device.mac_address)}/wol`)
    showToast(
      lang.value === 'ar'
        ? `تم إرسال حزمة Wake-on-LAN إلى ${res.mac} (منفذ ${res.port})`
        : `Wake-on-LAN sent to ${res.mac} (UDP/${res.port})`,
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function confirmDevice(device) {
  try {
    await apiPost(`/api/devices/${encodeURIComponent(device.mac_address)}/confirm`)
    device.confirmed = 1
    showToast(
      lang.value === 'ar'
        ? `تم تأكيد الجهاز ${device.custom_name || device.hostname || device.mac_address}`
        : `Confirmed ${device.custom_name || device.hostname || device.mac_address}`,
      'success'
    )
  } catch (err) {
    showToast(err.message, 'error')
  }
}

function openEditModal(device) {
  editingDevice.value = device
  editForm.value = {
    custom_name: device.custom_name || '',
    remote_user: device.remote_user || '',
    remote_password: '',
    notes: device.notes || '',
    tags: device.tags || '',
  }
}

async function saveCredentials() {
  if (!editingDevice.value || savingCredentials.value) return
  savingCredentials.value = true
  try {
    const payload = {
      custom_name: editForm.value.custom_name,
      remote_user: editForm.value.remote_user,
      notes: editForm.value.notes,
      tags: editForm.value.tags,
    }
    if (editForm.value.remote_password !== '') {
      payload.remote_password = editForm.value.remote_password
    }
    await apiPost(
      `/api/devices/${encodeURIComponent(editingDevice.value.mac_address)}/credentials`,
      payload
    )
    editingDevice.value.custom_name = editForm.value.custom_name
    editingDevice.value.remote_user = editForm.value.remote_user
    editingDevice.value.notes = editForm.value.notes
    editingDevice.value.tags = editForm.value.tags
    if (editForm.value.remote_password || editForm.value.remote_user) {
      editingDevice.value.has_credentials = true
    }
    showToast(
      lang.value === 'ar' ? 'تم حفظ الاسم وبيانات الدخول' : 'Saved name and credentials',
      'success'
    )
    editingDevice.value = null
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    savingCredentials.value = false
  }
}

function downloadRdp(device) {
  if (!device.ip_address) {
    showToast(
      lang.value === 'ar' ? 'لا يوجد عنوان IP لهذا الجهاز' : 'No IP address for this device',
      'error'
    )
    return
  }
  const url = `/api/devices/${encodeURIComponent(device.mac_address)}/rdp?ip=${encodeURIComponent(device.ip_address)}`
  const a = document.createElement('a')
  a.href = url
  a.download = `${device.custom_name || device.hostname || device.ip_address}.rdp`
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  showToast(
    lang.value === 'ar'
      ? `تم تحميل ملف .RDP لـ ${device.ip_address}`
      : `Downloaded .RDP file for ${device.ip_address}`,
    'success'
  )
}

function exportCsv() {
  const headers = ['Status', 'Hostname', 'Custom Name', 'IP', 'MAC', 'Vendor', 'RTT (ms)', 'Last Seen']
  const rows = filteredDevices.value.map((d) => [
    d.status,
    d.hostname || '',
    d.custom_name || '',
    d.ip_address || '',
    d.mac_address || '',
    d.vendor || '',
    d.rtt_median ?? '',
    d.last_seen || '',
  ])
  const csv = [headers, ...rows]
    .map((r) => r.map((v) => `"${String(v).replaceAll('"', '""')}"`).join(','))
    .join('\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'netpulse_devices.csv'
  a.click()
  URL.revokeObjectURL(url)
  showToast(
    lang.value === 'ar'
      ? `تم تصدير ${filteredDevices.value.length} جهاز إلى CSV`
      : `Exported ${filteredDevices.value.length} devices to CSV`,
    'success'
  )
}

onMounted(() => fetchData(false))
watch(() => refreshTick?.value, () => fetchData(false))
</script>

<template>
  <div class="flex flex-col w-full pb-space-xl">
    <!-- Status Ticker -->
    <div
      class="flex flex-wrap items-center justify-between gap-space-sm py-space-sm mb-space-md bg-surface-container-low px-space-md rounded-xl shadow-sm"
    >
      <div class="flex flex-wrap items-center gap-space-md">
        <div class="flex items-center gap-1.5">
          <span class="w-2.5 h-2.5 rounded-full bg-primary-container animate-ping"></span>
          <span class="font-label-sm text-label-sm uppercase tracking-wider text-primary font-bold">
            {{ t('SQLite Inventory') }}
          </span>
        </div>
        <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
          {{ t('Last Scan:') }}
          <strong class="text-on-surface" dir="ltr">
            {{ summary.last_scan || t('Never scanned') }}
          </strong>
        </span>
      </div>
    </div>

    <!-- Bento KPI Grid -->
    <section class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-gutter mb-space-lg">
      <div class="bg-surface-container-lowest p-space-lg rounded-xl shadow-sm">
        <div class="flex items-start justify-between">
          <div>
            <span class="font-label-sm text-label-sm uppercase text-on-surface-variant tracking-wider">
              {{ t('Known Devices') }}
            </span>
            <div class="flex items-baseline gap-space-xs mt-space-xs">
              <span class="font-headline-xl text-headline-xl text-on-surface">
                {{ summary.total_devices ?? 0 }}
              </span>
              <span class="font-body-sm text-body-sm text-on-surface-variant" dir="ltr">
                {{ totalCapacity ? `/ ${totalCapacity} IPs` : '' }}
              </span>
            </div>
          </div>
          <div class="w-10 h-10 rounded-lg bg-surface-container flex items-center justify-center text-primary">
            <span class="material-symbols-outlined text-[22px]">devices</span>
          </div>
        </div>
        <div class="mt-space-md flex items-center justify-between text-body-sm">
          <div class="flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-primary-container"></span>
            <span class="font-label-md text-label-md text-on-surface">
              {{ summary.online ?? 0 }} {{ t('Online') }}
            </span>
          </div>
          <div class="flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-outline-variant"></span>
            <span class="font-label-md text-label-md text-on-surface-variant">
              {{ summary.offline ?? 0 }} {{ t('Offline') }}
            </span>
          </div>
        </div>
        <div class="w-full h-1.5 bg-surface-container rounded-full mt-space-sm overflow-hidden flex">
          <div
            class="h-full bg-primary-container"
            :style="{
              width: summary.total_devices
                ? `${Math.round((summary.online / summary.total_devices) * 100)}%`
                : '0%',
            }"
          ></div>
        </div>
      </div>

      <div class="bg-surface-container-lowest p-space-lg rounded-xl shadow-sm">
        <div class="flex items-start justify-between">
          <div>
            <span class="font-label-sm text-label-sm uppercase text-on-surface-variant tracking-wider">
              {{ t('Subnet Ping RTT') }}
            </span>
            <div class="flex items-baseline gap-space-xs mt-space-xs">
              <span class="font-headline-xl text-headline-xl text-on-surface" dir="ltr">
                {{ latencyStats.avg_ms ?? '--' }}
              </span>
              <span class="font-label-md text-label-md text-on-surface-variant">
                {{ t('ms avg') }}
              </span>
            </div>
          </div>
          <div class="flex items-center gap-1 px-space-xs py-0.5 rounded-full bg-surface-container-low text-tertiary">
            <span class="w-1.5 h-1.5 rounded-full bg-tertiary"></span>
            <span class="font-data-mono-sm text-data-mono-sm">
              {{ latencyStats.sampled_count ?? 0 }} {{ t('sampled') }}
            </span>
          </div>
        </div>
        <div class="flex items-center justify-between mt-space-lg" dir="ltr">
          <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
            Min: {{ latencyStats.min_ms !== null && latencyStats.min_ms !== undefined ? `${latencyStats.min_ms}ms` : '--' }}
          </span>
          <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
            Max: {{ latencyStats.max_ms !== null && latencyStats.max_ms !== undefined ? `${latencyStats.max_ms}ms` : '--' }}
          </span>
        </div>
      </div>

      <div class="bg-surface-container-lowest p-space-lg rounded-xl shadow-sm">
        <div class="flex items-start justify-between">
          <div>
            <span class="font-label-sm text-label-sm uppercase text-on-surface-variant tracking-wider">
              {{ t('New (24h / 7d)') }}
            </span>
            <div class="flex items-baseline gap-space-xs mt-space-xs">
              <span class="font-headline-xl text-headline-xl text-on-surface">
                {{ summary.new_24h ?? 0 }}
              </span>
              <span class="font-body-sm text-body-sm text-on-surface-variant">
                / {{ summary.new_7d ?? 0 }} {{ t('this week') }}
              </span>
            </div>
          </div>
          <div class="w-10 h-10 rounded-lg bg-surface-container flex items-center justify-center text-secondary">
            <span class="material-symbols-outlined text-[22px]">new_releases</span>
          </div>
        </div>
        <div class="mt-space-md flex items-center justify-between text-on-surface-variant font-data-mono-sm">
          <span>{{ t('Vendors:') }} {{ summary.vendor_count ?? 0 }}</span>
          <span>{{ t('Used IPs:') }} {{ usedCapacity }}</span>
        </div>
      </div>

      <div class="bg-surface-container-lowest p-space-lg rounded-xl shadow-sm">
        <div class="flex items-start justify-between">
          <div>
            <span class="font-label-sm text-label-sm uppercase text-error tracking-wider font-semibold">
              {{ t('High Latency (>20ms)') }}
            </span>
            <div class="flex items-baseline gap-space-xs mt-space-xs">
              <span class="font-headline-xl text-headline-xl text-error">
                {{ (latencyStats.high_latency_nodes || []).length }}
              </span>
              <span class="font-body-sm text-body-sm text-on-surface-variant">
                {{ t('nodes flagged') }}
              </span>
            </div>
          </div>
          <div class="w-10 h-10 rounded-lg bg-error-container flex items-center justify-center text-error">
            <span class="material-symbols-outlined text-[22px]">warning</span>
          </div>
        </div>
        <div class="mt-space-md flex flex-col gap-1">
          <div
            v-for="node in (latencyStats.high_latency_nodes || []).slice(0, 2)"
            :key="node.mac"
            class="flex items-center justify-between bg-error-container/30 px-space-xs py-0.5 rounded text-on-surface"
            dir="ltr"
          >
            <span class="font-data-mono-sm text-data-mono-sm truncate max-w-[120px]">
              {{ node.ip }}
            </span>
            <span class="font-data-mono-sm text-data-mono-sm text-error font-semibold">
              {{ node.rtt_median }}ms
            </span>
          </div>
          <div
            v-if="!(latencyStats.high_latency_nodes || []).length"
            class="font-data-mono-sm text-data-mono-sm text-tertiary"
          >
            {{ t('All sampled nodes ≤ 20ms') }}
          </div>
        </div>
      </div>
    </section>

    <!-- Main Split Grid -->
    <div class="grid grid-cols-1 xl:grid-cols-12 gap-gutter mb-space-lg">
      <!-- Left 8 cols: Device Inventory Table -->
      <div class="xl:col-span-8 flex flex-col bg-surface-container-lowest rounded-xl shadow-sm p-space-lg">
        <div class="flex flex-col md:flex-row md:items-center justify-between gap-space-md pb-space-md">
          <div>
            <h2 class="font-headline-md text-headline-md text-on-surface">
              {{ t('Subnet Device Inventory') }}
            </h2>
            <p class="font-body-sm text-body-sm text-on-surface-variant">
              {{ t('Live data from SQLite (devices_cache.db)') }}
            </p>
          </div>
          <div class="flex items-center gap-space-xs">
            <button
              type="button"
              @click="exportCsv"
              class="flex items-center gap-1 bg-surface-container-low hover:bg-surface-container text-on-surface font-label-md text-label-md px-space-md py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer"
            >
              <span class="material-symbols-outlined text-[16px]">file_download</span>
              <span>{{ t('Export CSV') }}</span>
            </button>
            <button
              type="button"
              @click="fetchData(true)"
              class="flex items-center gap-1 bg-primary text-on-primary hover:bg-secondary font-label-md text-label-md px-space-md py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer"
            >
              <span class="material-symbols-outlined text-[16px]">refresh</span>
              <span>{{ t('Refresh') }}</span>
            </button>
          </div>
        </div>

        <!-- Search & Filter Pills -->
        <div class="flex flex-col lg:flex-row items-center gap-space-sm py-space-xs mb-space-md">
          <div class="relative w-full lg:w-72">
            <span class="material-symbols-outlined absolute start-space-sm top-1/2 -translate-y-1/2 text-outline text-[18px]">
              search
            </span>
            <input
              v-model="searchQuery"
              type="text"
              :placeholder="t('Filter IP, MAC, hostname, vendor...')"
              class="w-full ps-9 pe-space-md py-space-xs bg-surface-container-low rounded-lg text-body-sm text-on-surface placeholder:text-outline focus:outline-none focus:bg-surface-container-lowest shadow-sm"
            />
          </div>

          <div class="flex items-center gap-1 overflow-x-auto w-full py-1">
            <button
              v-for="tab in filterTabs"
              :key="tab.key"
              type="button"
              @click="activeFilter = tab.key"
              class="px-space-md py-space-xs rounded-lg font-label-sm text-label-sm transition-colors whitespace-nowrap cursor-pointer"
              :class="
                activeFilter === tab.key
                  ? 'bg-primary text-on-primary shadow-sm'
                  : 'bg-surface-container-low hover:bg-surface-container text-on-surface-variant'
              "
            >
              {{ tab.label }}
            </button>
          </div>
        </div>

        <div v-if="loading" class="py-space-xl text-center text-on-surface-variant font-body-sm">
          ...
        </div>

        <div v-else class="overflow-x-auto">
          <table class="w-full text-start">
            <thead>
              <tr class="bg-surface-container-low text-on-surface-variant font-label-sm text-label-sm uppercase">
                <th class="py-space-sm px-space-md rounded-s-lg">{{ t('State & Host') }}</th>
                <th class="py-space-sm px-space-md">{{ t('IP Address') }}</th>
                <th class="py-space-sm px-space-md">{{ t('Hardware / OUI') }}</th>
                <th class="py-space-sm px-space-md">{{ t('RTT Latency') }}</th>
                <th class="py-space-sm px-space-md">{{ t('Tags') }}</th>
                <th class="py-space-sm px-space-md text-end rounded-e-lg">{{ t('Actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-surface-container-low">
              <tr
                v-for="device in filteredDevices"
                :key="device.mac_address"
                class="hover:bg-surface-container-low/60 transition-colors group"
                :class="{
                  'bg-error-container/10': device.rtt_median !== null && device.rtt_median > 40,
                  'opacity-65': device.status !== 'Online',
                }"
              >
                <td class="py-space-sm px-space-md">
                  <div class="flex items-center gap-space-sm">
                    <span
                      class="w-2.5 h-2.5 rounded-full shrink-0"
                      :class="
                        device.rtt_median !== null && device.rtt_median > 40
                          ? 'bg-error'
                          : device.status === 'Online'
                            ? 'bg-tertiary'
                            : 'bg-outline-variant'
                      "
                    ></span>
                    <div class="flex flex-col min-w-0">
                      <span class="font-body-md text-body-md font-semibold text-on-surface truncate">
                        {{ device.custom_name || device.hostname || device.ip_address || device.mac_address }}
                      </span>
                      <span class="font-label-sm text-label-sm text-on-surface-variant truncate" dir="ltr">
                        {{ device.hostname && device.custom_name ? device.hostname : device.last_seen }}
                      </span>
                    </div>
                  </div>
                </td>

                <td class="py-space-sm px-space-md" dir="ltr">
                  <div class="flex items-center gap-1.5">
                    <span class="font-data-mono text-data-mono text-on-surface font-semibold">
                      {{ device.ip_address || '--' }}
                    </span>
                    <button
                      v-if="device.ip_address"
                      type="button"
                      @click="copyIp(device.ip_address)"
                      :title="t('Copy IP')"
                      class="opacity-0 group-hover:opacity-100 text-outline hover:text-primary transition-opacity cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[16px]">
                        {{ copiedIp === device.ip_address ? 'check' : 'content_copy' }}
                      </span>
                    </button>
                  </div>
                  <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
                    {{ device.status === 'Online' ? t('Online') : t('Offline') }}
                  </span>
                </td>

                <td class="py-space-sm px-space-md">
                  <div class="flex flex-col">
                    <span class="font-data-mono-sm text-data-mono-sm text-on-surface" dir="ltr">
                      {{ device.mac_address }}
                    </span>
                    <span
                      class="inline-block mt-0.5 px-1.5 py-0.5 rounded font-label-sm text-label-sm bg-surface-container text-on-surface-variant w-max"
                    >
                      {{ device.vendor || 'Generic Device' }}
                    </span>
                  </div>
                </td>

                <td class="py-space-sm px-space-md" dir="ltr">
                  <div v-if="device.rtt_median !== null" class="flex flex-col gap-1">
                    <span
                      class="font-data-mono text-data-mono font-medium"
                      :class="
                        device.rtt_median > 40
                          ? 'text-error'
                          : device.rtt_median < 2
                            ? 'text-tertiary'
                            : 'text-on-surface'
                      "
                    >
                      {{ device.rtt_median }} ms
                    </span>
                    <span v-if="device.jitter !== null" class="font-data-mono-sm text-data-mono-sm text-on-surface-variant">
                      ±{{ device.jitter }} ms
                    </span>
                  </div>
                  <span v-else class="font-label-sm text-label-sm text-outline">{{ t('Not swept') }}</span>
                </td>

                <td class="py-space-sm px-space-md">
                  <div v-if="device.tags" class="flex flex-wrap gap-1 max-w-[160px]">
                    <span
                      v-for="tag in device.tags.split(',').map((x) => x.trim()).filter(Boolean)"
                      :key="tag"
                      class="px-1.5 py-0.5 rounded bg-surface-container font-data-mono-sm text-data-mono-sm text-on-surface"
                    >
                      {{ tag }}
                    </span>
                  </div>
                  <span
                    v-else-if="!device.confirmed"
                    class="px-1.5 py-0.5 rounded bg-error-container/50 text-on-error-container font-label-sm text-label-sm"
                  >
                    {{ t('Unconfirmed') }}
                  </span>
                  <span v-else class="font-label-sm text-label-sm text-outline-variant">--</span>
                </td>

                <td class="py-space-sm px-space-md text-end">
                  <div class="flex items-center justify-end gap-1">
                    <button
                      v-if="!device.confirmed"
                      type="button"
                      @click="confirmDevice(device)"
                      :title="t('Confirm Device')"
                      class="p-1 rounded hover:bg-surface-container text-tertiary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]">check_circle</span>
                    </button>
                    <button
                      type="button"
                      @click="openEditModal(device)"
                      :title="t('Edit Name & Credentials')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]">edit</span>
                    </button>
                    <button
                      v-if="device.ip_address"
                      type="button"
                      @click="downloadRdp(device)"
                      :title="t('Download .RDP')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]">desktop_windows</span>
                    </button>
                    <button
                      type="button"
                      @click="pingDevice(device)"
                      :title="t('Live Ping')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]">show_chart</span>
                    </button>
                    <button
                      type="button"
                      @click="sendWol(device)"
                      :title="t('Wake-on-LAN')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]">power_settings_new</span>
                    </button>
                  </div>
                </td>
              </tr>

              <tr v-if="!filteredDevices.length">
                <td colspan="6" class="py-space-lg text-center text-on-surface-variant font-body-sm">
                  {{ t('No devices in database yet.') }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Right 4 cols: Subnet Utilization & Vendor Distribution -->
      <div class="xl:col-span-4 flex flex-col gap-gutter">
        <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg flex flex-col">
          <div class="flex items-center justify-between mb-space-sm">
            <div>
              <h3 class="font-headline-md text-headline-md text-on-surface">
                {{ t('Subnet Utilization') }}
              </h3>
              <span class="font-body-sm text-body-sm text-on-surface-variant">
                {{ t('Tracked address pools from last scan') }}
              </span>
            </div>
            <button
              type="button"
              @click="$router.push('/health')"
              class="text-primary hover:text-secondary cursor-pointer"
            >
              <span class="material-symbols-outlined text-[22px]">grid_view</span>
            </button>
          </div>

          <div class="space-y-space-sm mt-space-sm">
            <div v-for="sub in subnets" :key="sub.subnet" class="p-space-sm rounded-lg bg-surface-container-low">
              <div class="flex justify-between font-data-mono text-data-mono mb-1" dir="ltr">
                <span class="text-on-surface font-semibold">{{ sub.subnet }}</span>
                <span class="text-primary">{{ sub.used }} / {{ sub.total }} ({{ sub.pct_used }}%)</span>
              </div>
              <div class="h-2 w-full bg-surface-container rounded-full overflow-hidden">
                <div class="h-full bg-primary-container rounded-full" :style="{ width: `${sub.pct_used}%` }"></div>
              </div>
            </div>
          </div>
        </div>

        <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg flex flex-col">
          <h3 class="font-headline-md text-headline-md text-on-surface mb-space-xs">
            {{ t('Vendor Distribution') }}
          </h3>
          <p class="font-body-sm text-body-sm text-on-surface-variant mb-space-md">
            {{ t('Top hardware manufacturers from MAC OUI lookup') }}
          </p>
          <div class="space-y-space-sm">
            <div v-for="vendor in topVendors" :key="vendor.name">
              <div class="flex justify-between font-label-md text-label-md mb-1">
                <span class="text-on-surface truncate max-w-[180px]">{{ vendor.name }}</span>
                <span class="font-data-mono text-data-mono-sm text-on-surface font-medium" dir="ltr">
                  {{ vendor.count }} ({{ vendor.pct }}%)
                </span>
              </div>
              <div class="h-2 w-full bg-surface-container-low rounded-full overflow-hidden">
                <div class="bg-primary h-full rounded-full" :style="{ width: `${vendor.pct}%` }"></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Edit Name & Credentials Modal -->
    <div
      v-if="editingDevice"
      class="fixed inset-0 z-[90] bg-on-surface/40 backdrop-blur-sm flex items-center justify-center p-space-md"
      @click.self="editingDevice = null"
    >
      <div class="bg-surface-container-lowest rounded-xl shadow-xl max-w-md w-full p-space-lg space-y-space-md">
        <div class="flex items-center justify-between">
          <div>
            <h3 class="font-headline-md text-headline-md text-on-surface">
              {{ t('Device Name & Credentials') }}
            </h3>
            <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant" dir="ltr">
              {{ editingDevice.ip_address || editingDevice.mac_address }} · {{ editingDevice.mac_address }}
            </span>
          </div>
          <button type="button" @click="editingDevice = null" class="text-outline hover:text-on-surface cursor-pointer">
            <span class="material-symbols-outlined">close</span>
          </button>
        </div>

        <div class="space-y-space-sm">
          <div>
            <label class="block font-label-sm text-label-sm text-on-surface-variant mb-1">
              {{ t('Custom Name') }}
            </label>
            <input
              v-model="editForm.custom_name"
              type="text"
              class="w-full bg-surface-container-low px-space-md py-space-xs rounded-lg text-body-md text-on-surface focus:outline-none"
            />
          </div>

          <div>
            <label class="block font-label-sm text-label-sm text-on-surface-variant mb-1">
              {{ t('Remote Username') }}
            </label>
            <input
              v-model="editForm.remote_user"
              type="text"
              dir="ltr"
              class="w-full bg-surface-container-low px-space-md py-space-xs rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none"
            />
          </div>

          <div>
            <label class="block font-label-sm text-label-sm text-on-surface-variant mb-1">
              {{ t('Remote Password') }}
            </label>
            <input
              v-model="editForm.remote_password"
              type="password"
              dir="ltr"
              :placeholder="t('Leave blank to keep existing password')"
              class="w-full bg-surface-container-low px-space-md py-space-xs rounded-lg font-data-mono text-data-mono text-on-surface focus:outline-none"
            />
          </div>

          <div>
            <label class="block font-label-sm text-label-sm text-on-surface-variant mb-1">
              {{ t('Tags (comma-separated)') }}
            </label>
            <input
              v-model="editForm.tags"
              type="text"
              class="w-full bg-surface-container-low px-space-md py-space-xs rounded-lg text-body-sm text-on-surface focus:outline-none"
            />
          </div>

          <div>
            <label class="block font-label-sm text-label-sm text-on-surface-variant mb-1">
              {{ t('Notes') }}
            </label>
            <textarea
              v-model="editForm.notes"
              rows="2"
              class="w-full bg-surface-container-low px-space-md py-space-xs rounded-lg text-body-sm text-on-surface focus:outline-none"
            ></textarea>
          </div>
        </div>

        <div class="flex items-center justify-end gap-space-sm pt-space-xs">
          <button
            type="button"
            @click="editingDevice = null"
            class="px-space-md py-space-xs rounded-lg bg-surface-container-low text-on-surface hover:bg-surface-container font-label-md text-label-md cursor-pointer"
          >
            {{ t('Cancel') }}
          </button>
          <button
            type="button"
            @click="saveCredentials"
            :disabled="savingCredentials"
            class="px-space-lg py-space-xs rounded-lg bg-primary text-on-primary hover:bg-secondary font-label-md text-label-md shadow-sm cursor-pointer"
          >
            {{ t('Save') }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
