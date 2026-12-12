<script setup>
import { ref, computed, onMounted, inject, watch, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { apiGet, apiPost, apiUpload } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import { ipInCidr, ipToInt } from '../utils/network'
import BaseDialog from '../components/BaseDialog.vue'
import InlineError from '../components/InlineError.vue'
import { confirmAction } from '../composables/useConfirm'

const route = useRoute()
const router = useRouter()
const { isAdmin } = useAuth()
const { t, lang } = useI18n()
const { showToast } = useToast()
const refreshTick = inject('refreshTick')
const selectedSubnet = inject('selectedSubnet', ref(''))

const loading = ref(true)
const loadError = ref('')
const overview = ref(null)
const devices = ref([])
const searchQuery = ref('')
const activeFilter = ref('all')
const copiedIp = ref(null)
const sortKey = ref('ip')
const sortAsc = ref(true)
const selectedMacs = ref([])
const bulkTagInput = ref('')
const bulkBusy = ref(false)

// Device Detail Drawer state
const editingDevice = ref(null)
const drawerTab = ref('credentials')
const deviceDetail = ref(null)
const revealedPassword = ref('')
const includeExportCreds = ref(false)
const runningDiscovery = ref(false)
const editForm = ref({
  custom_name: '',
  remote_user: '',
  remote_password: '',
  notes: '',
  tags: '',
})
const assetForm = ref({
  owner: '',
  location: '',
  asset_tag: '',
  warranty_expiry: '',
  criticality: 'normal',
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
  loadError.value = ''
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
    loadError.value = err.message
  } finally {
    loading.value = false
  }
}

const drawerTabs = ['credentials', 'asset', 'history']

function onDrawerTabKeydown(event, key) {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
  event.preventDefault()
  const idx = drawerTabs.indexOf(key)
  let next = idx
  if (event.key === 'ArrowRight') next = (idx + 1) % drawerTabs.length
  else if (event.key === 'ArrowLeft') next = (idx - 1 + drawerTabs.length) % drawerTabs.length
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = drawerTabs.length - 1
  drawerTab.value = drawerTabs[next]
  nextTick(() => document.getElementById(`drawer-tab-${drawerTabs[next]}`)?.focus())
}

async function copyIp(ip) {
  if (!ip) return
  let ok = false
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(ip)
      ok = true
    } catch {
      ok = false
    }
  }
  if (!ok) {
    try {
      const ta = document.createElement('textarea')
      ta.value = ip
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.top = '-9999px'
      ta.style.left = '-9999px'
      document.body.appendChild(ta)
      ta.focus()
      ta.select()
      ok = document.execCommand('copy')
      document.body.removeChild(ta)
    } catch {
      ok = false
    }
  }
  if (ok) {
    copiedIp.value = ip
    showToast(lang.value === 'ar' ? `تم نسخ ${ip}` : `Copied ${ip}`, 'success', 1800)
    setTimeout(() => {
      if (copiedIp.value === ip) copiedIp.value = null
    }, 1500)
  } else {
    showToast(lang.value === 'ar' ? `تعذر النسخ التلقائي لـ ${ip}` : `Could not copy ${ip}`, 'warning', 2500)
  }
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
    const detail = Array.isArray(res.broadcasts) && res.broadcasts.length
      ? res.broadcasts.join(', ')
      : '255.255.255.255'
    const ports = Array.isArray(res.ports) && res.ports.length
      ? res.ports.join('/')
      : res.port
    showToast(
      lang.value === 'ar'
        ? `تم إرسال حزمة Wake-on-LAN إلى ${res.mac} (منفذ ${ports}) — ${detail}`
        : `Wake-on-LAN sent to ${res.mac} (UDP/${ports}) → ${detail}`,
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

async function openEditModal(device) {
  editingDevice.value = device
  drawerTab.value = 'credentials'
  revealedPassword.value = ''
  deviceDetail.value = null
  editForm.value = {
    custom_name: device.custom_name || '',
    remote_user: device.remote_user || '',
    remote_password: '',
    notes: device.notes || '',
    tags: device.tags || '',
  }
  assetForm.value = {
    owner: device.owner || '',
    location: device.location || '',
    asset_tag: device.asset_tag || '',
    warranty_expiry: device.warranty_expiry || '',
    criticality: device.criticality || 'normal',
  }
  try {
    deviceDetail.value = await apiGet(`/api/devices/${encodeURIComponent(device.mac_address)}`)
  } catch {
    deviceDetail.value = null
  }
}

async function revealPassword() {
  if (!editingDevice.value) return
  try {
    const res = await apiGet(`/api/devices/${encodeURIComponent(editingDevice.value.mac_address)}/reveal-password`)
    revealedPassword.value = res.remote_password || '(empty)'
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function saveAsset() {
  if (!editingDevice.value) return
  try {
    await apiPost(`/api/devices/${encodeURIComponent(editingDevice.value.mac_address)}/asset`, assetForm.value)
    Object.assign(editingDevice.value, assetForm.value)
    showToast(lang.value === 'ar' ? 'تم حفظ بيانات الأصل' : 'Asset lifecycle saved', 'success')
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function approveDevice(device) {
  try {
    await apiPost(`/api/devices/${encodeURIComponent(device.mac_address)}/approve`, {})
    device.confirmed = 1
    showToast(lang.value === 'ar' ? 'تم اعتماد الجهاز' : 'Device approved & trusted', 'success')
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function quarantineDeviceAction(device) {
  try {
    const res = await apiPost(`/api/devices/${encodeURIComponent(device.mac_address)}/quarantine`, {})
    showToast(
      res.dry_run
        ? (lang.value === 'ar' ? 'تم وضع علامة عزل (Dry-Run)' : 'Flagged for quarantine (Dry-Run)')
        : (lang.value === 'ar' ? 'تم عزل الجهاز' : 'Device quarantined'),
      'warning'
    )
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

async function runPassiveDiscovery() {
  if (runningDiscovery.value) return
  runningDiscovery.value = true
  try {
    const res = await apiPost('/api/discovery/run', {})
    showToast(
      lang.value === 'ar'
        ? `تم تحديث هوية ${res.identities_updated} جهاز (mDNS/SSDP)`
        : `Discovery updated ${res.identities_updated} identities (mDNS/SSDP)`,
      'success'
    )
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    runningDiscovery.value = false
  }
}

function downloadReport(fmt) {
  const creds = isAdmin.value && includeExportCreds.value ? 'true' : 'false'
  window.open(`/api/export/devices.${fmt}?include_credentials=${creds}`, '_blank')
}

function toggleSort(key) {
  if (sortKey.value === key) {
    sortAsc.value = !sortAsc.value
  } else {
    sortKey.value = key
    sortAsc.value = true
  }
}

const sortedDevices = computed(() => {
  const list = [...filteredDevices.value]
  const dir = sortAsc.value ? 1 : -1
  list.sort((a, b) => {
    if (sortKey.value === 'ip') {
      const ai = ipToInt(a.ip_address) ?? Number.MAX_SAFE_INTEGER
      const bi = ipToInt(b.ip_address) ?? Number.MAX_SAFE_INTEGER
      return (ai - bi) * dir
    }
    if (sortKey.value === 'rtt') {
      const ar = a.rtt_median ?? Number.MAX_SAFE_INTEGER
      const br = b.rtt_median ?? Number.MAX_SAFE_INTEGER
      return (ar - br) * dir
    }
    if (sortKey.value === 'vendor') {
      return String(a.vendor || '').localeCompare(String(b.vendor || '')) * dir
    }
    const an = String(a.custom_name || a.presentation_name || a.hostname || a.mac_address || '')
    const bn = String(b.custom_name || b.presentation_name || b.hostname || b.mac_address || '')
    return an.localeCompare(bn) * dir
  })
  return list
})

const allVisibleSelected = computed(() =>
  sortedDevices.value.length > 0 && sortedDevices.value.every((d) => selectedMacs.value.includes(d.mac_address))
)

function toggleSelectAll() {
  if (allVisibleSelected.value) {
    selectedMacs.value = []
  } else {
    selectedMacs.value = sortedDevices.value.map((d) => d.mac_address)
  }
}

function toggleSelectOne(mac) {
  const idx = selectedMacs.value.indexOf(mac)
  if (idx >= 0) selectedMacs.value.splice(idx, 1)
  else selectedMacs.value.push(mac)
}

async function runBulkConfirm() {
  if (!selectedMacs.value.length || bulkBusy.value) return
  bulkBusy.value = true
  try {
    await Promise.all(selectedMacs.value.map((m) => apiPost(`/api/devices/${encodeURIComponent(m)}/confirm`, {})))
    showToast(
      lang.value === 'ar' ? `تم تأكيد ${selectedMacs.value.length} جهاز` : `Confirmed ${selectedMacs.value.length} device(s)`,
      'success'
    )
    selectedMacs.value = []
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    bulkBusy.value = false
  }
}

async function runBulkTag() {
  const tag = bulkTagInput.value.trim()
  if (!selectedMacs.value.length || !tag || bulkBusy.value) return
  bulkBusy.value = true
  try {
    const res = await apiPost('/api/devices/bulk-tag', { macs: selectedMacs.value, tags: tag })
    showToast(
      lang.value === 'ar' ? `تم إضافة الوسم لـ ${res.updated} جهاز` : `Tagged ${res.updated} device(s)`,
      'success'
    )
    bulkTagInput.value = ''
    selectedMacs.value = []
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    bulkBusy.value = false
  }
}

async function runBulkDelete() {
  if (!selectedMacs.value.length || bulkBusy.value) return
  const msg = lang.value === 'ar'
    ? `هل تريد حذف ${selectedMacs.value.length} جهاز من قاعدة البيانات نهائياً؟`
    : `Permanently delete ${selectedMacs.value.length} selected device(s)?`
  if (!(await confirmAction({ message: msg, danger: true }))) return
  bulkBusy.value = true
  try {
    const res = await apiPost('/api/devices/bulk-delete', { macs: selectedMacs.value })
    showToast(
      lang.value === 'ar' ? `تم حذف ${res.deleted} جهاز` : `Deleted ${res.deleted} device(s)`,
      'info'
    )
    selectedMacs.value = []
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    bulkBusy.value = false
  }
}

async function handleCsvImport(ev) {
  const file = ev.target.files?.[0]
  if (!file) return
  const fd = new FormData()
  fd.append('file', file)
  try {
    const res = await apiUpload('/api/import/devices', fd)
    showToast(
      lang.value === 'ar'
        ? `تم استيراد ${res.imported ?? 0} وتخطي ${res.skipped ?? 0}`
        : `Imported ${res.imported ?? 0}, skipped ${res.skipped ?? 0}`,
      'success'
    )
    await fetchData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    ev.target.value = ''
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

function closeDrawer() {
  editingDevice.value = null
  revealedPassword.value = ''
  editForm.value.remote_password = ''
  if (route.query.mac) {
    const nextQuery = { ...route.query }
    delete nextQuery.mac
    router.replace({ query: nextQuery })
  }
}

onMounted(async () => {
  await fetchData(false)
  if (route.query.mac) {
    const found = devices.value.find((d) => d.mac_address === route.query.mac)
    if (found) openEditModal(found)
  }
})
watch(() => refreshTick?.value, () => fetchData(false))
watch(
  () => route.query.mac,
  (mac) => {
    if (mac) {
      const found = devices.value.find((d) => d.mac_address === mac)
      if (found) openEditModal(found)
    }
  }
)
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
            <h1 class="font-headline-md text-headline-md text-on-surface">
              {{ t('Subnet Device Inventory') }}
            </h1>
            <p class="font-body-sm text-body-sm text-on-surface-variant">
              {{ t('Live data from SQLite (devices_cache.db)') }}
            </p>
          </div>
          <div class="flex flex-wrap items-center gap-space-xs">
            <button
              v-if="isAdmin"
              type="button"
              @click="runPassiveDiscovery"
              :disabled="runningDiscovery"
              class="flex items-center gap-1 bg-surface-container-low hover:bg-surface-container text-primary font-label-md text-label-md px-space-md py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer disabled:opacity-50"
            >
              <span class="material-symbols-outlined text-[16px]">sensors</span>
              <span>{{ runningDiscovery ? '...' : (lang === 'ar' ? 'اكتشاف mDNS/SSDP' : 'mDNS/SSDP') }}</span>
            </button>

            <label
              v-if="isAdmin"
              class="flex items-center gap-1 bg-surface-container-low hover:bg-surface-container text-on-surface font-label-md text-label-md px-space-md py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer"
            >
              <span class="material-symbols-outlined text-[16px]">upload_file</span>
              <span>{{ lang === 'ar' ? 'استيراد CSV' : 'Import CSV' }}</span>
              <input type="file" accept=".csv" class="hidden" @change="handleCsvImport" />
            </label>

            <label v-if="isAdmin" class="flex items-center gap-1 text-xs text-on-surface-variant px-2 cursor-pointer">
              <input type="checkbox" v-model="includeExportCreds" class="accent-primary" />
              <span>{{ lang === 'ar' ? 'تضمين كلمات المرور' : 'With passwords' }}</span>
            </label>

            <button
              type="button"
              @click="downloadReport('docx')"
              class="flex items-center gap-1 bg-surface-container-low hover:bg-surface-container text-on-surface font-label-md text-label-md px-2.5 py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer"
            >
              <span>DOCX</span>
            </button>
            <button
              type="button"
              @click="downloadReport('xlsx')"
              class="flex items-center gap-1 bg-surface-container-low hover:bg-surface-container text-on-surface font-label-md text-label-md px-2.5 py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer"
            >
              <span>XLSX</span>
            </button>
            <button
              type="button"
              @click="downloadReport('csv')"
              class="flex items-center gap-1 bg-surface-container-low hover:bg-surface-container text-on-surface font-label-md text-label-md px-2.5 py-space-xs rounded-lg transition-colors shadow-sm cursor-pointer"
            >
              <span>CSV</span>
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
              :aria-pressed="activeFilter === tab.key"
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

        <div v-if="isAdmin && selectedMacs.length > 0" class="mb-3 px-4 py-2.5 rounded-xl bg-primary/10 border border-primary/25 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span class="font-semibold text-primary">
            {{ lang === 'ar' ? `تم تحديد ${selectedMacs.length} جهاز` : `${selectedMacs.length} device(s) selected` }}
          </span>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" @click="runBulkConfirm" :disabled="bulkBusy" class="px-2.5 py-1 rounded-lg bg-emerald-100 text-emerald-900 border border-emerald-300 font-semibold cursor-pointer">
              {{ lang === 'ar' ? 'تأكيد المحدد' : 'Confirm' }}
            </button>
            <input
              v-model="bulkTagInput"
              type="text"
              :placeholder="lang === 'ar' ? 'وسم جديد...' : 'Add tag...'"
              class="px-2.5 py-1 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-xs w-28"
            />
            <button type="button" @click="runBulkTag" :disabled="bulkBusy || !bulkTagInput.trim()" class="px-2.5 py-1 rounded-lg bg-primary text-on-primary font-semibold disabled:opacity-40 cursor-pointer">
              {{ lang === 'ar' ? 'إضافة وسم' : 'Tag' }}
            </button>
            <button type="button" @click="runBulkDelete" :disabled="bulkBusy" class="px-2.5 py-1 rounded-lg bg-error/15 text-error border border-error/30 font-semibold cursor-pointer">
              {{ lang === 'ar' ? 'حذف المحدد' : 'Delete' }}
            </button>
            <button type="button" @click="selectedMacs = []" class="px-2 py-1 text-on-surface-variant hover:text-on-surface cursor-pointer">
              {{ lang === 'ar' ? 'إلغاء' : 'Clear' }}
            </button>
          </div>
        </div>

        <InlineError v-if="loadError" :message="loadError" @retry="fetchData()" />

        <div v-if="loading" aria-busy="true" class="py-space-xl text-center text-on-surface-variant font-body-sm flex items-center justify-center gap-2">
          <span class="material-symbols-outlined animate-spin text-[18px]" aria-hidden="true">progress_activity</span>
          <span>{{ lang === 'ar' ? 'جاري التحميل...' : 'Loading devices…' }}</span>
        </div>

        <div v-else class="overflow-x-auto">
          <table class="w-full text-start">
            <thead>
              <tr class="bg-surface-container-low text-on-surface-variant font-label-sm text-label-sm uppercase">
                <th v-if="isAdmin" class="py-space-sm ps-space-md w-8 rounded-s-lg">
                  <input type="checkbox" :checked="allVisibleSelected" @change="toggleSelectAll" :aria-label="lang === 'ar' ? 'تحديد كل الأجهزة' : 'Select all devices'" />
                </th>
                <th class="py-space-sm px-space-md" :class="{ 'rounded-s-lg': !isAdmin }" :aria-sort="sortKey === 'name' ? (sortAsc ? 'ascending' : 'descending') : 'none'">
                  <button type="button" class="flex items-center gap-1 cursor-pointer select-none uppercase" @click="toggleSort('name')">
                    {{ t('State & Host') }}
                    <span v-if="sortKey === 'name'" aria-hidden="true">{{ sortAsc ? '▲' : '▼' }}</span>
                    <span v-if="sortKey === 'name'" class="sr-only">{{ sortAsc ? 'sorted ascending' : 'sorted descending' }}</span>
                  </button>
                </th>
                <th class="py-space-sm px-space-md" :aria-sort="sortKey === 'ip' ? (sortAsc ? 'ascending' : 'descending') : 'none'">
                  <button type="button" class="flex items-center gap-1 cursor-pointer select-none uppercase" @click="toggleSort('ip')">
                    {{ t('IP Address') }}
                    <span v-if="sortKey === 'ip'" aria-hidden="true">{{ sortAsc ? '▲' : '▼' }}</span>
                    <span v-if="sortKey === 'ip'" class="sr-only">{{ sortAsc ? 'sorted ascending' : 'sorted descending' }}</span>
                  </button>
                </th>
                <th class="py-space-sm px-space-md" :aria-sort="sortKey === 'vendor' ? (sortAsc ? 'ascending' : 'descending') : 'none'">
                  <button type="button" class="flex items-center gap-1 cursor-pointer select-none uppercase" @click="toggleSort('vendor')">
                    {{ t('Hardware / OUI') }}
                    <span v-if="sortKey === 'vendor'" aria-hidden="true">{{ sortAsc ? '▲' : '▼' }}</span>
                    <span v-if="sortKey === 'vendor'" class="sr-only">{{ sortAsc ? 'sorted ascending' : 'sorted descending' }}</span>
                  </button>
                </th>
                <th class="py-space-sm px-space-md text-end" :aria-sort="sortKey === 'rtt' ? (sortAsc ? 'ascending' : 'descending') : 'none'">
                  <button type="button" class="flex items-center justify-end gap-1 cursor-pointer select-none uppercase ms-auto" @click="toggleSort('rtt')">
                    {{ t('RTT Latency') }}
                    <span v-if="sortKey === 'rtt'" aria-hidden="true">{{ sortAsc ? '▲' : '▼' }}</span>
                    <span v-if="sortKey === 'rtt'" class="sr-only">{{ sortAsc ? 'sorted ascending' : 'sorted descending' }}</span>
                  </button>
                </th>
                <th class="py-space-sm px-space-md">{{ t('Tags') }}</th>
                <th class="py-space-sm px-space-md text-end rounded-e-lg">{{ t('Actions') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-surface-container-low">
              <tr
                v-for="device in sortedDevices"
                :key="device.mac_address"
                class="hover:bg-surface-container-low/60 transition-colors group"
                :class="{
                  'bg-error-container/10': device.rtt_median !== null && device.rtt_median > 40,
                  'opacity-65': device.status !== 'Online',
                }"
              >
                <td v-if="isAdmin" class="py-space-sm ps-space-md">
                  <input
                    type="checkbox"
                    :checked="selectedMacs.includes(device.mac_address)"
                    @change="toggleSelectOne(device.mac_address)"
                    :aria-label="`Select ${device.mac_address}`"
                  />
                </td>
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
                      <div class="flex items-center gap-1.5">
                        <span class="font-body-md text-body-md font-semibold text-on-surface truncate">
                          {{ device.custom_name || device.presentation_name || device.hostname || device.ip_address || device.mac_address }}
                        </span>
                        <span v-if="device.device_type" class="px-1.5 py-0.5 rounded bg-primary/15 text-primary text-xs font-medium">
                          {{ device.device_type }}
                        </span>
                      </div>
                      <span class="font-label-sm text-label-sm text-on-surface-variant truncate" dir="ltr">
                        {{ device.hostname && (device.custom_name || device.presentation_name) ? device.hostname : device.last_seen }}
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
                      :aria-label="t('Copy IP')"
                      class="opacity-0 group-hover:opacity-100 focus-visible:opacity-100 text-outline hover:text-primary transition-opacity cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[16px]" aria-hidden="true">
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

                <td class="py-space-sm px-space-md text-end tabular-nums" dir="ltr">
                  <div v-if="device.rtt_median !== null" class="flex flex-col items-end gap-1">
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
                  <span v-else class="font-label-sm text-label-sm text-outline">--</span>
                </td>

                <td class="py-space-sm px-space-md text-end">
                  <div class="flex items-center justify-end gap-1">
                    <button
                      v-if="isAdmin && !device.confirmed"
                      type="button"
                      @click="confirmDevice(device)"
                      :title="t('Confirm Device')"
                      :aria-label="t('Confirm Device')"
                      class="p-1 rounded hover:bg-surface-container text-tertiary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]" aria-hidden="true">check_circle</span>
                    </button>
                    <button
                      type="button"
                      @click="openEditModal(device)"
                      :title="t('Edit Name & Credentials')"
                      :aria-label="t('Edit Name & Credentials')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]" aria-hidden="true">{{ isAdmin ? 'edit' : 'visibility' }}</span>
                    </button>
                    <button
                      v-if="device.ip_address"
                      type="button"
                      @click="downloadRdp(device)"
                      :title="t('Download .RDP')"
                      :aria-label="t('Download .RDP')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]" aria-hidden="true">desktop_windows</span>
                    </button>
                    <button
                      v-if="isAdmin"
                      type="button"
                      @click="pingDevice(device)"
                      :title="t('Live Ping')"
                      :aria-label="t('Live Ping')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]" aria-hidden="true">show_chart</span>
                    </button>
                    <button
                      v-if="isAdmin"
                      type="button"
                      @click="sendWol(device)"
                      :title="t('Wake-on-LAN')"
                      :aria-label="t('Wake-on-LAN')"
                      class="p-1 rounded hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
                    >
                      <span class="material-symbols-outlined text-[18px]" aria-hidden="true">power_settings_new</span>
                    </button>
                  </div>
                </td>
              </tr>

              <tr v-if="!filteredDevices.length">
                <td :colspan="isAdmin ? 7 : 6" class="py-space-lg text-center text-on-surface-variant font-body-sm">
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
              <h2 class="font-headline-md text-headline-md text-on-surface">
                {{ t('Subnet Utilization') }}
              </h2>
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
          <h2 class="font-headline-md text-headline-md text-on-surface mb-space-xs">
            {{ t('Vendor Distribution') }}
          </h2>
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

    <!-- Device Detail Drawer -->
    <BaseDialog
      v-if="editingDevice"
      variant="drawer"
      labelledby="device-drawer-title"
      @close="closeDrawer"
    >
      <div class="h-full flex flex-col border-s border-outline-variant/20">
        <div class="flex items-center justify-between p-5 border-b border-outline-variant/20">
          <div>
            <h3 id="device-drawer-title" class="font-headline-md text-headline-md text-on-surface">
              {{ editingDevice.custom_name || editingDevice.presentation_name || editingDevice.hostname || editingDevice.mac_address }}
            </h3>
            <span class="font-data-mono-sm text-data-mono-sm text-on-surface-variant" dir="ltr">
              {{ editingDevice.ip_address || '--' }} · {{ editingDevice.mac_address }} · {{ editingDevice.vendor }}
            </span>
          </div>
          <button type="button" @click="closeDrawer" :aria-label="lang === 'ar' ? 'إغلاق تفاصيل الجهاز' : 'Close device details'" class="text-outline hover:text-on-surface cursor-pointer">
            <span class="material-symbols-outlined" aria-hidden="true">close</span>
          </button>
        </div>

        <!-- Drawer Tabs -->
        <div role="tablist" :aria-label="lang === 'ar' ? 'تفاصيل الجهاز' : 'Device details'" class="flex border-b border-outline-variant/20 px-5 gap-4 text-xs font-semibold">
          <button
            id="drawer-tab-credentials"
            type="button"
            role="tab"
            aria-controls="drawer-panel-credentials"
            :aria-selected="drawerTab === 'credentials'"
            :tabindex="drawerTab === 'credentials' ? 0 : -1"
            @click="drawerTab = 'credentials'"
            @keydown="onDrawerTabKeydown($event, 'credentials')"
            class="py-2.5 border-b-2 transition-colors"
            :class="drawerTab === 'credentials' ? 'border-primary text-primary' : 'border-transparent text-on-surface-variant'"
          >
            {{ lang === 'ar' ? 'البيانات والدخول' : 'Credentials' }}
          </button>
          <button
            id="drawer-tab-asset"
            type="button"
            role="tab"
            aria-controls="drawer-panel-asset"
            :aria-selected="drawerTab === 'asset'"
            :tabindex="drawerTab === 'asset' ? 0 : -1"
            @click="drawerTab = 'asset'"
            @keydown="onDrawerTabKeydown($event, 'asset')"
            class="py-2.5 border-b-2 transition-colors"
            :class="drawerTab === 'asset' ? 'border-primary text-primary' : 'border-transparent text-on-surface-variant'"
          >
            {{ lang === 'ar' ? 'الأصل والعزل' : 'Asset & Quarantine' }}
          </button>
          <button
            id="drawer-tab-history"
            type="button"
            role="tab"
            aria-controls="drawer-panel-history"
            :aria-selected="drawerTab === 'history'"
            :tabindex="drawerTab === 'history' ? 0 : -1"
            @click="drawerTab = 'history'"
            @keydown="onDrawerTabKeydown($event, 'history')"
            class="py-2.5 border-b-2 transition-colors"
            :class="drawerTab === 'history' ? 'border-primary text-primary' : 'border-transparent text-on-surface-variant'"
          >
            {{ lang === 'ar' ? 'السجل والأحداث' : 'History & Events' }}
          </button>
        </div>

        <div class="flex-1 overflow-y-auto p-5 space-y-4">
          <!-- Tab 1: Credentials -->
          <div v-show="drawerTab === 'credentials'" id="drawer-panel-credentials" role="tabpanel" aria-labelledby="drawer-tab-credentials" tabindex="0" class="space-y-3">
            <div>
              <label for="ip-custom-name" class="block text-xs text-on-surface-variant mb-1">{{ t('Custom Name') }}</label>
              <input id="ip-custom-name" v-model="editForm.custom_name" :disabled="!isAdmin" type="text" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-sm" />
            </div>
            <div>
              <label for="ip-remote-user" class="block text-xs text-on-surface-variant mb-1">{{ t('Remote Username') }}</label>
              <input id="ip-remote-user" v-model="editForm.remote_user" :disabled="!isAdmin" type="text" dir="ltr" class="w-full bg-surface-container-low px-3 py-2 rounded-lg font-mono text-sm" />
            </div>
            <div v-if="isAdmin">
              <div class="flex items-center justify-between mb-1">
                <label for="ip-remote-password" class="text-xs text-on-surface-variant">{{ t('Remote Password') }}</label>
                <button type="button" @click="revealPassword" class="text-xs text-primary hover:underline">
                  {{ lang === 'ar' ? 'إظهار كلمة المرور المحفوظة' : 'Reveal stored password' }}
                </button>
              </div>
              <input id="ip-remote-password" v-model="editForm.remote_password" type="password" dir="ltr" :placeholder="t('Leave blank to keep existing password')" class="w-full bg-surface-container-low px-3 py-2 rounded-lg font-mono text-sm" />
              <div v-if="revealedPassword" class="mt-1.5 p-2 rounded bg-amber-50 border border-amber-200 text-xs font-mono text-amber-900 select-all" dir="ltr">
                {{ revealedPassword }}
              </div>
              <div v-if="editingDevice.password_changed_at" class="text-xs text-on-surface-variant mt-1">
                {{ lang === 'ar' ? 'آخر تغيير:' : 'Last rotated:' }} {{ editingDevice.password_changed_at }}
              </div>
            </div>
            <div>
              <label for="ip-tags" class="block text-xs text-on-surface-variant mb-1">{{ t('Tags (comma-separated)') }}</label>
              <input id="ip-tags" v-model="editForm.tags" :disabled="!isAdmin" type="text" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-sm" />
            </div>
            <div>
              <label for="ip-notes" class="block text-xs text-on-surface-variant mb-1">{{ t('Notes') }}</label>
              <textarea id="ip-notes" v-model="editForm.notes" :disabled="!isAdmin" rows="3" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-sm"></textarea>
            </div>
            <div v-if="isAdmin" class="pt-2 flex justify-end">
              <button type="button" @click="saveCredentials" :disabled="savingCredentials" class="px-4 py-2 rounded-lg bg-primary text-on-primary text-xs font-semibold">
                {{ t('Save') }}
              </button>
            </div>
          </div>

          <!-- Tab 2: Asset Lifecycle & Quarantine -->
          <div v-show="drawerTab === 'asset'" id="drawer-panel-asset" role="tabpanel" aria-labelledby="drawer-tab-asset" tabindex="0" class="space-y-3">
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label for="ip-asset-owner" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'المالك' : 'Owner' }}</label>
                <input id="ip-asset-owner" v-model="assetForm.owner" :disabled="!isAdmin" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-xs" />
              </div>
              <div>
                <label for="ip-asset-location" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'الموقع / الغرفة' : 'Location / Room' }}</label>
                <input id="ip-asset-location" v-model="assetForm.location" :disabled="!isAdmin" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-xs" />
              </div>
              <div>
                <label for="ip-asset-tag" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'رمز الأصل' : 'Asset Tag' }}</label>
                <input id="ip-asset-tag" v-model="assetForm.asset_tag" :disabled="!isAdmin" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-xs font-mono" />
              </div>
              <div>
                <label for="ip-asset-warranty" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'انتهاء الضمان' : 'Warranty Expiry' }}</label>
                <input id="ip-asset-warranty" v-model="assetForm.warranty_expiry" :disabled="!isAdmin" type="date" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-xs" />
              </div>
            </div>
            <div>
              <label for="ip-asset-criticality" class="block text-xs text-on-surface-variant mb-1">{{ lang === 'ar' ? 'الأهمية' : 'Criticality' }}</label>
              <select id="ip-asset-criticality" v-model="assetForm.criticality" :disabled="!isAdmin" class="w-full bg-surface-container-low px-3 py-2 rounded-lg text-xs">
                <option value="low">low</option>
                <option value="normal">normal</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </div>
            <div v-if="isAdmin" class="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-outline-variant/20">
              <div class="flex gap-2">
                <button type="button" @click="approveDevice(editingDevice)" class="px-3 py-1.5 rounded-lg bg-emerald-100 text-emerald-800 border border-emerald-300 text-xs font-semibold cursor-pointer">
                  {{ lang === 'ar' ? 'اعتماد (موثوق)' : 'Approve & Trust' }}
                </button>
                <button type="button" @click="quarantineDeviceAction(editingDevice)" class="px-3 py-1.5 rounded-lg bg-error/15 text-error border border-error/30 text-xs font-semibold">
                  {{ lang === 'ar' ? 'عزل الجهاز' : 'Quarantine' }}
                </button>
              </div>
              <button type="button" @click="saveAsset" class="px-4 py-2 rounded-lg bg-primary text-on-primary text-xs font-semibold">
                {{ lang === 'ar' ? 'حفظ الأصل' : 'Save Asset' }}
              </button>
            </div>
          </div>

          <!-- Tab 3: History & Events -->
          <div v-show="drawerTab === 'history'" id="drawer-panel-history" role="tabpanel" aria-labelledby="drawer-tab-history" tabindex="0" class="space-y-4 text-xs">
            <div v-if="editingDevice.identity_services?.length" class="p-3 rounded-lg bg-surface-container-low">
              <div class="font-semibold mb-1">{{ lang === 'ar' ? 'خدمات mDNS / SSDP:' : 'Discovered Services:' }}</div>
              <div class="font-mono text-xs text-on-surface-variant">{{ editingDevice.identity_services.join(', ') }}</div>
            </div>
            <div>
              <div class="font-semibold mb-1.5">{{ lang === 'ar' ? 'سجل عناوين IP' : 'IP History' }}</div>
              <div v-for="ipRow in (deviceDetail?.ips || [])" :key="ipRow.ip_address" class="flex justify-between py-1 border-b border-outline-variant/10 font-mono">
                <span>{{ ipRow.ip_address }}</span>
                <span class="text-on-surface-variant">{{ ipRow.last_seen }}</span>
              </div>
            </div>
            <div>
              <div class="font-semibold mb-1.5">{{ lang === 'ar' ? 'آخر الأحداث' : 'Recent Events' }}</div>
              <div v-for="(ev, idx) in (deviceDetail?.events || []).slice(0, 15)" :key="idx" class="py-1.5 border-b border-outline-variant/10">
                <div class="flex justify-between text-xs text-on-surface-variant">
                  <span>{{ ev.category }}</span>
                  <span class="font-mono">{{ ev.ts }}</span>
                </div>
                <div>{{ ev.message }}</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </BaseDialog>
  </div>
</template>
