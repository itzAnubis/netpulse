<script setup>
import { ref, computed, onMounted, onUnmounted, inject, watch } from 'vue'
import { apiGet, apiPost, apiPut, apiDelete } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'
import { useToast } from '../composables/useToast'
import BaseDialog from '../components/BaseDialog.vue'
import { confirmAction } from '../composables/useConfirm'
import InlineError from '../components/InlineError.vue'

const { isAdmin } = useAuth()
const { lang } = useI18n()
const { showToast } = useToast()
const refreshTick = inject('refreshTick', ref(0))

const loading = ref(true)
const loadError = ref('')
const groups = ref([])
const allDevices = ref([])

// Editor modal state
const editorOpen = ref(false)
const editingGroupId = ref(null)
const savingGroup = ref(false)
const revealedGroupPassword = ref('')
const clearSavedPassword = ref(false)
const memberSearch = ref('')
const memberFilter = ref('all')

const groupForm = ref(emptyGroupForm())

// Custom launch modal state
const customLaunchOpen = ref(false)
const customLaunchGroup = ref(null)
const customLaunchForm = ref({
  browser: 'chrome',
  url_mode: 'structured',
  protocol: 'http',
  target_ip: '',
  target_port: '',
  path: '',
  custom_url: '',
  window_mode: 'normal',
  incognito: false,
  close_existing: false,
  boot_delay_sec: 10,
  wake_timeout_sec: 120,
  macs: [],
})

// Setup script modal state
const setupModalOpen = ref(false)
const setupScriptText = ref('')
const setupFilename = ref('netpulse_target_setup.bat')
const loadingSetupScript = ref(false)

// Add NetPulse user script modal state
const addUserModalOpen = ref(false)
const addUserForm = ref({
  username: 'netpulse',
  password: '',
  hide_from_login: true,
})
const showAddUserPw = ref(false)
const addUserScriptText = ref('')
const addUserFilename = ref('netpulse_add_netpulse.bat')
const loadingAddUserScript = ref(false)

// Execution & results modal state
const execModalOpen = ref(false)
const execRunning = ref(false)
const execTitle = ref('')
const execSubtitle = ref('')
const execResult = ref(null)
const execElapsedSec = ref(0)
const lastExecContext = ref(null)
let execTimer = null

const COLOR_MAP = {
  cyan: {
    badge: 'bg-cyan-500/15 text-cyan-700 border-cyan-500/30',
    accent: 'border-t-cyan-500',
    dot: 'bg-cyan-500',
  },
  blue: {
    badge: 'bg-sky-500/15 text-sky-700 border-sky-500/30',
    accent: 'border-t-sky-500',
    dot: 'bg-sky-500',
  },
  emerald: {
    badge: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
    accent: 'border-t-emerald-500',
    dot: 'bg-emerald-500',
  },
  amber: {
    badge: 'bg-amber-500/15 text-amber-700 border-amber-500/30',
    accent: 'border-t-amber-500',
    dot: 'bg-amber-500',
  },
  rose: {
    badge: 'bg-rose-500/15 text-rose-700 border-rose-500/30',
    accent: 'border-t-rose-500',
    dot: 'bg-rose-500',
  },
  violet: {
    badge: 'bg-violet-500/15 text-violet-700 border-violet-500/30',
    accent: 'border-t-violet-500',
    dot: 'bg-violet-500',
  },
}

function emptyGroupForm() {
  return {
    name: '',
    description: '',
    color: 'cyan',
    default_browser: 'chrome',
    default_url_mode: 'structured',
    default_protocol: 'http',
    default_target_ip: '',
    default_target_port: '',
    default_path: '',
    default_custom_url: '',
    default_window_mode: 'normal',
    default_incognito: false,
    default_close_existing: false,
    default_boot_delay_sec: 10,
    default_wake_timeout_sec: 120,
    remote_user: '',
    remote_password: '',
    macs: [],
  }
}

function colorStyle(color) {
  return COLOR_MAP[color] || COLOR_MAP.cyan
}

function formatGroupUrl(g) {
  if (!g) return ''
  if ((g.default_url_mode || g.url_mode) === 'custom') {
    const raw = String(g.default_custom_url ?? g.custom_url ?? '').trim()
    if (!raw) return ''
    return /^https?:\/\//i.test(raw) ? raw : `http://${raw}`
  }
  const proto = g.default_protocol || g.protocol || 'http'
  const ip = String(g.default_target_ip ?? g.target_ip ?? '').trim()
  if (!ip) return ''
  const portRaw = g.default_target_port ?? g.target_port
  const port = portRaw !== null && portRaw !== undefined && String(portRaw).trim() !== '' ? `:${portRaw}` : ''
  let path = String(g.default_path ?? g.path ?? '').trim()
  if (path && !path.startsWith('/')) path = `/${path}`
  return `${proto}://${ip}${port}${path}`
}

const formUrlPreview = computed(() => formatGroupUrl(groupForm.value))
const customUrlPreview = computed(() => formatGroupUrl(customLaunchForm.value))

const totalMemberCount = computed(() =>
  groups.value.reduce((acc, g) => acc + (g.total_count || 0), 0)
)
const onlineMemberCount = computed(() =>
  groups.value.reduce((acc, g) => acc + (g.online_count || 0), 0)
)

const filteredDevicesForPicker = computed(() => {
  const q = memberSearch.value.trim().toLowerCase()
  return allDevices.value.filter((d) => {
    if (memberFilter.value === 'online' && d.status !== 'Online') return false
    if (!q) return true
    return (
      (d.custom_name || '').toLowerCase().includes(q) ||
      (d.hostname || '').toLowerCase().includes(q) ||
      (d.ip_address || '').toLowerCase().includes(q) ||
      (d.mac_address || '').toLowerCase().includes(q) ||
      (d.tags || '').toLowerCase().includes(q)
    )
  })
})

const failedMacsInResult = computed(() =>
  (execResult.value?.results || []).filter((r) => !r.ok).map((r) => r.mac_address)
)

async function loadData() {
  loading.value = true
  loadError.value = ''
  try {
    const [grpRes, devRes] = await Promise.all([
      apiGet('/api/groups'),
      apiGet('/api/devices'),
    ])
    groups.value = grpRes.groups || []
    allDevices.value = devRes.devices || []
  } catch (err) {
    loadError.value = err.message
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingGroupId.value = null
  revealedGroupPassword.value = ''
  clearSavedPassword.value = false
  memberSearch.value = ''
  memberFilter.value = 'all'
  groupForm.value = emptyGroupForm()
  editorOpen.value = true
}

function openEditModal(g) {
  editingGroupId.value = g.id
  revealedGroupPassword.value = ''
  clearSavedPassword.value = false
  memberSearch.value = ''
  memberFilter.value = 'all'
  groupForm.value = {
    name: g.name || '',
    description: g.description || '',
    color: g.color || 'cyan',
    default_browser: g.default_browser || 'chrome',
    default_url_mode: g.default_url_mode || 'structured',
    default_protocol: g.default_protocol || 'http',
    default_target_ip: g.default_target_ip || '',
    default_target_port: g.default_target_port ?? '',
    default_path: g.default_path || '',
    default_custom_url: g.default_custom_url || '',
    default_window_mode: g.default_window_mode || 'normal',
    default_incognito: Boolean(g.default_incognito),
    default_close_existing: Boolean(g.default_close_existing),
    default_boot_delay_sec: g.default_boot_delay_sec ?? 10,
    default_wake_timeout_sec: g.default_wake_timeout_sec ?? 120,
    remote_user: g.remote_user || '',
    remote_password: '',
    macs: [...(g.member_macs || [])],
  }
  editorOpen.value = true
}

async function revealGroupPassword() {
  if (!editingGroupId.value) return
  try {
    const res = await apiGet(`/api/groups/${editingGroupId.value}/reveal-password`)
    revealedGroupPassword.value = res.remote_password || ''
    if (!revealedGroupPassword.value) {
      showToast(lang.value === 'ar' ? 'لا توجد كلمة مرور محفوظة لهذه المجموعة' : 'No password stored for this group', 'info')
    }
  } catch (err) {
    showToast(err.message, 'error')
  }
}

function toggleMemberMac(mac) {
  const idx = groupForm.value.macs.indexOf(mac)
  if (idx === -1) {
    groupForm.value.macs.push(mac)
  } else {
    groupForm.value.macs.splice(idx, 1)
  }
}

function selectAllFilteredMembers() {
  const current = new Set(groupForm.value.macs)
  for (const d of filteredDevicesForPicker.value) {
    current.add(d.mac_address)
  }
  groupForm.value.macs = Array.from(current)
}

function clearAllMembers() {
  groupForm.value.macs = []
}

async function saveGroup() {
  if (!groupForm.value.name.trim()) {
    showToast(lang.value === 'ar' ? 'يرجى إدخال اسم المجموعة' : 'Please enter a group name', 'warning')
    return
  }
  savingGroup.value = true
  try {
    const f = groupForm.value
    const portVal =
      f.default_target_port !== '' && f.default_target_port !== null
        ? Number(f.default_target_port)
        : null

    let passwordPayload = undefined
    if (editingGroupId.value === null) {
      passwordPayload = f.remote_password || ''
    } else if (clearSavedPassword.value) {
      passwordPayload = ''
    } else if (f.remote_password !== '') {
      passwordPayload = f.remote_password
    } else {
      passwordPayload = null
    }

    const payload = {
      name: f.name.trim(),
      description: f.description.trim(),
      color: f.color,
      default_browser: f.default_browser,
      default_url_mode: f.default_url_mode,
      default_protocol: f.default_protocol,
      default_target_ip: f.default_target_ip.trim(),
      default_target_port: portVal,
      default_path: f.default_path.trim(),
      default_custom_url: f.default_custom_url.trim(),
      default_window_mode: f.default_window_mode,
      default_incognito: Boolean(f.default_incognito),
      default_close_existing: Boolean(f.default_close_existing),
      default_boot_delay_sec: Number(f.default_boot_delay_sec ?? 10),
      default_wake_timeout_sec: Number(f.default_wake_timeout_sec ?? 120),
      remote_user: f.remote_user.trim(),
      remote_password: passwordPayload,
      macs: f.macs,
    }

    if (editingGroupId.value === null) {
      await apiPost('/api/groups', payload)
      showToast(lang.value === 'ar' ? 'تم إنشاء المجموعة بنجاح' : 'PC Group created', 'success')
    } else {
      await apiPut(`/api/groups/${editingGroupId.value}`, payload)
      showToast(lang.value === 'ar' ? 'تم تحديث المجموعة بنجاح' : 'PC Group updated', 'success')
    }
    editorOpen.value = false
    await loadData()
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    savingGroup.value = false
  }
}

async function removeGroup(g) {
  const msg =
    lang.value === 'ar'
      ? `هل تريد حذف مجموعة "${g.name}"؟`
      : `Delete PC group "${g.name}"?`
  if (!(await confirmAction({ message: msg, danger: true }))) return
  try {
    await apiDelete(`/api/groups/${g.id}`)
    showToast(lang.value === 'ar' ? 'تم حذف المجموعة' : 'Group deleted', 'info')
    await loadData()
  } catch (err) {
    showToast(err.message, 'error')
  }
}

function startExecTimer() {
  stopExecTimer()
  execElapsedSec.value = 0
  execTimer = window.setInterval(() => {
    execElapsedSec.value += 1
  }, 1000)
}

function stopExecTimer() {
  if (execTimer) {
    window.clearInterval(execTimer)
    execTimer = null
  }
}

async function runGroupAction(group, mode, overridePayload = {}, macsOverride = null) {
  const isWakeAndLaunch = mode === 'wake-and-launch'
  const isWolOnly = mode === 'wol'
  const isSleep = mode === 'sleep'
  const isShutdown = mode === 'shutdown'

  if (isSleep) {
    const confirmMsg =
      lang.value === 'ar'
        ? `هل تريد وضع جميع أجهزة "${group.name}" في وضع السكون (Sleep)؟`
        : `Put all PCs in "${group.name}" to Sleep?`
    if (!(await confirmAction({ message: confirmMsg, danger: true }))) return
  }

  if (isShutdown) {
    const confirmMsg =
      lang.value === 'ar'
        ? `هل تريد إيقاف تشغيل جميع أجهزة "${group.name}" (Shutdown)؟`
        : `Shut down all PCs in "${group.name}"?`
    if (!(await confirmAction({ message: confirmMsg, danger: true }))) return
  }

  execTitle.value = isWolOnly
    ? `${lang.value === 'ar' ? 'إيقاظ المجموعة (WoL)' : 'Wake Group (WoL)'} · ${group.name}`
    : isSleep
      ? `${lang.value === 'ar' ? 'وضع السكون للمجموعة (Sleep)' : 'Sleep Group'} · ${group.name}`
      : isShutdown
        ? `${lang.value === 'ar' ? 'إيقاف تشغيل المجموعة (Shutdown)' : 'Shutdown Group'} · ${group.name}`
        : isWakeAndLaunch
          ? `${lang.value === 'ar' ? 'إيقاظ وتشغيل المتصفح' : 'Wake & Launch Browser'} · ${group.name}`
          : `${lang.value === 'ar' ? 'تشغيل المتصفح عن بُعد' : 'Open Remote Browser'} · ${group.name}`

  execSubtitle.value = isWolOnly
    ? (lang.value === 'ar' ? 'جاري إرسال حزم Wake-on-LAN إلى أجهزة المجموعة...' : 'Sending Wake-on-LAN magic packets...')
    : isSleep
      ? (lang.value === 'ar' ? 'جاري إرسال أمر السكون (Sleep) إلى أجهزة المجموعة عبر WinRM...' : 'Sending S3 Sleep command to target PCs via WinRM...')
      : isShutdown
        ? (lang.value === 'ar' ? 'جاري إرسال أمر إيقاف التشغيل (Shutdown) إلى أجهزة المجموعة عبر WinRM...' : 'Sending Shutdown command to target PCs via WinRM...')
        : isWakeAndLaunch
          ? (lang.value === 'ar'
              ? 'جاري إيقاظ الأجهزة وانتظار استجابة كل جهاز على حدة ثم تشغيل المتصفح...'
              : 'Waking PCs and polling ping independently per PC before launching browser...')
          : (lang.value === 'ar' ? 'جاري الاتصال بالأجهزة عبر WinRM لتشغيل المتصفح...' : 'Connecting via WinRM to launch browser on target PCs...')

  execResult.value = null
  execRunning.value = true
  execModalOpen.value = true
  startExecTimer()

  const body = { ...overridePayload }
  if (macsOverride) {
    body.macs = macsOverride
  }
  lastExecContext.value = { group, mode, overridePayload }

  try {
    const endpoint = `/api/groups/${group.id}/${mode}`
    const res = await apiPost(endpoint, body)
    execResult.value = res
    if (isWolOnly) {
      showToast(
        lang.value === 'ar'
          ? `تم إرسال حزم الإيقاظ إلى ${res.sent_count}/${res.total} جهاز`
          : `WoL packets sent to ${res.sent_count}/${res.total} PCs`,
        res.sent_count > 0 ? 'success' : 'warning'
      )
    } else {
      const okCount = res.succeeded ?? 0
      const total = res.total ?? 0
      showToast(
        lang.value === 'ar'
          ? `اكتمل التنفيذ: ${okCount}/${total} جهاز بنجاح`
          : `Completed: ${okCount}/${total} PC(s) succeeded`,
        res.failed === 0 ? 'success' : 'warning'
      )
      await loadData()
    }
  } catch (err) {
    execResult.value = {
      ok: false,
      error: err.message,
      total: 0,
      succeeded: 0,
      failed: 0,
      results: [],
    }
    showToast(err.message, 'error')
  } finally {
    execRunning.value = false
    stopExecTimer()
  }
}

async function retryFailed() {
  if (!lastExecContext.value || !failedMacsInResult.value.length) return
  const { group, mode, overridePayload } = lastExecContext.value
  await runGroupAction(group, mode, overridePayload, [...failedMacsInResult.value])
}

async function launchSingleMember(group, member) {
  const url = formatGroupUrl(group)
  if (!url) {
    openCustomLaunchModal(group, [member.mac_address])
    return
  }
  await runGroupAction(group, 'launch-browser', {}, [member.mac_address])
}

function openCustomLaunchModal(group, preselectedMacs = null) {
  customLaunchGroup.value = group
  customLaunchForm.value = {
    browser: group.default_browser || 'chrome',
    url_mode: group.default_url_mode || 'structured',
    protocol: group.default_protocol || 'http',
    target_ip: group.default_target_ip || '',
    target_port: group.default_target_port ?? '',
    path: group.default_path || '',
    custom_url: group.default_custom_url || '',
    window_mode: group.default_window_mode || 'normal',
    incognito: Boolean(group.default_incognito),
    close_existing: Boolean(group.default_close_existing),
    boot_delay_sec: group.default_boot_delay_sec ?? 10,
    wake_timeout_sec: group.default_wake_timeout_sec ?? 120,
    macs: preselectedMacs ? [...preselectedMacs] : [...(group.member_macs || [])],
  }
  customLaunchOpen.value = true
}

function toggleCustomLaunchMac(mac) {
  const idx = customLaunchForm.value.macs.indexOf(mac)
  if (idx === -1) {
    customLaunchForm.value.macs.push(mac)
  } else {
    customLaunchForm.value.macs.splice(idx, 1)
  }
}

async function submitCustomLaunch(mode) {
  if (!customLaunchGroup.value) return
  const f = customLaunchForm.value
  if (!f.macs.length) {
    showToast(lang.value === 'ar' ? 'اختر جهازاً واحداً على الأقل' : 'Select at least one PC', 'warning')
    return
  }
  const portVal =
    f.target_port !== '' && f.target_port !== null ? Number(f.target_port) : null
  const overridePayload = {
    browser: f.browser,
    url_mode: f.url_mode,
    protocol: f.protocol,
    target_ip: f.target_ip.trim(),
    target_port: portVal,
    path: f.path.trim(),
    custom_url: f.custom_url.trim(),
    window_mode: f.window_mode,
    incognito: Boolean(f.incognito),
    close_existing: Boolean(f.close_existing),
    boot_delay_sec: Number(f.boot_delay_sec ?? 10),
    wake_timeout_sec: Number(f.wake_timeout_sec ?? 120),
    macs: [...f.macs],
  }
  const grp = customLaunchGroup.value
  customLaunchOpen.value = false
  await runGroupAction(grp, mode, overridePayload)
}

async function openSetupScriptModal() {
  setupModalOpen.value = true
  if (setupScriptText.value) return
  loadingSetupScript.value = true
  try {
    const res = await apiGet('/api/groups/setup-script')
    setupScriptText.value = res.script || ''
    setupFilename.value = res.filename || 'netpulse_target_setup.bat'
  } catch (err) {
    showToast(err.message, 'error')
  } finally {
    loadingSetupScript.value = false
  }
}

async function copySetupScript() {
  if (!setupScriptText.value) return
  try {
    await navigator.clipboard.writeText(setupScriptText.value)
    showToast(lang.value === 'ar' ? 'تم نسخ سكريبت الإعداد (.bat)' : 'Setup script (.bat) copied to clipboard', 'success')
  } catch {
    showToast(lang.value === 'ar' ? 'تعذر النسخ التلقائي — انسخ النص يدوياً' : 'Clipboard failed — copy manually', 'warning')
  }
}

function downloadSetupScript() {
  if (!setupScriptText.value) return
  const blob = new Blob([setupScriptText.value], { type: 'application/x-bat' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = setupFilename.value || 'netpulse_target_setup.bat'
  a.click()
  URL.revokeObjectURL(url)
}

function closeGroupEditor() {
  editorOpen.value = false
  revealedGroupPassword.value = ''
  groupForm.value.remote_password = ''
}

async function openAddUserModal() {
  addUserModalOpen.value = true
  addUserScriptText.value = ''
  if (addUserForm.value.password) {
    await refreshAddUserScript()
  }
}

async function refreshAddUserScript() {
  if (!addUserForm.value.password) {
    addUserScriptText.value = ''
    showToast(
      lang.value === 'ar' ? 'أدخل كلمة مرور قوية أولاً لتوليد السكريبت' : 'Enter a strong password first to generate the script',
      'warning'
    )
    return
  }
  loadingAddUserScript.value = true
  try {
    const res = await apiPost('/api/groups/add-user-script', {
      username: addUserForm.value.username.trim() || 'netpulse',
      password: addUserForm.value.password,
      hide_from_login: Boolean(addUserForm.value.hide_from_login),
    })
    addUserScriptText.value = res.script || ''
    addUserFilename.value = res.filename || 'netpulse_add_netpulse.bat'
  } catch (err) {
    addUserScriptText.value = ''
    showToast(err.message, 'error')
  } finally {
    loadingAddUserScript.value = false
  }
}

async function copyAddUserScript() {
  if (!addUserScriptText.value) return
  try {
    await navigator.clipboard.writeText(addUserScriptText.value)
    showToast(lang.value === 'ar' ? 'تم نسخ سكريبت إضافة المستخدم (.bat)' : 'Add user script (.bat) copied', 'success')
  } catch {
    showToast(lang.value === 'ar' ? 'تعذر النسخ التلقائي — انسخ النص يدوياً' : 'Clipboard failed — copy manually', 'warning')
  }
}

function downloadAddUserScript() {
  if (!addUserScriptText.value) return
  const blob = new Blob([addUserScriptText.value], { type: 'application/x-bat' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = addUserFilename.value || 'netpulse_add_netpulse.bat'
  a.click()
  URL.revokeObjectURL(url)
}

function stageBadge(resRow) {
  if (resRow.ok) {
    if (resRow.stage === 'sleeping') {
      return {
        label: lang.value === 'ar' ? 'تم وضع السكون' : 'Sleeping',
        cls: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
      }
    }
    if (resRow.stage === 'shutting_down') {
      return {
        label: lang.value === 'ar' ? 'جاري إيقاف التشغيل' : 'Shutting Down',
        cls: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
      }
    }
    return {
      label: lang.value === 'ar' ? 'تم التشغيل' : 'Launched',
      cls: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
    }
  }
  const st = resRow.stage
  if (st === 'wake_timeout') {
    return { label: lang.value === 'ar' ? 'انتهت مهلة الإيقاظ' : 'Wake Timeout', cls: 'bg-amber-500/15 text-amber-700 border-amber-500/30' }
  }
  if (st === 'missing_credentials') {
    return { label: lang.value === 'ar' ? 'بيانات الدخول مفقودة' : 'No Credentials', cls: 'bg-error/15 text-error border-error/30' }
  }
  if (st === 'no_ip') {
    return { label: lang.value === 'ar' ? 'بدون عنوان IP' : 'No IP', cls: 'bg-surface-container-highest text-on-surface-variant border-outline-variant/40' }
  }
  return { label: lang.value === 'ar' ? 'فشل التشغيل' : 'Failed', cls: 'bg-error/15 text-error border-error/30' }
}

watch(refreshTick, () => {
  loadData()
})

onMounted(loadData)
onUnmounted(stopExecTimer)
</script>

<template>
  <div class="py-space-lg space-y-gutter">
    <!-- Header & Primary Controls -->
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <span class="font-label-sm text-label-sm uppercase tracking-wider text-tertiary font-semibold">
          {{ lang === 'ar' ? 'إدارة المعامل والمجموعات عن بُعد' : 'Lab & Fleet Orchestration' }}
        </span>
        <h1 class="font-headline-lg text-headline-lg text-on-surface mt-0.5">
          {{ lang === 'ar' ? 'مجموعات الأجهزة (PC Groups)' : 'PC Groups & Remote Launch' }}
        </h1>
        <p class="font-body-sm text-body-sm text-on-surface-variant mt-1">
          {{
            lang === 'ar'
              ? 'اجمع الأجهزة لتشغيلها عبر Wake-on-LAN أو فتح Chrome / Edge على عنوان IP ومنفذ محدد عن بُعد.'
              : 'Organize PCs into groups to trigger Wake-on-LAN, open Chrome/Edge at a specific IP & port, or run async Wake & Launch.'
          }}
        </p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <button
          v-if="isAdmin"
          type="button"
          @click="openAddUserModal"
          class="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/50 text-on-surface hover:bg-surface-container font-label-md text-label-md shadow-xs transition-colors cursor-pointer"
        >
          <span class="material-symbols-outlined text-[18px] text-tertiary">person_add</span>
          <span>{{ lang === 'ar' ? 'إضافة مستخدم NetPulse (.bat)' : 'Add NetPulse User' }}</span>
        </button>

        <button
          type="button"
          @click="openSetupScriptModal"
          class="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/50 text-on-surface hover:bg-surface-container font-label-md text-label-md shadow-xs transition-colors cursor-pointer"
        >
          <span class="material-symbols-outlined text-[18px] text-primary">terminal</span>
          <span>{{ lang === 'ar' ? 'نسخ سكريبت تهيئة الأجهزة (.bat)' : 'Copy Setup Script (.bat)' }}</span>
        </button>

        <button
          v-if="isAdmin"
          type="button"
          @click="openCreateModal"
          class="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-primary text-on-primary hover:bg-secondary font-label-md text-label-md shadow-sm transition-colors cursor-pointer"
        >
          <span class="material-symbols-outlined text-[18px]">add_circle</span>
          <span>{{ lang === 'ar' ? 'مجموعة جديدة' : 'New PC Group' }}</span>
        </button>
      </div>
    </div>

    <InlineError v-if="loadError" :message="loadError" @retry="loadData" />

    <!-- Summary KPI Strip -->
    <div class="grid grid-cols-1 sm:grid-cols-3 gap-gutter">
      <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-md flex items-center justify-between">
        <div>
          <span class="font-label-sm text-label-sm text-on-surface-variant uppercase">
            {{ lang === 'ar' ? 'إجمالي المجموعات' : 'Total Groups' }}
          </span>
          <div class="font-headline-lg text-headline-lg text-on-surface mt-1" dir="ltr">
            {{ groups.length }}
          </div>
        </div>
        <div class="h-10 w-10 rounded-lg bg-primary-container/15 text-primary flex items-center justify-center">
          <span class="material-symbols-outlined text-[22px]">workspaces</span>
        </div>
      </div>

      <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-md flex items-center justify-between">
        <div>
          <span class="font-label-sm text-label-sm text-on-surface-variant uppercase">
            {{ lang === 'ar' ? 'الأجهزة المضافة للمجموعات' : 'Grouped PCs' }}
          </span>
          <div class="font-headline-lg text-headline-lg text-on-surface mt-1" dir="ltr">
            {{ totalMemberCount }}
          </div>
        </div>
        <div class="h-10 w-10 rounded-lg bg-secondary/15 text-secondary flex items-center justify-center">
          <span class="material-symbols-outlined text-[22px]">devices</span>
        </div>
      </div>

      <div class="bg-surface-container-lowest rounded-xl shadow-sm p-space-md flex items-center justify-between">
        <div>
          <span class="font-label-sm text-label-sm text-on-surface-variant uppercase">
            {{ lang === 'ar' ? 'الأجهزة المتصلة الآن' : 'Online Grouped PCs' }}
          </span>
          <div class="font-headline-lg text-headline-lg text-tertiary mt-1" dir="ltr">
            {{ onlineMemberCount }} / {{ totalMemberCount }}
          </div>
        </div>
        <div class="h-10 w-10 rounded-lg bg-emerald-500/15 text-emerald-700 flex items-center justify-center">
          <span class="material-symbols-outlined text-[22px]">wifi_tethering</span>
        </div>
      </div>
    </div>

    <!-- Loading / Empty State -->
    <div v-if="loading" class="bg-surface-container-lowest rounded-xl shadow-sm p-space-xl text-center text-on-surface-variant">
      {{ lang === 'ar' ? 'جاري تحميل المجموعات...' : 'Loading PC groups...' }}
    </div>

    <div
      v-else-if="!groups.length"
      class="bg-surface-container-lowest rounded-xl shadow-sm p-space-xl text-center space-y-3"
    >
      <div class="h-12 w-12 rounded-full bg-primary-container/15 text-primary flex items-center justify-center mx-auto">
        <span class="material-symbols-outlined text-[28px]">devices</span>
      </div>
      <h2 class="font-headline-md text-headline-md text-on-surface">
        {{ lang === 'ar' ? 'لا توجد مجموعات أجهزة بعد' : 'No PC Groups Created Yet' }}
      </h2>
      <p class="font-body-sm text-body-sm text-on-surface-variant max-w-lg mx-auto">
        {{
          lang === 'ar'
            ? 'أنشئ مجموعة للأجهزة (مثل: معمل 1 أو شاشات العرض) لإيقاظها جميعاً أو فتح رابط IP:Port محدد في Chrome أو Edge بضغطة واحدة.'
            : 'Create a group (e.g. Lab 1 or Kiosk Screens) to wake all PCs via WoL or open a specific IP:Port URL in Chrome or Edge.'
        }}
      </p>
      <button
        v-if="isAdmin"
        type="button"
        @click="openCreateModal"
        class="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-primary text-on-primary hover:bg-secondary font-label-md text-label-md cursor-pointer"
      >
        <span class="material-symbols-outlined text-[18px]">add</span>
        <span>{{ lang === 'ar' ? 'إنشاء أول مجموعة' : 'Create First Group' }}</span>
      </button>
    </div>

    <!-- Group Cards Grid -->
    <div v-else class="grid grid-cols-1 xl:grid-cols-2 gap-gutter">
      <div
        v-for="g in groups"
        :key="g.id"
        class="bg-surface-container-lowest rounded-xl shadow-sm border border-outline-variant/25 border-t-4 p-space-lg flex flex-col justify-between gap-4"
        :class="colorStyle(g.color).accent"
      >
        <!-- Card Header -->
        <div class="space-y-3">
          <div class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <span class="w-2.5 h-2.5 rounded-full shrink-0" :class="colorStyle(g.color).dot"></span>
                <h2 class="font-headline-md text-headline-md text-on-surface truncate">
                  {{ g.name }}
                </h2>
                <span
                  class="px-2 py-0.5 rounded-full text-xs font-semibold border"
                  :class="colorStyle(g.color).badge"
                  dir="ltr"
                >
                  {{ g.online_count }} / {{ g.total_count }} {{ lang === 'ar' ? 'متصل' : 'Online' }}
                </span>
              </div>
              <p v-if="g.description" class="font-body-sm text-body-sm text-on-surface-variant mt-1">
                {{ g.description }}
              </p>
            </div>

            <div v-if="isAdmin" class="flex items-center gap-1 shrink-0">
              <button
                type="button"
                @click="openEditModal(g)"
                :title="lang === 'ar' ? 'تعديل المجموعة' : 'Edit Group'"
                :aria-label="lang === 'ar' ? 'تعديل المجموعة' : 'Edit group'"
                class="p-1.5 rounded-lg hover:bg-surface-container text-on-surface-variant hover:text-primary transition-colors cursor-pointer"
              >
                <span class="material-symbols-outlined text-[18px]" aria-hidden="true">edit</span>
              </button>
              <button
                type="button"
                @click="removeGroup(g)"
                :title="lang === 'ar' ? 'حذف المجموعة' : 'Delete Group'"
                :aria-label="lang === 'ar' ? 'حذف المجموعة' : 'Delete group'"
                class="p-1.5 rounded-lg hover:bg-error/15 text-on-surface-variant hover:text-error transition-colors cursor-pointer"
              >
                <span class="material-symbols-outlined text-[18px]" aria-hidden="true">delete</span>
              </button>
            </div>
          </div>

          <!-- Default Launch Config & Shared Creds Pill Bar -->
          <div class="p-3 rounded-lg bg-surface-container-low space-y-2">
            <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div class="flex flex-wrap items-center gap-2">
                <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-container-lowest border border-outline-variant/40 font-semibold text-on-surface">
                  <span class="material-symbols-outlined text-[14px] text-primary">open_in_browser</span>
                  {{ g.default_browser === 'edge' ? 'Microsoft Edge' : g.default_browser === 'ie' ? 'Internet Explorer' : 'Google Chrome' }}
                </span>

                <span
                  v-if="formatGroupUrl(g)"
                  class="font-data-mono text-data-mono-sm text-primary font-semibold break-all"
                  dir="ltr"
                >
                  {{ formatGroupUrl(g) }}
                </span>
                <span v-else class="text-on-surface-variant italic">
                  {{ lang === 'ar' ? 'لم يُحدد رابط افتراضي بعد' : 'No default URL set' }}
                </span>
              </div>

              <span
                class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium"
                :class="
                  g.has_credentials
                    ? 'bg-emerald-500/15 text-emerald-700'
                    : 'bg-surface-container text-on-surface-variant'
                "
              >
                <span class="material-symbols-outlined text-[13px]">
                  {{ g.has_credentials ? 'key' : 'person_off' }}
                </span>
                {{
                  g.has_credentials
                    ? (lang === 'ar' ? 'بيانات دخول مشتركة محفوظة' : 'Shared Credentials Saved')
                    : (lang === 'ar' ? 'اعتماد بيانات كل جهاز' : 'Per-PC Credentials Only')
                }}
              </span>
            </div>

            <div class="flex flex-wrap items-center gap-1.5 text-xs text-on-surface-variant">
              <span class="px-1.5 py-0.5 rounded bg-surface-container">
                {{ lang === 'ar' ? 'الوضع:' : 'Mode:' }} {{ g.default_window_mode }}
              </span>
              <span v-if="g.default_incognito" class="px-1.5 py-0.5 rounded bg-surface-container">
                {{ g.default_browser === 'chrome' ? 'Incognito' : 'InPrivate' }}
              </span>
              <span v-if="g.default_close_existing" class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-800">
                {{ lang === 'ar' ? 'إغلاق النوافذ السابقة' : 'Close Existing' }}
              </span>
              <span class="px-1.5 py-0.5 rounded bg-surface-container" dir="ltr">
                Boot +{{ g.default_boot_delay_sec }}s · Timeout {{ g.default_wake_timeout_sec }}s
              </span>
            </div>
          </div>

          <!-- Member PCs Pills -->
          <div>
            <div class="text-xs font-semibold uppercase tracking-wider text-on-surface-variant mb-1.5">
              {{ lang === 'ar' ? 'الأجهزة الأعضاء' : 'Member PCs' }} ({{ g.total_count }})
            </div>
            <div v-if="!g.members.length" class="text-xs text-on-surface-variant italic">
              {{ lang === 'ar' ? 'لا توجد أجهزة مضافة لهذه المجموعة.' : 'No PCs assigned to this group yet.' }}
            </div>
            <div v-else class="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto pe-1">
              <div
                v-for="m in g.members"
                :key="m.mac_address"
                class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-surface-container-low border border-outline-variant/30 text-xs"
              >
                <span
                  class="w-2 h-2 rounded-full shrink-0"
                  :class="m.status === 'Online' ? 'bg-emerald-500' : 'bg-outline-variant'"
                ></span>
                <span class="font-medium text-on-surface max-w-[140px] truncate">
                  {{ m.custom_name || m.hostname || m.mac_address }}
                </span>
                <span class="font-data-mono text-xs text-on-surface-variant" dir="ltr">
                  {{ m.current_ip || '--' }}
                </span>
                <span
                  v-if="m.has_device_credentials"
                  :title="lang === 'ar' ? 'يستخدم بيانات دخول خاصة بالجهاز' : 'Has per-device credentials override'"
                  class="material-symbols-outlined text-[13px] text-primary"
                >
                  passkey
                </span>
                <button
                  v-if="isAdmin && m.current_ip"
                  type="button"
                  @click="launchSingleMember(g, m)"
                  :title="lang === 'ar' ? 'تشغيل المتصفح على هذا الجهاز فقط' : 'Launch browser on this PC only'"
                  class="p-0.5 rounded hover:bg-primary-container/20 text-primary cursor-pointer"
                >
                  <span class="material-symbols-outlined text-[14px]">launch</span>
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- Primary Action Bar -->
        <div v-if="isAdmin" class="pt-3 border-t border-outline-variant/25 flex flex-wrap items-center gap-2">
          <button
            type="button"
            :disabled="!g.total_count"
            @click="runGroupAction(g, 'wol')"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px] text-primary">power_settings_new</span>
            <span>{{ lang === 'ar' ? 'إيقاظ الكل (WoL)' : 'Wake All (WoL)' }}</span>
          </button>

          <button
            type="button"
            :disabled="!g.total_count"
            @click="runGroupAction(g, 'sleep')"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px] text-amber-600">bedtime</span>
            <span>{{ lang === 'ar' ? 'سكون الكل' : 'Sleep All' }}</span>
          </button>

          <button
            type="button"
            :disabled="!g.total_count"
            @click="runGroupAction(g, 'shutdown')"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-error/10 hover:bg-error/20 text-error text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">power_off</span>
            <span>{{ lang === 'ar' ? 'إيقاف الكل' : 'Shutdown All' }}</span>
          </button>

          <button
            type="button"
            :disabled="!g.total_count || !formatGroupUrl(g)"
            @click="runGroupAction(g, 'launch-browser')"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary hover:bg-secondary text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">open_in_browser</span>
            <span>{{ lang === 'ar' ? 'فتح المتصفح' : 'Open Browser' }}</span>
          </button>

          <button
            type="button"
            :disabled="!g.total_count || !formatGroupUrl(g)"
            @click="runGroupAction(g, 'wake-and-launch')"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-tertiary text-on-tertiary hover:opacity-90 text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">rocket_launch</span>
            <span>{{ lang === 'ar' ? 'إيقاظ وتشغيل' : 'Wake & Launch' }}</span>
          </button>

          <button
            type="button"
            :disabled="!g.total_count"
            @click="openCustomLaunchModal(g)"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-outline-variant/50 hover:bg-surface-container text-on-surface text-xs font-semibold disabled:opacity-40 transition-colors cursor-pointer ms-auto"
          >
            <span class="material-symbols-outlined text-[16px]">tune</span>
            <span>{{ lang === 'ar' ? 'تشغيل مخصص...' : 'Custom Launch...' }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Create / Edit Group Modal -->
    <BaseDialog
      v-if="editorOpen"
      size="3xl"
      :scroll="false"
      :title="lang === 'ar' ? 'محرر مجموعة الأجهزة' : 'PC group editor'"
      @close="closeGroupEditor"
    >
      <div class="rounded-2xl border border-outline-variant/30 max-h-[85dvh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-6 py-4 border-b border-outline-variant/20">
          <h3 class="font-headline-md text-headline-md text-on-surface">
            {{
              editingGroupId === null
                ? (lang === 'ar' ? 'إنشاء مجموعة أجهزة جديدة' : 'Create New PC Group')
                : (lang === 'ar' ? 'تعديل مجموعة الأجهزة' : 'Edit PC Group')
            }}
          </h3>
          <button
            type="button"
            @click="closeGroupEditor"
            aria-label="Close group editor"
            class="p-1 rounded-lg hover:bg-surface-container text-on-surface-variant cursor-pointer"
          >
            <span class="material-symbols-outlined text-[20px]" aria-hidden="true">close</span>
          </button>
        </div>

        <div class="p-6 overflow-y-auto space-y-6">
          <!-- Basic Info -->
          <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div class="md:col-span-2">
              <label for="group-name" class="block text-xs font-semibold text-on-surface-variant mb-1">
                {{ lang === 'ar' ? 'اسم المجموعة *' : 'Group Name *' }}
              </label>
              <input
                id="group-name"
                v-model="groupForm.name"
                type="text"
                :placeholder="lang === 'ar' ? 'مثال: معمل الحاسوب 1' : 'e.g. Computer Lab 1'"
                class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div>
              <label class="block text-xs font-semibold text-on-surface-variant mb-1">
                {{ lang === 'ar' ? 'لون البطاقة' : 'Badge Color' }}
              </label>
              <div class="flex items-center gap-2 pt-1.5">
                <button
                  v-for="c in ['cyan', 'blue', 'emerald', 'amber', 'rose', 'violet']"
                  :key="c"
                  type="button"
                  @click="groupForm.color = c"
                  :aria-label="`${c} badge color`"
                  :aria-pressed="groupForm.color === c"
                  class="w-6 h-6 rounded-full cursor-pointer transition-transform"
                  :class="[
                    colorStyle(c).dot,
                    groupForm.color === c ? 'ring-2 ring-offset-2 ring-on-surface scale-110' : 'opacity-65 hover:opacity-100',
                  ]"
                ></button>
              </div>
            </div>

            <div class="md:col-span-3">
              <label for="group-description" class="block text-xs font-semibold text-on-surface-variant mb-1">
                {{ lang === 'ar' ? 'الوصف' : 'Description' }}
              </label>
              <input
                id="group-description"
                v-model="groupForm.description"
                type="text"
                :placeholder="lang === 'ar' ? 'وصف اختياري للمجموعة...' : 'Optional notes about this lab or group...'"
                class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm text-on-surface focus:outline-none focus:border-primary"
              />
            </div>
          </div>

          <!-- Shared Credentials -->
          <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/25 space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h4 class="text-sm font-semibold text-on-surface flex items-center gap-1.5">
                  <span class="material-symbols-outlined text-[18px] text-primary">key</span>
                  {{ lang === 'ar' ? 'بيانات الدخول المشتركة للمجموعة (Windows)' : 'Group Shared Windows Credentials (Fallback)' }}
                </h4>
                <p class="text-xs text-on-surface-variant">
                  {{
                    lang === 'ar'
                      ? 'تُستخدم تلقائياً لأجهزة المجموعة ما لم يكن للجهاز اسم مستخدم وكلمة مرور مخصصة.'
                      : 'Used for WinRM remote browser launch unless an individual device specifies its own credentials.'
                  }}
                </p>
              </div>
              <button
                v-if="editingGroupId !== null"
                type="button"
                @click="revealGroupPassword"
                class="text-xs font-semibold text-primary hover:underline cursor-pointer"
              >
                {{ lang === 'ar' ? 'إظهار كلمة المرور المحفوظة' : 'Reveal Saved Password' }}
              </button>
            </div>

            <div v-if="revealedGroupPassword" class="px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs flex items-center justify-between">
              <span class="text-on-surface-variant">{{ lang === 'ar' ? 'كلمة المرور المحفوظة:' : 'Saved Password:' }}</span>
              <code class="font-data-mono text-on-surface select-all" dir="ltr">{{ revealedGroupPassword }}</code>
            </div>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label for="group-remote-user" class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'اسم المستخدم (Local / Domain Admin)' : 'Windows Username' }}
                </label>
                <input
                  id="group-remote-user"
                  v-model="groupForm.remote_user"
                  type="text"
                  dir="ltr"
                  placeholder="Administrator"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div>
                <label for="group-remote-password" class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'كلمة المرور' : 'Windows Password' }}
                </label>
                <input
                  id="group-remote-password"
                  v-model="groupForm.remote_password"
                  type="password"
                  dir="ltr"
                  :disabled="clearSavedPassword"
                  :placeholder="
                    editingGroupId !== null
                      ? (lang === 'ar' ? 'اتركه فارغاً للاحتفاظ بالحالية' : 'Leave blank to keep existing')
                      : ''
                  "
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm text-on-surface focus:outline-none focus:border-primary disabled:opacity-50"
                />
                <label v-if="editingGroupId !== null" class="inline-flex items-center gap-1.5 mt-1.5 text-xs text-on-surface-variant cursor-pointer">
                  <input v-model="clearSavedPassword" type="checkbox" class="rounded" />
                  <span>{{ lang === 'ar' ? 'مسح كلمة المرور المحفوظة' : 'Clear saved password' }}</span>
                </label>
              </div>
            </div>
          </div>

          <!-- Default Browser & URL Configuration -->
          <div class="p-4 rounded-xl bg-surface-container-low border border-outline-variant/25 space-y-4">
            <h4 class="text-sm font-semibold text-on-surface flex items-center gap-1.5">
              <span class="material-symbols-outlined text-[18px] text-primary">open_in_browser</span>
              {{ lang === 'ar' ? 'إعدادات المتصفح والرابط الافتراضية' : 'Default Browser & Target URL' }}
            </h4>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'المتصفح' : 'Browser' }}
                </label>
                <div class="grid grid-cols-3 gap-2">
                  <button
                    type="button"
                    @click="groupForm.default_browser = 'chrome'"
                    :aria-pressed="groupForm.default_browser === 'chrome'"
                    class="py-2 px-2 rounded-lg border text-xs font-semibold cursor-pointer transition-colors"
                    :class="
                      groupForm.default_browser === 'chrome'
                        ? 'bg-primary text-on-primary border-primary'
                        : 'bg-surface-container-lowest text-on-surface border-outline-variant/40'
                    "
                  >
                    Chrome
                  </button>
                  <button
                    type="button"
                    @click="groupForm.default_browser = 'edge'"
                    :aria-pressed="groupForm.default_browser === 'edge'"
                    class="py-2 px-2 rounded-lg border text-xs font-semibold cursor-pointer transition-colors"
                    :class="
                      groupForm.default_browser === 'edge'
                        ? 'bg-primary text-on-primary border-primary'
                        : 'bg-surface-container-lowest text-on-surface border-outline-variant/40'
                    "
                  >
                    Edge
                  </button>
                  <button
                    type="button"
                    @click="groupForm.default_browser = 'ie'"
                    :aria-pressed="groupForm.default_browser === 'ie'"
                    class="py-2 px-2 rounded-lg border text-xs font-semibold cursor-pointer transition-colors"
                    :class="
                      groupForm.default_browser === 'ie'
                        ? 'bg-primary text-on-primary border-primary'
                        : 'bg-surface-container-lowest text-on-surface border-outline-variant/40'
                    "
                  >
                    Explorer (IE)
                  </button>
                </div>
              </div>

              <div>
                <label class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'طريقة إدخال الرابط' : 'URL Input Mode' }}
                </label>
                <div class="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    @click="groupForm.default_url_mode = 'structured'"
                    :aria-pressed="groupForm.default_url_mode === 'structured'"
                    class="py-2 px-3 rounded-lg border text-xs font-semibold cursor-pointer transition-colors"
                    :class="
                      groupForm.default_url_mode === 'structured'
                        ? 'bg-primary text-on-primary border-primary'
                        : 'bg-surface-container-lowest text-on-surface border-outline-variant/40'
                    "
                  >
                    IP + Port
                  </button>
                  <button
                    type="button"
                    @click="groupForm.default_url_mode = 'custom'"
                    :aria-pressed="groupForm.default_url_mode === 'custom'"
                    class="py-2 px-3 rounded-lg border text-xs font-semibold cursor-pointer transition-colors"
                    :class="
                      groupForm.default_url_mode === 'custom'
                        ? 'bg-primary text-on-primary border-primary'
                        : 'bg-surface-container-lowest text-on-surface border-outline-variant/40'
                    "
                  >
                    {{ lang === 'ar' ? 'رابط كامل' : 'Full URL' }}
                  </button>
                </div>
              </div>
            </div>

            <!-- Structured URL Inputs -->
            <div v-if="groupForm.default_url_mode === 'structured'" class="grid grid-cols-12 gap-2" dir="ltr">
              <div class="col-span-3 sm:col-span-2">
                <label for="group-url-protocol" class="block text-xs font-semibold text-on-surface-variant mb-1">Protocol</label>
                <select
                  id="group-url-protocol"
                  v-model="groupForm.default_protocol"
                  class="w-full px-2.5 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm text-on-surface"
                >
                  <option value="http">http</option>
                  <option value="https">https</option>
                </select>
              </div>
              <div class="col-span-9 sm:col-span-5">
                <label for="group-url-ip" class="block text-xs font-semibold text-on-surface-variant mb-1">IP / Host</label>
                <input
                  id="group-url-ip"
                  v-model="groupForm.default_target_ip"
                  type="text"
                  placeholder="192.168.1.50"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm font-data-mono text-on-surface"
                />
              </div>
              <div class="col-span-4 sm:col-span-2">
                <label for="group-url-port" class="block text-xs font-semibold text-on-surface-variant mb-1">Port</label>
                <input
                  id="group-url-port"
                  v-model="groupForm.default_target_port"
                  type="number"
                  min="1"
                  max="65535"
                  placeholder="8080"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm font-data-mono text-on-surface"
                />
              </div>
              <div class="col-span-8 sm:col-span-3">
                <label for="group-url-path" class="block text-xs font-semibold text-on-surface-variant mb-1">Path</label>
                <input
                  id="group-url-path"
                  v-model="groupForm.default_path"
                  type="text"
                  placeholder="/exam"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm font-data-mono text-on-surface"
                />
              </div>
            </div>

            <!-- Custom Full URL Input -->
            <div v-else dir="ltr">
              <label for="group-url-full" class="block text-xs font-semibold text-on-surface-variant mb-1">Full Target URL</label>
              <input
                id="group-url-full"
                v-model="groupForm.default_custom_url"
                type="text"
                placeholder="https://portal.local:8443/login?lab=1"
                class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm font-data-mono text-on-surface"
              />
            </div>

            <div v-if="formUrlPreview" class="px-3 py-1.5 rounded-lg bg-surface-container text-xs flex items-center gap-2" dir="ltr">
              <span class="font-semibold text-on-surface-variant">Preview:</span>
              <code class="font-data-mono text-primary font-semibold break-all">{{ formUrlPreview }}</code>
            </div>

            <!-- Window Mode, Flags & Timing -->
            <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'وضع النافذة' : 'Window Mode' }}
                </label>
                <select
                  v-model="groupForm.default_window_mode"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm text-on-surface"
                >
                  <option value="normal">{{ lang === 'ar' ? 'نافذة عادية' : 'Normal Window' }}</option>
                  <option value="kiosk">{{ lang === 'ar' ? 'وضع Kiosk (شاشة مقفلة)' : 'Kiosk Mode (--kiosk)' }}</option>
                  <option value="fullscreen">{{ lang === 'ar' ? 'ملء الشاشة' : 'Fullscreen (--start-fullscreen)' }}</option>
                  <option value="app">{{ lang === 'ar' ? 'وضع تطبيق (--app)' : 'App Mode (--app)' }}</option>
                </select>
              </div>

              <div>
                <label for="group-boot-delay" class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'انتظار بعد الإقلاع (ثانية)' : 'Shell Boot Delay (sec)' }}
                </label>
                <input
                  id="group-boot-delay"
                  v-model.number="groupForm.default_boot_delay_sec"
                  type="number"
                  min="0"
                  max="120"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm text-on-surface"
                />
              </div>

              <div>
                <label for="group-wake-timeout" class="block text-xs font-semibold text-on-surface-variant mb-1">
                  {{ lang === 'ar' ? 'أقصى مهلة للإيقاظ (ثانية)' : 'Max Wake Timeout (sec)' }}
                </label>
                <input
                  id="group-wake-timeout"
                  v-model.number="groupForm.default_wake_timeout_sec"
                  type="number"
                  min="10"
                  max="600"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-outline-variant/40 text-sm text-on-surface"
                />
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-5 pt-1 text-xs text-on-surface">
              <label class="inline-flex items-center gap-2 cursor-pointer">
                <input v-model="groupForm.default_incognito" type="checkbox" class="rounded" />
                <span>
                  {{
                    groupForm.default_browser === 'chrome'
                      ? (lang === 'ar' ? 'تصفح متخفي (Incognito)' : 'Incognito Mode (--incognito)')
                      : (lang === 'ar' ? 'تصفح خاص (InPrivate)' : 'InPrivate Mode')
                  }}
                </span>
              </label>

              <label class="inline-flex items-center gap-2 cursor-pointer">
                <input v-model="groupForm.default_close_existing" type="checkbox" class="rounded" />
                <span>
                  {{ lang === 'ar' ? 'إغلاق نوافذ المتصفح المفتوحة مسبقاً قبل التشغيل' : 'Close existing Chrome/Edge windows before launching' }}
                </span>
              </label>
            </div>
          </div>

          <!-- Member PCs Multi-Select -->
          <div class="space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h4 class="text-sm font-semibold text-on-surface">
                {{ lang === 'ar' ? 'اختر أجهزة المجموعة' : 'Select Group PCs' }} ({{ groupForm.macs.length }})
              </h4>
              <div class="flex items-center gap-2">
                <button
                  type="button"
                  @click="selectAllFilteredMembers"
                  class="px-2.5 py-1 rounded bg-surface-container hover:bg-surface-container-high text-xs font-semibold text-primary cursor-pointer"
                >
                  {{ lang === 'ar' ? 'تحديد المفلتر' : 'Select Filtered' }}
                </button>
                <button
                  type="button"
                  @click="clearAllMembers"
                  class="px-2.5 py-1 rounded bg-surface-container hover:bg-surface-container-high text-xs font-semibold text-on-surface-variant cursor-pointer"
                >
                  {{ lang === 'ar' ? 'إلغاء الكل' : 'Clear' }}
                </button>
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-2">
              <input
                v-model="memberSearch"
                type="text"
                :placeholder="lang === 'ar' ? 'بحث بالاسم، IP، MAC أو الوسم...' : 'Search by name, IP, MAC, or tag...'"
                class="flex-1 min-w-[200px] px-3 py-1.5 rounded-lg bg-surface-container-low border border-outline-variant/40 text-xs text-on-surface"
              />
              <button
                type="button"
                @click="memberFilter = 'all'"
                class="px-2.5 py-1.5 rounded-lg text-xs font-semibold cursor-pointer"
                :aria-pressed="memberFilter === 'all'"
                :class="memberFilter === 'all' ? 'bg-primary text-on-primary' : 'bg-surface-container text-on-surface-variant'"
              >
                {{ lang === 'ar' ? 'الكل' : 'All' }}
              </button>
              <button
                type="button"
                @click="memberFilter = 'online'"
                class="px-2.5 py-1.5 rounded-lg text-xs font-semibold cursor-pointer"
                :aria-pressed="memberFilter === 'online'"
                :class="memberFilter === 'online' ? 'bg-primary text-on-primary' : 'bg-surface-container text-on-surface-variant'"
              >
                {{ lang === 'ar' ? 'المتصل فقط' : 'Online Only' }}
              </button>
            </div>

            <div class="max-h-56 overflow-y-auto rounded-xl border border-outline-variant/30 divide-y divide-outline-variant/20">
              <label
                v-for="d in filteredDevicesForPicker"
                :key="d.mac_address"
                class="flex items-center justify-between gap-3 px-3 py-2 hover:bg-surface-container-low cursor-pointer text-xs"
              >
                <div class="flex items-center gap-2.5 min-w-0">
                  <input
                    type="checkbox"
                    :checked="groupForm.macs.includes(d.mac_address)"
                    @change="toggleMemberMac(d.mac_address)"
                    class="rounded"
                  />
                  <span
                    class="w-2 h-2 rounded-full shrink-0"
                    :class="d.status === 'Online' ? 'bg-emerald-500' : 'bg-outline-variant'"
                  ></span>
                  <div class="min-w-0">
                    <div class="font-semibold text-on-surface truncate">
                      {{ d.custom_name || d.hostname || d.mac_address }}
                    </div>
                    <div class="font-data-mono text-xs text-on-surface-variant" dir="ltr">
                      {{ d.ip_address || '--' }} · {{ d.mac_address }}
                    </div>
                  </div>
                </div>

                <div class="flex items-center gap-1.5 shrink-0">
                  <span
                    v-if="d.has_credentials"
                    class="px-1.5 py-0.5 rounded bg-primary-container/15 text-primary text-xs font-semibold"
                  >
                    {{ lang === 'ar' ? 'بيانات خاصة' : 'Device Creds' }}
                  </span>
                  <span v-if="d.tags" class="px-1.5 py-0.5 rounded bg-surface-container text-xs text-on-surface-variant">
                    {{ d.tags }}
                  </span>
                </div>
              </label>

              <div v-if="!filteredDevicesForPicker.length" class="p-4 text-center text-xs text-on-surface-variant">
                {{ lang === 'ar' ? 'لا توجد أجهزة مطابقة للبحث.' : 'No devices match your filter.' }}
              </div>
            </div>
          </div>
        </div>

        <div class="px-6 py-4 border-t border-outline-variant/20 flex items-center justify-end gap-2 bg-surface-container-low">
          <button
            type="button"
            @click="editorOpen = false"
            class="px-4 py-2 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-semibold cursor-pointer"
          >
            {{ lang === 'ar' ? 'إلغاء' : 'Cancel' }}
          </button>
          <button
            type="button"
            :disabled="savingGroup"
            @click="saveGroup"
            class="px-4 py-2 rounded-lg bg-primary-container hover:bg-primary text-on-primary text-xs font-semibold disabled:opacity-50 cursor-pointer"
          >
            {{ savingGroup ? (lang === 'ar' ? 'جاري الحفظ...' : 'Saving...') : (lang === 'ar' ? 'حفظ المجموعة' : 'Save Group') }}
          </button>
        </div>
      </div>
    </BaseDialog>

    <!-- Custom Launch Override Modal -->
    <BaseDialog
      v-if="customLaunchOpen && customLaunchGroup"
      size="2xl"
      :scroll="false"
      :title="lang === 'ar' ? 'تشغيل متصفح مخصص' : 'Custom browser launch'"
      @close="customLaunchOpen = false"
    >
      <div class="rounded-2xl border border-outline-variant/30 max-h-[85dvh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-6 py-4 border-b border-outline-variant/20">
          <div>
            <h3 class="font-headline-md text-headline-md text-on-surface">
              {{ lang === 'ar' ? 'تشغيل متصفح مخصص' : 'Custom Browser Launch' }} · {{ customLaunchGroup.name }}
            </h3>
            <p class="text-xs text-on-surface-variant">
              {{ lang === 'ar' ? 'تعديل الرابط أو المتصفح أو الأجهزة المستهدفة لهذه المرة فقط.' : 'Override browser, IP/port URL, or target PCs for this run.' }}
            </p>
          </div>
          <button
            type="button"
            @click="customLaunchOpen = false"
            aria-label="Close custom launch"
            class="p-1 rounded-lg hover:bg-surface-container text-on-surface-variant cursor-pointer"
          >
            <span class="material-symbols-outlined text-[20px]" aria-hidden="true">close</span>
          </button>
        </div>

        <div class="p-6 overflow-y-auto space-y-4">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label class="block text-xs font-semibold text-on-surface-variant mb-1">{{ lang === 'ar' ? 'المتصفح' : 'Browser' }}</label>
              <div class="grid grid-cols-3 gap-2">
                <button
                  type="button"
                  @click="customLaunchForm.browser = 'chrome'"
                  :aria-pressed="customLaunchForm.browser === 'chrome'"
                  class="py-2 rounded-lg border text-xs font-semibold cursor-pointer"
                  :class="customLaunchForm.browser === 'chrome' ? 'bg-primary text-on-primary border-primary' : 'bg-surface-container-low text-on-surface border-outline-variant/40'"
                >
                  Chrome
                </button>
                <button
                  type="button"
                  @click="customLaunchForm.browser = 'edge'"
                  :aria-pressed="customLaunchForm.browser === 'edge'"
                  class="py-2 rounded-lg border text-xs font-semibold cursor-pointer"
                  :class="customLaunchForm.browser === 'edge' ? 'bg-primary text-on-primary border-primary' : 'bg-surface-container-low text-on-surface border-outline-variant/40'"
                >
                  Edge
                </button>
                <button
                  type="button"
                  @click="customLaunchForm.browser = 'ie'"
                  :aria-pressed="customLaunchForm.browser === 'ie'"
                  class="py-2 rounded-lg border text-xs font-semibold cursor-pointer"
                  :class="customLaunchForm.browser === 'ie' ? 'bg-primary text-on-primary border-primary' : 'bg-surface-container-low text-on-surface border-outline-variant/40'"
                >
                  IE
                </button>
              </div>
            </div>

            <div>
              <label class="block text-xs font-semibold text-on-surface-variant mb-1">{{ lang === 'ar' ? 'نوع الرابط' : 'URL Mode' }}</label>
              <div class="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  @click="customLaunchForm.url_mode = 'structured'"
                  :aria-pressed="customLaunchForm.url_mode === 'structured'"
                  class="py-2 rounded-lg border text-xs font-semibold cursor-pointer"
                  :class="customLaunchForm.url_mode === 'structured' ? 'bg-primary text-on-primary border-primary' : 'bg-surface-container-low text-on-surface border-outline-variant/40'"
                >
                  IP + Port
                </button>
                <button
                  type="button"
                  @click="customLaunchForm.url_mode = 'custom'"
                  :aria-pressed="customLaunchForm.url_mode === 'custom'"
                  class="py-2 rounded-lg border text-xs font-semibold cursor-pointer"
                  :class="customLaunchForm.url_mode === 'custom' ? 'bg-primary text-on-primary border-primary' : 'bg-surface-container-low text-on-surface border-outline-variant/40'"
                >
                  {{ lang === 'ar' ? 'رابط كامل' : 'Full URL' }}
                </button>
              </div>
            </div>
          </div>

          <div v-if="customLaunchForm.url_mode === 'structured'" class="grid grid-cols-12 gap-2" dir="ltr">
            <div class="col-span-3 sm:col-span-2">
              <label for="launch-protocol" class="block text-xs font-semibold text-on-surface-variant mb-1">Protocol</label>
              <select id="launch-protocol" v-model="customLaunchForm.protocol" class="w-full px-2 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm">
                <option value="http">http</option>
                <option value="https">https</option>
              </select>
            </div>
            <div class="col-span-9 sm:col-span-5">
              <label for="launch-ip" class="block text-xs font-semibold text-on-surface-variant mb-1">IP / Host</label>
              <input id="launch-ip" v-model="customLaunchForm.target_ip" type="text" placeholder="192.168.1.50" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm font-data-mono" />
            </div>
            <div class="col-span-4 sm:col-span-2">
              <label for="launch-port" class="block text-xs font-semibold text-on-surface-variant mb-1">Port</label>
              <input id="launch-port" v-model="customLaunchForm.target_port" type="number" min="1" max="65535" placeholder="8080" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm font-data-mono" />
            </div>
            <div class="col-span-8 sm:col-span-3">
              <label for="launch-path" class="block text-xs font-semibold text-on-surface-variant mb-1">Path</label>
              <input id="launch-path" v-model="customLaunchForm.path" type="text" placeholder="/exam" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm font-data-mono" />
            </div>
          </div>

          <div v-else dir="ltr">
            <label for="launch-url" class="block text-xs font-semibold text-on-surface-variant mb-1">Full Target URL</label>
            <input id="launch-url" v-model="customLaunchForm.custom_url" type="text" placeholder="https://example.com" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm font-data-mono" />
          </div>

          <div v-if="customUrlPreview" class="px-3 py-1.5 rounded-lg bg-surface-container text-xs flex items-center gap-2" dir="ltr">
            <span class="font-semibold text-on-surface-variant">Target:</span>
            <code class="font-data-mono text-primary font-semibold break-all">{{ customUrlPreview }}</code>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label class="block text-xs font-semibold text-on-surface-variant mb-1">{{ lang === 'ar' ? 'وضع النافذة' : 'Window Mode' }}</label>
              <select v-model="customLaunchForm.window_mode" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm">
                <option value="normal">{{ lang === 'ar' ? 'عادي' : 'Normal' }}</option>
                <option value="kiosk">Kiosk</option>
                <option value="fullscreen">{{ lang === 'ar' ? 'ملء الشاشة' : 'Fullscreen' }}</option>
                <option value="app">App</option>
              </select>
            </div>
            <div>
              <label class="block text-xs font-semibold text-on-surface-variant mb-1">{{ lang === 'ar' ? 'انتظار الإقلاع (ث)' : 'Boot Delay (s)' }}</label>
              <input v-model.number="customLaunchForm.boot_delay_sec" type="number" min="0" max="120" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm" />
            </div>
            <div>
              <label class="block text-xs font-semibold text-on-surface-variant mb-1">{{ lang === 'ar' ? 'مهلة الإيقاظ (ث)' : 'Wake Timeout (s)' }}</label>
              <input v-model.number="customLaunchForm.wake_timeout_sec" type="number" min="10" max="600" class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm" />
            </div>
          </div>

          <div class="flex flex-wrap gap-4 text-xs">
            <label class="inline-flex items-center gap-2 cursor-pointer">
              <input v-model="customLaunchForm.incognito" type="checkbox" class="rounded" />
              <span>{{ customLaunchForm.browser === 'chrome' ? 'Incognito' : 'InPrivate' }}</span>
            </label>
            <label class="inline-flex items-center gap-2 cursor-pointer">
              <input v-model="customLaunchForm.close_existing" type="checkbox" class="rounded" />
              <span>{{ lang === 'ar' ? 'إغلاق النوافذ المفتوحة أولاً' : 'Close existing windows first' }}</span>
            </label>
          </div>

          <div>
            <div class="text-xs font-semibold text-on-surface-variant mb-1.5">
              {{ lang === 'ar' ? 'الأجهزة المستهدفة' : 'Target PCs' }} ({{ customLaunchForm.macs.length }}/{{ customLaunchGroup.members.length }})
            </div>
            <div class="max-h-40 overflow-y-auto rounded-xl border border-outline-variant/30 divide-y divide-outline-variant/20">
              <label
                v-for="m in customLaunchGroup.members"
                :key="m.mac_address"
                class="flex items-center justify-between px-3 py-1.5 text-xs hover:bg-surface-container-low cursor-pointer"
              >
                <span class="flex items-center gap-2">
                  <input
                    type="checkbox"
                    :checked="customLaunchForm.macs.includes(m.mac_address)"
                    @change="toggleCustomLaunchMac(m.mac_address)"
                    class="rounded"
                  />
                  <span class="w-2 h-2 rounded-full" :class="m.status === 'Online' ? 'bg-emerald-500' : 'bg-outline-variant'"></span>
                  <span class="font-medium">{{ m.custom_name || m.hostname || m.mac_address }}</span>
                </span>
                <span class="font-data-mono text-on-surface-variant" dir="ltr">{{ m.current_ip || '--' }}</span>
              </label>
            </div>
          </div>
        </div>

        <div class="px-6 py-4 border-t border-outline-variant/20 bg-surface-container-low flex flex-wrap items-center justify-end gap-2">
          <button
            type="button"
            @click="customLaunchOpen = false"
            class="px-4 py-2 rounded-lg bg-surface-container text-xs font-semibold cursor-pointer"
          >
            {{ lang === 'ar' ? 'إلغاء' : 'Cancel' }}
          </button>
          <button
            type="button"
            @click="submitCustomLaunch('launch-browser')"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-primary-container hover:bg-primary text-on-primary text-xs font-semibold cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">open_in_browser</span>
            <span>{{ lang === 'ar' ? 'تشغيل الآن' : 'Launch Now' }}</span>
          </button>
          <button
            type="button"
            @click="submitCustomLaunch('wake-and-launch')"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-tertiary hover:opacity-90 text-on-tertiary text-xs font-semibold cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">rocket_launch</span>
            <span>{{ lang === 'ar' ? 'إيقاظ ثم تشغيل' : 'Wake & Launch' }}</span>
          </button>
        </div>
      </div>
    </BaseDialog>

    <!-- Target PC Setup Script (.bat) Modal -->
    <BaseDialog
      v-if="setupModalOpen"
      size="3xl"
      :scroll="false"
      :title="lang === 'ar' ? 'سكريبت تهيئة الأجهزة المستهدفة' : 'Target PC setup script'"
      @close="setupModalOpen = false"
    >
      <div class="rounded-2xl border border-outline-variant/30 max-h-[85dvh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-6 py-4 border-b border-outline-variant/20">
          <div>
            <h3 class="font-headline-md text-headline-md text-on-surface">
              {{ lang === 'ar' ? 'سكريبت تهيئة الأجهزة المستهدفة (Windows 7 & 10)' : 'Target PC Setup Script (Windows 7 & 10 Workgroups)' }}
            </h3>
            <p class="text-xs text-on-surface-variant mt-0.5">
              {{
                lang === 'ar'
                  ? 'شغّل هذا الملف كمسؤول (Run as administrator) مرة واحدة على كل جهاز في المعمل لتفعيل WinRM و Wake-on-LAN.'
                  : 'Run this .bat once as Administrator on each lab PC to enable WinRM, LocalAccountTokenFilterPolicy, Firewall rules, and Wake-on-LAN.'
              }}
            </p>
          </div>
          <button
            type="button"
            @click="setupModalOpen = false"
            aria-label="Close setup script"
            class="p-1 rounded-lg hover:bg-surface-container text-on-surface-variant cursor-pointer"
          >
            <span class="material-symbols-outlined text-[20px]" aria-hidden="true">close</span>
          </button>
        </div>

        <div class="p-6 overflow-y-auto space-y-4">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
            <div class="p-2.5 rounded-lg bg-surface-container-low">
              <span class="font-semibold text-on-surface">LocalAccountTokenFilterPolicy = 1</span>
              <div class="text-on-surface-variant">{{ lang === 'ar' ? 'يسمح بدخول حسابات المسؤول المحلية عبر WinRM بدون حظر UAC' : 'Unblocks local admin accounts over non-domain WinRM' }}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-surface-container-low">
              <span class="font-semibold text-on-surface">WinRM + TrustedHosts + Win7 Fallback</span>
              <div class="text-on-surface-variant">{{ lang === 'ar' ? 'يدعم Windows 10 و Windows 7 PowerShell v2/v3' : 'Configures WinRM with automatic Windows 7 fallback' }}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-surface-container-low">
              <span class="font-semibold text-on-surface">HiberbootEnabled = 0</span>
              <div class="text-on-surface-variant">{{ lang === 'ar' ? 'يعطل Fast Startup في Windows 10 لضمان استجابة WoL' : 'Disables Win10 Fast Startup so Wake-on-LAN works from shutdown' }}</div>
            </div>
            <div class="p-2.5 rounded-lg bg-surface-container-low">
              <span class="font-semibold text-on-surface">powercfg -deviceenablewake</span>
              <div class="text-on-surface-variant">{{ lang === 'ar' ? 'يفعّل إيقاظ كروت الشبكة عبر Magic Packet' : 'Enables Magic Packet wake on all wake-capable NICs' }}</div>
            </div>
          </div>

          <div v-if="loadingSetupScript" class="py-8 text-center text-sm text-on-surface-variant">
            {{ lang === 'ar' ? 'جاري تحميل السكريبت...' : 'Loading setup script...' }}
          </div>
          <pre
            v-else
            dir="ltr"
            class="p-4 rounded-xl bg-inverse-surface text-inverse-on-surface font-data-mono text-xs overflow-x-auto max-h-80 leading-relaxed select-all"
          >{{ setupScriptText }}</pre>
        </div>

        <div class="px-6 py-4 border-t border-outline-variant/20 bg-surface-container-low flex items-center justify-end gap-2">
          <button
            type="button"
            @click="copySetupScript"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-semibold cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">content_copy</span>
            <span>{{ lang === 'ar' ? 'نسخ السكريبت' : 'Copy Script' }}</span>
          </button>
          <button
            type="button"
            @click="downloadSetupScript"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-primary-container hover:bg-primary text-on-primary text-xs font-semibold cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">download</span>
            <span>{{ lang === 'ar' ? 'تحميل ملف .bat' : 'Download .bat' }}</span>
          </button>
        </div>
      </div>
    </BaseDialog>

    <!-- Add NetPulse User (.bat) Modal -->
    <BaseDialog
      v-if="addUserModalOpen"
      size="2xl"
      :scroll="false"
      :title="lang === 'ar' ? 'إضافة مستخدم NetPulse' : 'Add NetPulse user'"
      @close="addUserModalOpen = false"
    >
      <div class="rounded-2xl border border-outline-variant/30 max-h-[85dvh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-6 py-4 border-b border-outline-variant/20">
          <div>
            <h3 class="font-headline-md text-headline-md text-on-surface">
              {{ lang === 'ar' ? 'إضافة مستخدم NetPulse للأجهزة (.bat)' : 'Add NetPulse User (.bat)' }}
            </h3>
            <p class="text-xs text-on-surface-variant mt-0.5">
              {{
                lang === 'ar'
                  ? 'أنشئ وحمّل ملف .bat لإنشاء حساب مسؤول موحد على أجهزة المعمل (Windows 7 & 10) بدون تغيير حساب المستخدم الحالي.'
                  : 'Generate a .bat file to create a shared local admin account on lab PCs (Windows 7 & 10) without replacing existing users.'
              }}
            </p>
          </div>
          <button
            type="button"
            @click="addUserModalOpen = false"
            aria-label="Close add user"
            class="p-1 rounded-lg hover:bg-surface-container text-on-surface-variant cursor-pointer"
          >
            <span class="material-symbols-outlined text-[20px]" aria-hidden="true">close</span>
          </button>
        </div>

        <div class="p-6 overflow-y-auto space-y-4">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label for="adduser-username" class="block text-xs font-semibold text-on-surface-variant mb-1">
                {{ lang === 'ar' ? 'اسم المستخدم' : 'Username' }}
              </label>
              <input
                id="adduser-username"
                v-model="addUserForm.username"
                @change="refreshAddUserScript"
                type="text"
                dir="ltr"
                placeholder="netpulse"
                class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm font-data-mono text-on-surface"
              />
            </div>

            <div>
              <label for="adduser-password" class="block text-xs font-semibold text-on-surface-variant mb-1">
                {{ lang === 'ar' ? 'كلمة المرور' : 'Password' }}
              </label>
              <div class="flex items-center gap-1.5">
                <input
                  id="adduser-password"
                  v-model="addUserForm.password"
                  @change="refreshAddUserScript"
                  :type="showAddUserPw ? 'text' : 'password'"
                  dir="ltr"
                  autocomplete="new-password"
                  :placeholder="lang === 'ar' ? 'أدخل كلمة مرور قوية' : 'Enter a strong password'"
                  class="w-full px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant/40 text-sm font-data-mono text-on-surface"
                />
                <button
                  type="button"
                  @click="showAddUserPw = !showAddUserPw"
                  class="px-2.5 py-2 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface-variant cursor-pointer"
                  :title="showAddUserPw ? 'Hide' : 'Show'"
                  :aria-label="showAddUserPw ? 'Hide password' : 'Show password'"
                >
                  <span class="material-symbols-outlined text-[18px]" aria-hidden="true">{{ showAddUserPw ? 'visibility_off' : 'visibility' }}</span>
                </button>
              </div>
            </div>
          </div>

          <div class="flex flex-wrap items-center justify-between gap-3">
            <label class="inline-flex items-center gap-2 text-xs text-on-surface cursor-pointer">
              <input
                v-model="addUserForm.hide_from_login"
                @change="refreshAddUserScript"
                type="checkbox"
                class="rounded"
              />
              <span>{{ lang === 'ar' ? 'إخفاء الحساب من شاشة تسجيل الدخول' : 'Hide user from Windows login screen' }}</span>
            </label>

            <button
              type="button"
              @click="refreshAddUserScript"
              class="px-3 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-xs font-semibold text-primary cursor-pointer"
            >
              {{ lang === 'ar' ? 'تحديث السكريبت' : 'Update Script' }}
            </button>
          </div>

          <div v-if="loadingAddUserScript" class="py-6 text-center text-sm text-on-surface-variant">
            {{ lang === 'ar' ? 'جاري تجهيز السكريبت...' : 'Generating script...' }}
          </div>
          <pre
            v-else
            dir="ltr"
            class="p-4 rounded-xl bg-inverse-surface text-inverse-on-surface font-data-mono text-xs overflow-x-auto max-h-72 leading-relaxed select-all"
          >{{ addUserScriptText }}</pre>
        </div>

        <div class="px-6 py-4 border-t border-outline-variant/20 bg-surface-container-low flex items-center justify-end gap-2">
          <button
            type="button"
            @click="copyAddUserScript"
            :disabled="!addUserScriptText"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-semibold disabled:opacity-40 cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">content_copy</span>
            <span>{{ lang === 'ar' ? 'نسخ السكريبت' : 'Copy Script' }}</span>
          </button>
          <button
            type="button"
            @click="downloadAddUserScript"
            :disabled="!addUserScriptText"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-primary-container hover:bg-primary text-on-primary text-xs font-semibold disabled:opacity-40 cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">download</span>
            <span>{{ lang === 'ar' ? 'تحميل ملف .bat' : 'Download .bat' }}</span>
          </button>
        </div>
      </div>
    </BaseDialog>

    <!-- Execution Progress & Results Modal -->
    <BaseDialog
      v-if="execModalOpen"
      size="3xl"
      :scroll="false"
      :title="lang === 'ar' ? 'تقدم التنفيذ' : 'Execution progress'"
      @close="!execRunning && (execModalOpen = false)"
    >
      <div class="rounded-2xl border border-outline-variant/30 max-h-[85dvh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-6 py-4 border-b border-outline-variant/20">
          <div>
            <h3 class="font-headline-md text-headline-md text-on-surface">{{ execTitle }}</h3>
            <p class="text-xs text-on-surface-variant mt-0.5">{{ execSubtitle }}</p>
          </div>
          <button
            v-if="!execRunning"
            type="button"
            @click="execModalOpen = false"
            aria-label="Close execution results"
            class="p-1 rounded-lg hover:bg-surface-container text-on-surface-variant cursor-pointer"
          >
            <span class="material-symbols-outlined text-[20px]" aria-hidden="true">close</span>
          </button>
        </div>

        <div class="p-6 overflow-y-auto space-y-4">
          <div v-if="execRunning" class="py-10 flex flex-col items-center justify-center gap-3 text-center">
            <div class="w-10 h-10 border-4 border-primary/20 border-t-primary rounded-full animate-spin"></div>
            <div class="text-sm font-semibold text-on-surface">
              {{ lang === 'ar' ? 'جاري التنفيذ...' : 'Executing on target PCs...' }}
            </div>
            <div class="font-data-mono text-xs text-on-surface-variant" dir="ltr">
              Elapsed: {{ execElapsedSec }}s
            </div>
          </div>

          <template v-else-if="execResult">
            <div v-if="execResult.error" class="p-4 rounded-xl bg-error-container/50 text-on-error-container text-sm">
              {{ execResult.error }}
            </div>

            <div v-else class="space-y-4">
              <div class="flex flex-wrap items-center gap-3 text-xs">
                <span class="px-3 py-1 rounded-full bg-emerald-500/15 text-emerald-700 font-semibold">
                  {{ lang === 'ar' ? 'نجح:' : 'Succeeded:' }} {{ execResult.succeeded ?? execResult.sent_count ?? 0 }} / {{ execResult.total ?? 0 }}
                </span>
                <span v-if="execResult.failed" class="px-3 py-1 rounded-full bg-error/15 text-error font-semibold">
                  {{ lang === 'ar' ? 'فشل:' : 'Failed:' }} {{ execResult.failed }}
                </span>
                <span v-if="execResult.target_url" class="px-3 py-1 rounded-full bg-surface-container font-data-mono text-primary" dir="ltr">
                  {{ execResult.browser }} → {{ execResult.target_url }}
                </span>
              </div>

              <div class="rounded-xl border border-outline-variant/30 overflow-hidden">
                <table class="w-full text-xs text-start">
                  <thead class="bg-surface-container-low text-on-surface-variant font-semibold">
                    <tr>
                      <th class="py-2.5 px-3 text-start">{{ lang === 'ar' ? 'الجهاز' : 'PC' }}</th>
                      <th class="py-2.5 px-3 text-start">IP / MAC</th>
                      <th class="py-2.5 px-3 text-start">{{ lang === 'ar' ? 'الحالة' : 'Status' }}</th>
                      <th class="py-2.5 px-3 text-start">{{ lang === 'ar' ? 'الوقت' : 'Timing' }}</th>
                      <th class="py-2.5 px-3 text-start">{{ lang === 'ar' ? 'التفاصيل' : 'Details' }}</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-outline-variant/20">
                    <tr v-for="r in execResult.results" :key="r.mac_address">
                      <td class="py-2 px-3 font-semibold text-on-surface">{{ r.name }}</td>
                      <td class="py-2 px-3 font-data-mono text-on-surface-variant" dir="ltr">
                        <div>{{ r.ip_address || '--' }}</div>
                        <div class="text-xs">{{ r.mac_address }}</div>
                      </td>
                      <td class="py-2 px-3">
                        <span
                          class="inline-block px-2 py-0.5 rounded-full border text-xs font-semibold"
                          :class="stageBadge(r).cls"
                        >
                          {{ stageBadge(r).label }}
                        </span>
                      </td>
                      <td class="py-2 px-3 font-data-mono text-on-surface-variant" dir="ltr">
                        <span v-if="r.wake_seconds !== undefined && r.wake_seconds !== null">
                          Ping {{ r.wake_seconds }}s · Total {{ r.total_seconds }}s
                        </span>
                        <span v-else-if="r.total_seconds !== undefined">
                          {{ r.total_seconds }}s
                        </span>
                        <span v-else>--</span>
                      </td>
                      <td class="py-2 px-3 text-on-surface-variant max-w-[260px] break-words">
                        {{ r.message || (r.broadcasts ? `UDP/${r.port} → ${r.broadcasts.join(', ')}` : 'OK') }}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </template>
        </div>

        <div v-if="!execRunning" class="px-6 py-4 border-t border-outline-variant/20 bg-surface-container-low flex items-center justify-end gap-2">
          <button
            v-if="failedMacsInResult.length"
            type="button"
            @click="retryFailed"
            class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-amber-500 text-white hover:bg-amber-600 text-xs font-semibold cursor-pointer"
          >
            <span class="material-symbols-outlined text-[16px]">refresh</span>
            <span>{{ lang === 'ar' ? `إعادة المحاولة للفاشلة (${failedMacsInResult.length})` : `Retry Failed (${failedMacsInResult.length})` }}</span>
          </button>
          <button
            type="button"
            @click="execModalOpen = false"
            class="px-4 py-2 rounded-lg bg-primary text-on-primary text-xs font-semibold cursor-pointer"
          >
            {{ lang === 'ar' ? 'إغلاق' : 'Close' }}
          </button>
        </div>
      </div>
    </BaseDialog>
  </div>
</template>
