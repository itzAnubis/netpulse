<script setup>
import { ref, computed, watch, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import { apiGet } from '../api/client'
import { useI18n } from '../composables/useI18n'

const props = defineProps({
  open: { type: Boolean, default: false },
})
const emit = defineEmits(['close', 'select-device'])

const router = useRouter()
const { lang } = useI18n()
const query = ref('')
const devices = ref([])
const inputRef = ref(null)
const activeIndex = ref(0)

watch(
  () => props.open,
  async (val) => {
    if (val) {
      query.value = ''
      activeIndex.value = 0
      try {
        const res = await apiGet('/api/devices')
        devices.value = res.devices || []
      } catch {
        devices.value = []
      }
      await nextTick()
      inputRef.value?.focus()
    }
  }
)

watch(query, () => {
  activeIndex.value = 0
})

function onKeyDown(e) {
  if (e.key === 'Escape') {
    emit('close')
  } else if (e.key === 'ArrowDown') {
    e.preventDefault()
    if (filtered.value.length) activeIndex.value = (activeIndex.value + 1) % filtered.value.length
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    if (filtered.value.length) activeIndex.value = (activeIndex.value - 1 + filtered.value.length) % filtered.value.length
  } else if (e.key === 'Enter' && filtered.value[activeIndex.value]) {
    e.preventDefault()
    pick(filtered.value[activeIndex.value])
  }
}

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return devices.value.slice(0, 12)
  return devices.value
    .filter((d) => {
      const hay = [
        d.custom_name,
        d.presentation_name,
        d.hostname,
        d.ip_address,
        d.mac_address,
        d.vendor,
        d.tags,
        d.asset_tag,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(q)
    })
    .slice(0, 15)
})

function pick(dev) {
  emit('select-device', dev)
  emit('close')
  router.push({ path: '/', query: { mac: dev.mac_address } })
}
</script>

<template>
  <div
    v-if="open"
    role="dialog"
    aria-modal="true"
    class="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-start justify-center pt-24 p-4"
    @click.self="emit('close')"
    @keydown="onKeyDown"
  >
    <div class="w-full max-w-xl bg-surface-container-low border border-outline-variant/30 rounded-xl shadow-2xl overflow-hidden">
      <div class="flex items-center gap-2 px-4 py-3 border-b border-outline-variant/20">
        <span class="material-symbols-outlined text-on-surface-variant text-lg">search</span>
        <input
          ref="inputRef"
          v-model="query"
          :placeholder="lang === 'ar' ? 'بحث بالاسم، IP، MAC، الشركة، أو الوسم...' : 'Search name, IP, MAC, vendor, tag...'"
          class="w-full bg-transparent text-sm text-on-surface focus:outline-none"
        />
        <kbd class="text-[10px] px-1.5 py-0.5 rounded bg-surface-container border border-outline-variant/30 text-on-surface-variant">ESC</kbd>
      </div>
      <div class="max-h-80 overflow-y-auto divide-y divide-outline-variant/10">
        <div v-if="filtered.length === 0" class="p-6 text-center text-xs text-on-surface-variant">
          {{ lang === 'ar' ? 'لا توجد نتائج مطابقة' : 'No matching devices' }}
        </div>
        <button
          v-for="(d, idx) in filtered"
          :key="d.mac_address"
          @click="pick(d)"
          @mouseenter="activeIndex = idx"
          class="w-full px-4 py-2.5 text-start flex items-center justify-between gap-3 cursor-pointer"
          :class="idx === activeIndex ? 'bg-primary/10' : 'hover:bg-surface-container'"
        >
          <div>
            <div class="text-xs font-semibold text-on-surface">
              {{ d.custom_name || d.presentation_name || d.hostname || d.mac_address }}
            </div>
            <div class="text-[11px] text-on-surface-variant font-mono">
              {{ d.ip_address || '-' }} · {{ d.mac_address }} · {{ d.vendor }}
            </div>
          </div>
          <span
            class="px-2 py-0.5 rounded text-[10px] font-semibold"
            :class="d.status === 'Online' ? 'bg-emerald-100 text-emerald-800' : 'bg-surface-container-highest text-on-surface-variant'"
          >
            {{ d.status }}
          </span>
        </button>
      </div>
    </div>
  </div>
</template>
