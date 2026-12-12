<script setup>
import { ref, computed, watch } from 'vue'
import { useRouter } from 'vue-router'
import { apiGet } from '../api/client'
import { useI18n } from '../composables/useI18n'
import BaseDialog from './BaseDialog.vue'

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
  <BaseDialog
    v-if="open"
    size="md"
    :title="lang === 'ar' ? 'بحث في الأجهزة' : 'Search devices'"
    @close="emit('close')"
  >
    <div class="bg-surface-container-low border border-outline-variant/30 rounded-xl overflow-hidden" @keydown="onKeyDown">
      <div class="flex items-center gap-2 px-4 py-3 border-b border-outline-variant/20">
        <span class="material-symbols-outlined text-on-surface-variant text-lg" aria-hidden="true">search</span>
        <input
          ref="inputRef"
          v-model="query"
          autofocus
          role="combobox"
          aria-autocomplete="list"
          aria-expanded="true"
          aria-controls="global-search-results"
          :aria-activedescendant="filtered[activeIndex] ? `search-option-${activeIndex}` : undefined"
          :aria-label="lang === 'ar' ? 'بحث في الأجهزة' : 'Search devices'"
          :placeholder="lang === 'ar' ? 'بحث بالاسم، IP، MAC، الشركة، أو الوسم...' : 'Search name, IP, MAC, vendor, tag...'"
          class="w-full bg-transparent text-sm text-on-surface focus:outline-none"
        />
        <kbd class="text-xs px-1.5 py-0.5 rounded bg-surface-container border border-outline-variant/30 text-on-surface-variant">ESC</kbd>
      </div>
      <div id="global-search-results" role="listbox" :aria-label="lang === 'ar' ? 'نتائج البحث' : 'Search results'" class="max-h-80 overflow-y-auto divide-y divide-outline-variant/10">
        <div v-if="filtered.length === 0" class="p-6 text-center text-xs text-on-surface-variant">
          {{ lang === 'ar' ? 'لا توجد نتائج مطابقة' : 'No matching devices' }}
        </div>
        <div
          v-for="(d, idx) in filtered"
          :id="`search-option-${idx}`"
          :key="d.mac_address"
          role="option"
          :aria-selected="idx === activeIndex"
          @click="pick(d)"
          @mouseenter="activeIndex = idx"
          class="w-full px-4 py-2.5 text-start flex items-center justify-between gap-3 cursor-pointer"
          :class="idx === activeIndex ? 'bg-primary/10' : 'hover:bg-surface-container'"
        >
          <div>
            <div class="text-xs font-semibold text-on-surface">
              {{ d.custom_name || d.presentation_name || d.hostname || d.mac_address }}
            </div>
            <div class="text-xs text-on-surface-variant font-mono">
              {{ d.ip_address || '-' }} · {{ d.mac_address }} · {{ d.vendor }}
            </div>
          </div>
          <span
            class="px-2 py-0.5 rounded text-xs font-semibold"
            :class="d.status === 'Online' ? 'bg-emerald-100 text-emerald-800' : 'bg-surface-container-highest text-on-surface-variant'"
          >
            {{ d.status }}
          </span>
        </div>
      </div>
    </div>
  </BaseDialog>
</template>
