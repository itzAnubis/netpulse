<script setup>
import { computed } from 'vue'
import { useI18n } from '../composables/useI18n'

const { lang } = useI18n()

const props = defineProps({
  toast: { type: Object, required: true },
})
const emit = defineEmits(['dismiss', 'pause', 'resume'])

const palette = computed(() => {
  switch (props.toast.type) {
    case 'error':
      return 'bg-error text-on-error'
    case 'warning':
      return 'bg-warning-container text-on-warning-container'
    case 'success':
      return 'bg-tertiary text-on-tertiary'
    default:
      return 'bg-inverse-surface text-inverse-on-surface'
  }
})

const icon = computed(() => {
  switch (props.toast.type) {
    case 'error':
      return 'error'
    case 'warning':
      return 'warning'
    case 'success':
      return 'check_circle'
    default:
      return 'info'
  }
})
</script>

<template>
  <div
    class="pointer-events-auto flex items-center justify-between gap-space-sm px-space-md py-space-sm rounded-xl shadow-lg text-body-sm font-medium transition-colors"
    :class="palette"
    @mouseenter="emit('pause', toast.id)"
    @mouseleave="emit('resume', toast.id)"
    @focusin="emit('pause', toast.id)"
    @focusout="emit('resume', toast.id)"
  >
    <div class="flex items-center gap-2 min-w-0">
      <span class="material-symbols-outlined text-[18px] shrink-0" aria-hidden="true">{{ icon }}</span>
      <span class="break-words">{{ toast.message }}</span>
    </div>
    <button
      type="button"
      @click="emit('dismiss', toast.id)"
      :aria-label="lang === 'ar' ? 'إغلاق الإشعار' : 'Dismiss notification'"
      class="opacity-75 hover:opacity-100 shrink-0 cursor-pointer rounded focus-visible:outline-2 focus-visible:outline-offset-2"
    >
      <span class="material-symbols-outlined text-[16px]" aria-hidden="true">close</span>
    </button>
  </div>
</template>
