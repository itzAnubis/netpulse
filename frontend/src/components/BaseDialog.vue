<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { lockBodyScroll, unlockBodyScroll } from '../composables/useScrollLock'

const props = defineProps({
  /** Accessible name when the slot has no heading with an id. */
  title: { type: String, default: '' },
  /** Id of a heading inside the slot that names the dialog. */
  labelledby: { type: String, default: '' },
  /** sm | md | 2xl | 3xl | lg | xl | full */
  size: { type: String, default: 'md' },
  /** modal (centered) | drawer (pinned to the inline end) */
  variant: { type: String, default: 'modal' },
  /** Let the dialog panel scroll when the slot content is taller than the viewport. */
  scroll: { type: Boolean, default: true },
})

const emit = defineEmits(['close'])

const dialogEl = ref(null)
let lastFocused = null

const uid = `dialog-${Math.random().toString(36).slice(2, 9)}`
const labelId = computed(() => props.labelledby || `${uid}-title`)

const sizeClass = {
  sm: 'max-w-md',
  md: 'max-w-2xl',
  '2xl': 'max-w-2xl',
  '3xl': 'max-w-3xl',
  lg: 'max-w-4xl',
  xl: 'max-w-6xl',
  full: 'max-w-[95vw]',
}

onMounted(() => {
  lastFocused = document.activeElement
  lockBodyScroll()
  dialogEl.value?.showModal()

  const target =
    dialogEl.value?.querySelector('[autofocus]') ||
    dialogEl.value?.querySelector('input, select, textarea, button, a[href]') ||
    dialogEl.value?.querySelector('[tabindex="-1"]')
  target?.focus()
})

onBeforeUnmount(() => {
  if (dialogEl.value?.open) dialogEl.value.close()
  unlockBodyScroll()
  if (lastFocused && typeof lastFocused.focus === 'function') lastFocused.focus()
})

function requestClose() {
  emit('close')
}

function onBackdropClick(event) {
  if (event.target === dialogEl.value) requestClose()
}
</script>

<template>
  <dialog
    ref="dialogEl"
    :aria-labelledby="labelId"
    class="border-0 bg-transparent p-0 text-inherit"
    :class="variant === 'drawer' ? 'm-0 h-dvh max-h-none w-full max-w-none' : 'm-auto w-full max-w-none'"
    @cancel.prevent="requestClose"
    @click="onBackdropClick"
  >
    <div
      class="bg-surface-container-lowest shadow-2xl"
      :class="
        variant === 'drawer'
          ? 'ms-auto h-full w-full max-w-lg overflow-y-auto'
          : `mx-auto w-[calc(100%-2rem)] rounded-2xl ${sizeClass[size] || sizeClass.md} ${scroll ? 'max-h-[90dvh] overflow-y-auto' : ''}`
      "
    >
      <h2 v-if="!labelledby && title" :id="labelId" tabindex="-1" class="sr-only">{{ title }}</h2>
      <slot />
    </div>
  </dialog>
</template>
