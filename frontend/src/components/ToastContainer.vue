<script setup>
import { computed } from 'vue'
import { useToast } from '../composables/useToast'
import ToastItem from './ToastItem.vue'

const { toasts, dismissToast, pauseToast, resumeToast } = useToast()

const politeToasts = computed(() => toasts.value.filter((t) => t.type !== 'error'))
const errorToasts = computed(() => toasts.value.filter((t) => t.type === 'error'))
</script>

<template>
  <!-- The live regions exist at page load; toasts are rendered into them. -->
  <div class="fixed bottom-4 end-4 z-[100] flex flex-col gap-2 max-w-sm w-full pointer-events-none">
    <div aria-live="polite" aria-atomic="false" class="flex flex-col gap-2">
      <ToastItem
        v-for="toast in politeToasts"
        :key="toast.id"
        :toast="toast"
        @dismiss="dismissToast"
        @pause="pauseToast"
        @resume="resumeToast"
      />
    </div>
    <div role="alert" aria-atomic="false" class="flex flex-col gap-2">
      <ToastItem
        v-for="toast in errorToasts"
        :key="toast.id"
        :toast="toast"
        @dismiss="dismissToast"
        @pause="pauseToast"
        @resume="resumeToast"
      />
    </div>
  </div>
</template>
