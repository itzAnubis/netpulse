<script setup>
import { useI18n } from '../composables/useI18n'

defineProps({
  message: { type: String, required: true },
})
defineEmits(['retry'])

const { lang } = useI18n()
</script>

<template>
  <div
    role="alert"
    class="mb-3 p-3 rounded-lg bg-error-container text-on-error-container text-xs flex items-center justify-between gap-2"
  >
    <span>{{ message }}</span>
    <button type="button" @click="$emit('retry')" class="underline font-semibold cursor-pointer shrink-0">
      {{ lang === 'ar' ? 'إعادة المحاولة' : 'Retry' }}
    </button>
  </div>
</template>
