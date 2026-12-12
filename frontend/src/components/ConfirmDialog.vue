<script setup>
import { computed, onBeforeUnmount } from 'vue'
import BaseDialog from './BaseDialog.vue'
import { resolveConfirm, useConfirmState } from '../composables/useConfirm'
import { useI18n } from '../composables/useI18n'

const state = useConfirmState()
const { lang } = useI18n()

const title = computed(
  () => state.value?.title || (lang.value === 'ar' ? 'تأكيد الإجراء' : 'Confirm action')
)
const confirmLabel = computed(
  () => state.value?.confirmLabel || (lang.value === 'ar' ? 'تأكيد' : 'Confirm')
)
const cancelLabel = computed(
  () => state.value?.cancelLabel || (lang.value === 'ar' ? 'إلغاء' : 'Cancel')
)

// Settle any pending promise if the dialog goes away (logout, session expiry).
onBeforeUnmount(() => resolveConfirm(false))
</script>

<template>
  <BaseDialog
    v-if="state"
    size="sm"
    labelledby="confirm-dialog-title"
    @close="resolveConfirm(false)"
  >
    <div class="p-space-lg space-y-space-md">
      <h2 id="confirm-dialog-title" class="font-headline-md text-headline-md text-on-surface">
        {{ title }}
      </h2>
      <p class="font-body-md text-body-md text-on-surface-variant whitespace-pre-line">
        {{ state.message }}
      </p>
      <div class="flex items-center justify-end gap-2 pt-space-sm">
        <button
          type="button"
          @click="resolveConfirm(false)"
          class="px-4 py-2 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-semibold cursor-pointer"
        >
          {{ cancelLabel }}
        </button>
        <button
          type="button"
          @click="resolveConfirm(true)"
          class="px-4 py-2 rounded-lg text-xs font-semibold cursor-pointer"
          :class="
            state.danger
              ? 'bg-error text-on-error hover:opacity-90'
              : 'bg-primary text-on-primary hover:bg-secondary'
          "
        >
          {{ confirmLabel }}
        </button>
      </div>
    </div>
  </BaseDialog>
</template>
