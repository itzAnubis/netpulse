<script setup>
import { useToast } from '../composables/useToast'

const { toasts, dismissToast } = useToast()
</script>

<template>
  <div class="fixed bottom-4 end-4 z-[100] flex flex-col gap-2 max-w-sm w-full pointer-events-none">
    <div
      v-for="toast in toasts"
      :key="toast.id"
      class="pointer-events-auto flex items-center justify-between gap-space-sm px-space-md py-space-sm rounded-xl shadow-lg text-body-sm font-medium transition-all"
      :class="
        toast.type === 'error'
          ? 'bg-error text-on-error'
          : toast.type === 'warning'
            ? 'bg-amber-600 text-white'
            : toast.type === 'success'
              ? 'bg-tertiary text-on-tertiary'
              : 'bg-inverse-surface text-inverse-on-surface'
      "
    >
      <div class="flex items-center gap-2 min-w-0">
        <span class="material-symbols-outlined text-[18px] shrink-0">
          {{
            toast.type === 'error'
              ? 'error'
              : toast.type === 'warning'
                ? 'warning'
                : toast.type === 'success'
                  ? 'check_circle'
                  : 'info'
          }}
        </span>
        <span class="break-words">{{ toast.message }}</span>
      </div>
      <button
        type="button"
        @click="dismissToast(toast.id)"
        class="opacity-75 hover:opacity-100 shrink-0 cursor-pointer"
      >
        <span class="material-symbols-outlined text-[16px]">close</span>
      </button>
    </div>
  </div>
</template>
