import { ref } from 'vue'

const current = ref(null)
let resolver = null

/**
 * Open the shared confirm dialog and resolve with true/false.
 * Options: { title, message, confirmLabel, cancelLabel, danger }
 */
export function confirmAction(options = {}) {
  // Only one confirmation at a time; resolve any previous one as cancelled.
  if (resolver) {
    resolver(false)
    resolver = null
  }
  current.value = {
    title: '',
    message: '',
    confirmLabel: '',
    cancelLabel: '',
    danger: false,
    ...options,
  }
  return new Promise((resolve) => {
    resolver = resolve
  })
}

export function resolveConfirm(value) {
  if (resolver) resolver(value)
  resolver = null
  current.value = null
}

export function useConfirmState() {
  return current
}
