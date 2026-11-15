import { ref } from 'vue'

const toasts = ref([])
let nextId = 1

export function useToast() {
  function showToast(message, type = 'info', duration = 3800) {
    const id = nextId++
    toasts.value.push({ id, message, type })
    setTimeout(() => {
      dismissToast(id)
    }, duration)
  }

  function dismissToast(id) {
    toasts.value = toasts.value.filter((t) => t.id !== id)
  }

  return {
    toasts,
    showToast,
    dismissToast,
  }
}
