import { ref } from 'vue'

const toasts = ref([])
let nextId = 1

// Timers per toast so they can be paused while hovered or focused.
const timers = new Map()
const startedAt = new Map()
const remaining = new Map()

function schedule(id, ms) {
  remaining.set(id, ms)
  startedAt.set(id, Date.now())
  timers.set(
    id,
    setTimeout(() => dismissToast(id), ms)
  )
}

export function useToast() {
  function showToast(message, type = 'info', duration = 3800) {
    if (type === 'error') {
      // Errors persist, so de-duplicate and cap them to avoid an unbounded stack.
      const errors = toasts.value.filter((t) => t.type === 'error')
      if (errors.some((t) => t.message === message)) return
      if (errors.length >= 3) dismissToast(errors[0].id)
    }
    const id = nextId++
    toasts.value.push({ id, message, type })
    // Errors stay until dismissed: the user must be able to act on them.
    if (type !== 'error') schedule(id, duration)
  }

  function dismissToast(id) {
    const timer = timers.get(id)
    if (timer) clearTimeout(timer)
    timers.delete(id)
    startedAt.delete(id)
    remaining.delete(id)
    toasts.value = toasts.value.filter((t) => t.id !== id)
  }

  function pauseToast(id) {
    const timer = timers.get(id)
    if (!timer) return
    clearTimeout(timer)
    timers.delete(id)
    const elapsed = Date.now() - (startedAt.get(id) || Date.now())
    remaining.set(id, Math.max(800, (remaining.get(id) || 0) - elapsed))
  }

  function resumeToast(id) {
    if (timers.has(id)) return
    const ms = remaining.get(id)
    if (ms) schedule(id, ms)
  }

  return {
    toasts,
    showToast,
    dismissToast,
    pauseToast,
    resumeToast,
  }
}
