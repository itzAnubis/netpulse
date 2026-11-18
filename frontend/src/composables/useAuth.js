import { ref, computed } from 'vue'
import { apiGet, apiPost } from '../api/client'

const user = ref(null)
const needsSetup = ref(false)
const authChecked = ref(false)

export function useAuth() {
  const isAuthenticated = computed(() => Boolean(user.value))
  const isAdmin = computed(() => user.value?.role === 'admin')

  async function fetchAuth() {
    try {
      const status = await apiGet('/api/auth/status')
      needsSetup.value = Boolean(status.needs_setup)
      if (!needsSetup.value) {
        try {
          user.value = await apiGet('/api/auth/me')
        } catch {
          user.value = null
        }
      } else {
        user.value = null
      }
    } catch {
      user.value = null
    } finally {
      authChecked.value = true
    }
    return user.value
  }

  function setUser(u) {
    user.value = u
    needsSetup.value = false
    authChecked.value = true
  }

  function clearUser() {
    user.value = null
  }

  async function logout() {
    try {
      await apiPost('/api/auth/logout', {})
    } catch {
      // ignore
    }
    user.value = null
  }

  return {
    user,
    needsSetup,
    authChecked,
    isAuthenticated,
    isAdmin,
    fetchAuth,
    setUser,
    clearUser,
    logout,
  }
}
