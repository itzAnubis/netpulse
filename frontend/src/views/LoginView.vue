<script setup>
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { apiPost } from '../api/client'
import { useAuth } from '../composables/useAuth'
import { useI18n } from '../composables/useI18n'

const route = useRoute()
const router = useRouter()
const { authChecked, needsSetup, fetchAuth, setUser } = useAuth()
const { lang, toggleLang } = useI18n()

const username = ref('')
const password = ref('')
const confirmPassword = ref('')
const errorMsg = ref('')
const loading = ref(false)

onMounted(async () => {
  if (!authChecked.value) {
    await fetchAuth()
  }
})

async function handleSubmit() {
  errorMsg.value = ''
  if (needsSetup.value && password.value !== confirmPassword.value) {
    errorMsg.value = lang.value === 'ar' ? 'كلمتا المرور غير متطابقتين' : 'Passwords do not match'
    return
  }
  loading.value = true
  try {
    const endpoint = needsSetup.value ? '/api/auth/setup' : '/api/auth/login'
    const u = await apiPost(endpoint, {
      username: username.value.trim(),
      password: password.value,
    })
    setUser(u)
    const dest = typeof route.query.redirect === 'string' && route.query.redirect.startsWith('/') ? route.query.redirect : '/'
    router.replace(dest)
  } catch (err) {
    errorMsg.value = err.message
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="min-h-dvh flex items-center justify-center bg-background p-6">
    <main class="w-full max-w-md bg-surface-container-low border border-outline-variant/20 rounded-xl p-8 shadow-2xl">
      <div class="flex items-center gap-3 mb-6">
        <div class="w-10 h-10 rounded-lg bg-primary/15 border border-primary/30 flex items-center justify-center text-primary">
          <span class="material-symbols-outlined" aria-hidden="true">shield_lock</span>
        </div>
        <div>
          <h1 class="text-xl font-bold text-on-surface">NetPulse IP</h1>
          <p class="text-xs text-on-surface-variant">
            {{
              needsSetup
                ? (lang === 'ar' ? 'إعداد حساب المدير الأول (تشغيل محلي)' : 'First-run Admin Setup (Offline)')
                : (lang === 'ar' ? 'تسجيل الدخول إلى لوحة الشبكة' : 'Sign in to Network Inventory')
            }}
          </p>
        </div>
        <button
          type="button"
          @click="toggleLang"
          :aria-label="lang === 'ar' ? 'EN — Switch to English' : 'عربي — التبديل إلى العربية'"
          class="ms-auto px-2 py-1 rounded-lg border border-outline-variant/40 text-xs text-on-surface-variant hover:bg-surface-container cursor-pointer"
        >
          {{ lang === 'ar' ? 'EN' : 'عربي' }}
        </button>
      </div>

      <div
        v-if="needsSetup"
        class="mb-4 p-3 rounded-lg bg-primary/10 border border-primary/25 text-xs text-primary"
      >
        {{
          lang === 'ar'
            ? 'لا يوجد مستخدمون بعد. أنشئ حساب المدير الأول (كلمة المرور 10 أحرف على الأقل).'
            : 'No local accounts exist yet. Create the initial admin account (minimum 10 characters).'
        }}
      </div>

      <form @submit.prevent="handleSubmit" class="space-y-4">
        <div>
          <label for="login-username" class="block text-xs font-medium text-on-surface-variant mb-1">
            {{ lang === 'ar' ? 'اسم المستخدم' : 'Username' }}
          </label>
          <input
            id="login-username"
            v-model="username"
            type="text"
            required
            autocomplete="username"
            class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-sm text-on-surface focus:outline-none focus:border-primary"
          />
        </div>

        <div>
          <label for="login-password" class="block text-xs font-medium text-on-surface-variant mb-1">
            {{ lang === 'ar' ? 'كلمة المرور' : 'Password' }}
          </label>
          <input
            id="login-password"
            v-model="password"
            type="password"
            required
            :autocomplete="needsSetup ? 'new-password' : 'current-password'"
            class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-sm text-on-surface focus:outline-none focus:border-primary"
          />
        </div>

        <div v-if="needsSetup">
          <label for="login-confirm-password" class="block text-xs font-medium text-on-surface-variant mb-1">
            {{ lang === 'ar' ? 'تأكيد كلمة المرور' : 'Confirm Password' }}
          </label>
          <input
            id="login-confirm-password"
            v-model="confirmPassword"
            type="password"
            required
            autocomplete="new-password"
            class="w-full px-3 py-2 rounded-lg bg-surface-container border border-outline-variant/30 text-sm text-on-surface focus:outline-none focus:border-primary"
          />
        </div>

        <div v-if="errorMsg" role="alert" class="p-2.5 rounded-lg bg-error/15 border border-error/30 text-xs text-error">
          {{ errorMsg }}
        </div>

        <button
          type="submit"
          :disabled="loading"
          class="w-full py-2.5 rounded-lg bg-primary text-on-primary font-semibold text-sm hover:opacity-90 disabled:opacity-50 transition"
        >
          {{
            loading
              ? (lang === 'ar' ? 'جاري التحقق...' : 'Please wait...')
              : needsSetup
                ? (lang === 'ar' ? 'إنشاء حساب المدير' : 'Create Admin Account')
                : (lang === 'ar' ? 'تسجيل الدخول' : 'Sign In')
          }}
        </button>
      </form>
    </main>
  </div>
</template>
