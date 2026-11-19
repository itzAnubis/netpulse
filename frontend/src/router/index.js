import { createRouter, createWebHistory } from 'vue-router'
import { useAuth } from '../composables/useAuth'

const routes = [
  { path: '/login', name: 'login', component: () => import('../views/LoginView.vue'), meta: { public: true } },
  { path: '/', name: 'ip-devices', component: () => import('../views/IpDevicesView.vue') },
  { path: '/groups', name: 'pc-groups', component: () => import('../views/PcGroupsView.vue') },
  { path: '/latency', name: 'latency-map', component: () => import('../views/LatencyMapView.vue') },
  { path: '/ports', name: 'port-scanner', component: () => import('../views/PortScannerView.vue') },
  { path: '/health', name: 'subnet-health', component: () => import('../views/SubnetHealthView.vue') },
  { path: '/access', name: 'access-control', component: () => import('../views/AccessControlView.vue') },
  { path: '/alerts', name: 'alerts', component: () => import('../views/AlertsView.vue') },
  { path: '/analytics', name: 'analytics', component: () => import('../views/AnalyticsView.vue') },
  { path: '/manual', name: 'user-manual', component: () => import('../views/UserManualView.vue') },
  { path: '/settings', name: 'settings', component: () => import('../views/SettingsView.vue') },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach(async (to) => {
  const { authChecked, isAuthenticated, fetchAuth } = useAuth()
  if (!authChecked.value) {
    await fetchAuth()
  }
  if (!to.meta.public && !isAuthenticated.value) {
    return { path: '/login', query: to.fullPath && to.fullPath !== '/' ? { redirect: to.fullPath } : {} }
  }
  if (to.path === '/login' && isAuthenticated.value) {
    const dest = typeof to.query.redirect === 'string' && to.query.redirect.startsWith('/') ? to.query.redirect : '/'
    return { path: dest }
  }
  return true
})

export default router
