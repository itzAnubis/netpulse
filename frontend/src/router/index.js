import { createRouter, createWebHistory } from 'vue-router'
import { useAuth } from '../composables/useAuth'
import IpDevicesView from '../views/IpDevicesView.vue'
import PcGroupsView from '../views/PcGroupsView.vue'
import LatencyMapView from '../views/LatencyMapView.vue'
import PortScannerView from '../views/PortScannerView.vue'
import SubnetHealthView from '../views/SubnetHealthView.vue'
import SettingsView from '../views/SettingsView.vue'
import UserManualView from '../views/UserManualView.vue'
import AccessControlView from '../views/AccessControlView.vue'
import AlertsView from '../views/AlertsView.vue'
import AnalyticsView from '../views/AnalyticsView.vue'
import LoginView from '../views/LoginView.vue'

const routes = [
  { path: '/login', name: 'login', component: LoginView, meta: { public: true } },
  { path: '/', name: 'ip-devices', component: IpDevicesView },
  { path: '/groups', name: 'pc-groups', component: PcGroupsView },
  { path: '/latency', name: 'latency-map', component: LatencyMapView },
  { path: '/ports', name: 'port-scanner', component: PortScannerView },
  { path: '/health', name: 'subnet-health', component: SubnetHealthView },
  { path: '/access', name: 'access-control', component: AccessControlView },
  { path: '/alerts', name: 'alerts', component: AlertsView },
  { path: '/analytics', name: 'analytics', component: AnalyticsView },
  { path: '/manual', name: 'user-manual', component: UserManualView },
  { path: '/settings', name: 'settings', component: SettingsView },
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
    return { path: '/login' }
  }
  if (to.path === '/login' && isAuthenticated.value) {
    return { path: '/' }
  }
  return true
})

export default router
