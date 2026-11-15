import { createRouter, createWebHistory } from 'vue-router'
import IpDevicesView from '../views/IpDevicesView.vue'
import LatencyMapView from '../views/LatencyMapView.vue'
import PortScannerView from '../views/PortScannerView.vue'
import SubnetHealthView from '../views/SubnetHealthView.vue'
import SettingsView from '../views/SettingsView.vue'
import UserManualView from '../views/UserManualView.vue'

const routes = [
  { path: '/', name: 'ip-devices', component: IpDevicesView },
  { path: '/latency', name: 'latency-map', component: LatencyMapView },
  { path: '/ports', name: 'port-scanner', component: PortScannerView },
  { path: '/health', name: 'subnet-health', component: SubnetHealthView },
  { path: '/manual', name: 'user-manual', component: UserManualView },
  { path: '/settings', name: 'settings', component: SettingsView },
]

export default createRouter({
  history: createWebHistory(),
  routes,
})
