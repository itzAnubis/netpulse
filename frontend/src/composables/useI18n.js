import { ref, computed } from 'vue'
import { apiPost } from '../api/client'
import { useAuth } from './useAuth'

const initialLang = (() => {
  try {
    const saved = localStorage.getItem('netpulse_lang')
    if (saved === 'en' || saved === 'ar') return saved
  } catch {}
  return 'ar'
})()
const currentLang = ref(initialLang)

// Apply the saved language's direction at startup, not only after a toggle.
if (typeof document !== 'undefined') {
  applyDocumentDirection(initialLang)
}

const AR = {
  // Navigation & Shell
  'NetPulse IP': 'NetPulse IP',
  'Subnet Scan': 'فحص الشبكة',
  'Live': 'مباشر',
  'Active NIC': 'كرت الشبكة النشط',
  'IP Devices & Topology': 'الأجهزة والشبكة',
  'PC Groups & Labs': 'مجموعات الأجهزة والمعامل',
  'Latency Map & Proximity': 'خريطة زمن الاستجابة',
  'Port Scanner & Services': 'فحص المنافذ والخدمات',
  'Subnet Health & Alerts': 'صحة الشبكة والتنبيهات',
  'User Manual': 'دليل الاستخدام',
  'Settings': 'الإعدادات',
  'All Configured Subnets': 'جميع الشبكات الفرعية',
  'Online': 'متصل',
  'Offline': 'غير متصل',
  'Avg Latency:': 'متوسط التأخير:',
  'Quick Scan / Rescan': 'فحص سريع / إعادة فحص',
  'Scanning...': 'جاري الفحص...',

  // IP Devices View
  'SQLite Inventory': 'قاعدة البيانات المحلية',
  'Last Scan:': 'آخر فحص:',
  'Never scanned': 'لم يتم الفحص بعد',
  'Known Devices': 'الأجهزة المعروفة',
  'Subnet Ping RTT': 'زمن استجابة الشبكة',
  'ms avg': 'مللي ثانية',
  'sampled': 'تم قياسها',
  'New (24h / 7d)': 'أجهزة جديدة (24س / 7أيام)',
  'this week': 'هذا الأسبوع',
  'Vendors:': 'الشركات المصنعة:',
  'Used IPs:': 'عناوين مستخدمة:',
  'High Latency (>20ms)': 'تأخير مرتفع (>20ms)',
  'nodes flagged': 'أجهزة متأخرة',
  'All sampled nodes ≤ 20ms': 'جميع الأجهزة المقاسة ≤ 20 مللي ثانية',
  'Subnet Device Inventory': 'سجل أجهزة الشبكة',
  'Live data from SQLite (devices_cache.db)': 'بيانات حقيقية من قاعدة البيانات (devices_cache.db)',
  'Export CSV': 'تصدير CSV',
  'Refresh': 'تحديث',
  'Filter IP, MAC, hostname, vendor...': 'ابحث بـ IP أو MAC أو الاسم أو الشركة...',
  'All': 'الكل',
  'High Ping (>20ms)': 'تأخير مرتفع (>20ms)',
  'Unconfirmed': 'غير مؤكد',
  'State & Host': 'الحالة والجهاز',
  'IP Address': 'عنوان IP',
  'Hardware / OUI': 'العتاد / الشركة',
  'RTT Latency': 'زمن الاستجابة',
  'Tags': 'الوسوم',
  'Actions': 'الإجراءات',
  'Not swept': 'لم يُقَس',
  'Confirm Device': 'تأكيد الجهاز',
  'Live Ping': 'فحص Ping مباشر',
  'Wake-on-LAN': 'تشغيل عن بُعد (WoL)',
  'Edit Name & Credentials': 'تعديل الاسم وكلمة المرور',
  'Download .RDP': 'تحميل ملف .RDP',
  'Copy IP': 'نسخ IP',
  'Subnet Utilization': 'استهلاك الشبكات الفرعية',
  'Tracked address pools from last scan': 'نطاقات العناوين من آخر فحص',
  'Vendor Distribution': 'توزيع الشركات المصنعة',
  'Top hardware manufacturers from MAC OUI lookup': 'أبرز الشركات المصنعة حسب عنوان MAC',
  'No devices in database yet.': 'لا توجد أجهزة في قاعدة البيانات بعد. اضغط على فحص سريع لاكتشاف شبكتك.',

  // Credentials Modal
  'Device Name & Credentials': 'اسم الجهاز وبيانات الدخول',
  'Custom Name': 'الاسم المخصص',
  'Remote Username': 'اسم المستخدم البعيد',
  'Remote Password': 'كلمة المرور البعيدة',
  'Leave blank to keep existing password': 'اتركه فارغاً للاحتفاظ بكلمة المرور الحالية',
  'Notes': 'ملاحظات',
  'Tags (comma-separated)': 'الوسوم (مفصولة بفاصلة)',
  'Cancel': 'إلغاء',
  'Save': 'حفظ',

  // Latency Map View
  'Proximity Engine': 'محرك القرب وزمن الاستجابة',
  'Nodes': 'أجهزة',
  'Local Latency Proximity Map & Cluster Graph': 'خريطة زمن الاستجابة والتجميع الشبكي',
  'Interactive radar: scroll to zoom, drag to pan, click any node to inspect.': 'خريطة تفاعلية: مرّر بعجلة الماوس للتكبير/التصغير، اسحب للتحرك، واضغط على أي جهاز للتفاصيل.',
  'Run Latency Sweep': 'قياس زمن الاستجابة للكل',
  'Running Latency Sweep...': 'جاري قياس التأخير...',
  'Radial Latency Convergence': 'التقارب الشعاعي لزمن الاستجابة',
  'Scroll to zoom · Drag to pan': 'مرّر للتكبير · اسحب للتحرك',
  'Nearest Network Neighbors': 'أقرب الأجهزة في الشبكة',
  'Live Ping (4 ICMP)': 'فحص Ping مباشر (4 حزم)',

  // Port Scanner View
  'Port Audit & Service Discovery': 'فحص المنافذ واكتشاف الخدمات',
  'Real TCP socket probing against discovered LAN hosts plus live local Windows TCP listeners.': 'فحص حقيقي لمنافذ TCP على أجهزة الشبكة بالإضافة إلى الخدمات المحلية النشطة على ويندوز.',
  'Initiate Port Probe': 'بدء فحص المنافذ',
  'Probing Sockets...': 'جاري الفحص...',
  'Target Host': 'الجهاز المستهدف',
  'Select Discovered Host': 'اختر جهازاً مكتشفاً',
  'Or Enter Custom IP': 'أو أدخل عنوان IP يدوياً',
  'Port Scan Profiles': 'قوالب فحص المنافذ',
  'Port Probe Results': 'نتائج فحص المنافذ',
  'Local Host Listeners': 'الخدمات المحلية المفتوحة',
  'Port / Proto': 'المنفذ / البروتوكول',
  'State': 'الحالة',
  'Service': 'الخدمة',

  // Subnet Health View
  'Subnet Health & Alerts': 'صحة الشبكة والتنبيهات',
  'Real-time address allocation matrix, IP/MAC conflict checks, and audit event feed from SQLite.': 'مصفوفة توزيع العناوين، كشف تعارض IP/MAC، وسجل الأحداث من قاعدة البيانات.',
  'Online / Total': 'متصل / الإجمالي',
  'IP / MAC Conflicts': 'تعارضات IP / MAC',
  'Conflicts Detected': 'توجد تعارضات',
  'Clear': 'سليم',
  'New Devices (24h)': 'أجهزة جديدة (24س)',
  'Subnet Health Score': 'مؤشر صحة الشبكة',
  'IP Allocation Matrix': 'مصفوفة توزيع عناوين IP',
  'Select any IP cell to inspect its real database state.': 'اختر أي مربع لمعاينة حالة العنوان من قاعدة البيانات.',
  'Cluster #': 'المجموعة #',
  'TARGET:': 'الهدف:',
  'Avg RTT:': 'متوسط التأخير:',
  'Conflict': 'تعارض',
  'Free': 'متاح',
  'Audit Event Feed': 'سجل الأحداث والتدقيق',

  // Settings View
  'SQLite Settings & Database Maintenance': 'إعدادات قاعدة البيانات والصيانة',
  'Configured Subnets (comma-separated CIDRs)': 'الشبكات الفرعية المستهدفة (مفصولة بفاصلة)',
  'Live Ping Count': 'عدد حزم Ping المباشر',
  'Prune Offline Devices After (days)': 'حذف الأجهزة غير المتصلة بعد (أيام)',
  'Wake-on-LAN UDP Port': 'منفذ Wake-on-LAN (UDP)',
  'Flag newly discovered devices': 'تمييز الأجهزة المكتشفة حديثاً',
  'Backup Database (VACUUM INTO)': 'نسخ احتياطي لقاعدة البيانات',
  'Save Configuration': 'حفظ الإعدادات',
}

function applyDocumentDirection(lang) {
  const isRtl = lang === 'ar'
  document.documentElement.lang = isRtl ? 'ar' : 'en'
  document.documentElement.dir = isRtl ? 'rtl' : 'ltr'
}

export function useI18n() {
  const lang = computed(() => currentLang.value)
  const isRtl = computed(() => currentLang.value === 'ar')

  function t(key) {
    if (currentLang.value === 'ar' && AR[key]) {
      return AR[key]
    }
    return key
  }

  function setLang(newLang, persist = true) {
    const clean = newLang === 'en' ? 'en' : 'ar'
    currentLang.value = clean
    applyDocumentDirection(clean)
    try {
      localStorage.setItem('netpulse_lang', clean)
    } catch {}
    if (persist) {
      const { isAdmin } = useAuth()
      if (isAdmin.value) {
        apiPost('/api/settings', { ui_language: clean }).catch(() => {})
      }
    }
  }

  function toggleLang() {
    setLang(currentLang.value === 'ar' ? 'en' : 'ar', true)
  }

  return {
    lang,
    isRtl,
    t,
    setLang,
    toggleLang,
  }
}
