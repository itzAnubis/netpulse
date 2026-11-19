<script setup>
import { useI18n } from '../composables/useI18n'

const { isRtl } = useI18n()
</script>

<template>
  <div class="flex flex-col w-full pb-margin max-w-5xl gap-space-lg">
    <div class="py-space-md">
      <div
        class="flex items-center gap-space-xs text-primary font-label-sm text-label-sm uppercase tracking-wider mb-1"
      >
        <span class="material-symbols-outlined text-[16px]">menu_book</span>
        <span>{{ isRtl ? 'الدليل الإرشادي للمشغّل' : 'Documentation & Operator Guide' }}</span>
      </div>
      <h1 class="font-headline-xl text-headline-xl text-on-surface">
        {{ isRtl ? 'دليل استخدام NetPulse IP' : 'NetPulse IP — User Manual' }}
      </h1>
      <p class="font-body-md text-body-md text-on-surface-variant mt-1">
        {{
          isRtl
            ? 'شرح شامل لطريقة عمل النظام، الفحص، الخريطة التفاعلية، بيانات الدخول، وملفات RDP.'
            : 'Everything you need to run scans, use the interactive proximity map, manage credentials, and maintain the database.'
        }}
      </p>
    </div>

    <section class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg space-y-space-sm">
      <h2 class="font-headline-md text-headline-md text-on-surface flex items-center gap-2">
        <span class="material-symbols-outlined text-primary text-[20px]">dashboard</span>
        {{ isRtl ? '1. صفحات النظام' : '1. Pages Overview' }}
      </h2>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-space-md">
        <div class="p-space-md rounded-xl bg-surface-container-low space-y-1">
          <div class="font-label-md text-label-md text-primary font-semibold">
            {{ isRtl ? 'الأجهزة والشبكة' : 'IP Devices & Topology' }}
          </div>
          <p class="font-body-sm text-body-sm text-on-surface-variant">
            {{
              isRtl
                ? 'عرض جميع الأجهزة من قاعدة البيانات، البحث والتصفية، تعديل الاسم وكلمة المرور، تحميل ملف .RDP، وإرسال Ping أو Wake-on-LAN.'
                : 'View all devices from SQLite, search/filter, edit name & credentials, download .RDP files, and run Ping or Wake-on-LAN.'
            }}
          </p>
        </div>

        <div class="p-space-md rounded-xl bg-surface-container-low space-y-1">
          <div class="font-label-md text-label-md text-primary font-semibold">
            {{ isRtl ? 'خريطة زمن الاستجابة' : 'Latency Map & Proximity' }}
          </div>
          <p class="font-body-sm text-body-sm text-on-surface-variant">
            {{
              isRtl
                ? 'خريطة تفاعلية: مرّر عجلة الماوس للتكبير والتصغير، واسحب بالماوس للتحرك. اضغط على أي جهاز لعرض تفاصيله وأقرب الأجهزة له.'
                : 'Interactive radar: scroll mouse wheel to zoom, click & drag to pan, and click any node to inspect nearest neighbors.'
            }}
          </p>
        </div>

        <div class="p-space-md rounded-xl bg-surface-container-low space-y-1">
          <div class="font-label-md text-label-md text-primary font-semibold">
            {{ isRtl ? 'فحص المنافذ والخدمات' : 'Port Scanner & Services' }}
          </div>
          <p class="font-body-sm text-body-sm text-on-surface-variant">
            {{
              isRtl
                ? 'فحص منافذ TCP لأي جهاز على الشبكة أو عنوان IP مخصص، مع عرض الخدمات المحلية المفتوحة على جهاز ويندوز.'
                : 'Probe TCP ports on any LAN host or custom IP, alongside live local Windows TCP listeners.'
            }}
          </p>
        </div>

        <div class="p-space-md rounded-xl bg-surface-container-low space-y-1">
          <div class="font-label-md text-label-md text-primary font-semibold">
            {{ isRtl ? 'صحة الشبكة والتنبيهات' : 'Subnet Health & Alerts' }}
          </div>
          <p class="font-body-sm text-body-sm text-on-surface-variant">
            {{
              isRtl
                ? 'مصفوفة 254 عنوان IP توضح العناوين المتصلة، غير المتصلة، المتاحة، والعناوين التي بها تعارض IP (باللون الأحمر)، بالإضافة إلى سجل الأحداث.'
                : '254-cell IP Allocation Matrix showing Online, Offline, Free, and Conflicted IPs (highlighted in red), plus the SQLite audit log.'
            }}
          </p>
        </div>

        <div class="p-space-md rounded-xl bg-surface-container-low space-y-1">
          <div class="font-label-md text-label-md text-primary font-semibold">
            {{ isRtl ? 'مجموعات الأجهزة والمعامل' : 'PC Groups & Labs' }}
          </div>
          <p class="font-body-sm text-body-sm text-on-surface-variant">
            {{
              isRtl
                ? 'تنظيم أجهزة المعامل في مجموعات، تشغيل جماعي (Wake-on-LAN)، وضع السكون، فتح المتصفح عن بُعد عبر WinRM، وتوليد سكريبتات التجهيز.'
                : 'Organize lab PCs into groups, trigger bulk Wake-on-LAN, remote Sleep, WinRM browser launches, and generate Windows setup scripts.'
            }}
          </p>
        </div>

        <div class="p-space-md rounded-xl bg-surface-container-low space-y-1">
          <div class="font-label-md text-label-md text-primary font-semibold">
            {{ isRtl ? 'التحكم بالوصول والتنبيهات والتحليلات' : 'Access Control, Alerts & Analytics' }}
          </div>
          <p class="font-body-sm text-body-sm text-on-surface-variant">
            {{
              isRtl
                ? 'إدارة قواعد جدار حماية ويندوز (NetInv)، متابعة التنبيهات وتأجيلها، مراقبة تغيّر عناوين IP والتذبذب، والبحث السريع عبر Ctrl+K.'
                : 'Manage Windows Firewall (NetInv) policies & drift reconciliation, acknowledge/snooze alerts, inspect IP churn & flapping, and use Ctrl+K for instant search.'
            }}
          </p>
        </div>
      </div>
    </section>

    <section class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg space-y-space-sm">
      <h2 class="font-headline-md text-headline-md text-on-surface flex items-center gap-2">
        <span class="material-symbols-outlined text-primary text-[20px]">touch_app</span>
        {{ isRtl ? '2. أزرار الإجراءات في جدول الأجهزة' : '2. Device Action Buttons' }}
      </h2>
      <ul class="space-y-space-xs font-body-sm text-body-sm text-on-surface-variant list-disc ps-5">
        <li>
          <strong>{{ isRtl ? 'تأكيد الجهاز (✓):' : 'Confirm (✓):' }}</strong>
          {{ isRtl ? 'يميز الجهاز كجهاز معروف ومعتمد في قاعدة البيانات.' : 'Marks a newly discovered device as recognized (confirmed = 1).' }}
        </li>
        <li>
          <strong>{{ isRtl ? 'تعديل الاسم وبيانات الدخول (✎):' : 'Edit Name & Credentials (✎):' }}</strong>
          {{ isRtl ? 'إدخال اسم مخصص، اسم مستخدم، كلمة مرور، وسوم، وملاحظات وحفظها في SQLite.' : 'Save custom name, remote username/password, tags, and notes into SQLite.' }}
        </li>
        <li>
          <strong>{{ isRtl ? 'تحميل .RDP (🖥️):' : 'Download .RDP (🖥️):' }}</strong>
          {{ isRtl ? 'ينشئ ويحمّل ملف اتصال سطح مكتب بعيد (.rdp) جاهزاً بعنوان IP واسم المستخدم.' : 'Generates and downloads a ready-to-open .rdp file with the host IP and saved username.' }}
        </li>
        <li>
          <strong>{{ isRtl ? 'فحص Ping مباشر (📈) و Wake-on-LAN (⏻):' : 'Live Ping (📈) & Wake-on-LAN (⏻):' }}</strong>
          {{ isRtl ? 'فحص فوري لزمن الاستجابة أو إرسال حزمة تشغيل الجهاز عبر الشبكة، مع إشعار فوري بالنتيجة.' : 'Runs live ICMP echo checks or sends a UDP Magic Packet with instant toast confirmation.' }}
        </li>
      </ul>
    </section>

    <section class="bg-surface-container-lowest rounded-xl shadow-sm p-space-lg space-y-space-sm">
      <h2 class="font-headline-md text-headline-md text-on-surface flex items-center gap-2">
        <span class="material-symbols-outlined text-primary text-[20px]">terminal</span>
        {{ isRtl ? '3. التشغيل النظيف وقاعدة البيانات' : '3. Starting Cleanly & Database' }}
      </h2>
      <div class="p-space-md rounded-xl bg-surface-container-low font-data-mono-sm text-data-mono-sm text-on-surface" dir="ltr">
        python -m uvicorn api:app --host 127.0.0.1 --port 8000
      </div>
      <p class="font-body-sm text-body-sm text-on-surface-variant">
        {{
          isRtl
            ? 'لبدء قاعدة بيانات جديدة: أوقف الخادم، احذف أو انقل ملف devices_cache.db، ثم أعد تشغيل الخادم.'
            : 'To start with a fresh database: stop uvicorn, move or delete devices_cache.db, and restart uvicorn.'
        }}
      </p>
    </section>
  </div>
</template>
