/* CleanRoom v2 — 100% Client-Side Security Report Viewer (0 External Calls, Strict Escaping) */
(function () {
	"use strict";

	const STORAGE_CHECKLIST = "cleanroom_v2_checklist";
	const STORAGE_THEME = "cleanroom_v2_theme";
	const STORAGE_LANG = "cleanroom_v2_lang";

	/* Embedded synthetic RFC 5737 demo report (mirrors demo_report.json for instant offline 1-click preview) */
	const SAMPLE_REPORT = {
		schema_version: "cleanroom.v1",
		generated_at: "2026-12-28T09:42:18Z",
		collector: {
			name: "CleanRoom X-Ray Offline Collector",
			version: "1.0.0",
			offline: true,
			read_only: true,
			sanitized: true,
		},
		risk_score: 78,
		verdict: "ALERT",
		summary_counts: {
			defender_threats: 1,
			defender_exclusions: 2,
			suspicious_drops_high: 2,
			persistence_flags: 3,
			network_flags: 1,
			high_risk_extensions: 1,
			off_hours_wakes: 4,
		},
		modules: {
			system_info: {
				status: "review",
				identity_masked: true,
				hostname: "PC-DEMO84",
				username: "USER-DEMO21",
				os_name: "Microsoft Windows 11 Pro (Demo Sample)",
				os_version: "10.0.22631",
				os_build: "22631",
				architecture: "AMD64",
				uptime_hours: 14.5,
				is_admin: true,
				powershell_ver: "5.1.22621",
				defender_status: {
					available: true,
					antivirus_enabled: true,
					realtime_protection: true,
					behavior_monitor_enabled: false,
					ioav_protection_enabled: true,
					tamper_protected: false,
					signature_age_days: 1,
					quick_scan_age_days: 12,
				},
			},
			defender_audit: {
				status: "alert",
				threat_count: 1,
				detection_count: 1,
				exclusion_count: 2,
				note: "",
				exclusions: {
					paths: ["%USERPROFILE%\\AppData\\Local\\Temp\\CacheSync"],
					processes: [],
					extensions: [".dll"],
					ips: [],
				},
				threats: [
					{
						threat_id: "2147900001",
						name: "TrojanSpy:Win32/DemoStealer!ml",
						severity_id: 5,
						is_active: false,
						did_execute: true,
						resources: [
							"file:_C:\\Users\\USER-DEMO\\AppData\\Local\\Temp\\CacheSync\\sync_helper.dll",
						],
					},
				],
				detections: [
					{
						threat_id: "2147900001",
						detected_at: "2026-12-27T02:18:44Z",
						process: "C:\\Windows\\System32\\rundll32.exe",
						action_ok: true,
						resources: [
							"%USERPROFILE%\\AppData\\Local\\Temp\\CacheSync\\sync_helper.dll",
						],
					},
				],
			},
			suspicious_drops: {
				status: "alert",
				files_checked: 348,
				flagged_count: 3,
				high_risk_cnt: 2,
				items: [
					{
						name: "sync_helper.dll",
						location: "%LOCALAPPDATA%",
						path: "%USERPROFILE%\\AppData\\Local\\Temp\\CacheSync\\sync_helper.dll",
						extension: ".dll",
						size_kb: 412.5,
						modified_at: "2026-12-26T23:51:10Z",
						created_at: "2026-12-26T23:51:10Z",
						recent_30d: true,
						sig_status: "NotSigned",
						signer: "",
						sha256:
							"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
						risk: "high",
					},
					{
						name: "update_check.ps1",
						location: "%APPDATA%",
						path: "%USERPROFILE%\\AppData\\Roaming\\NetUtilDemo\\update_check.ps1",
						extension: ".ps1",
						size_kb: 18.2,
						modified_at: "2026-12-27T01:09:03Z",
						created_at: "2026-12-27T01:09:03Z",
						recent_30d: true,
						sig_status: "NotSigned",
						signer: "",
						sha256:
							"8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
						risk: "high",
					},
					{
						name: "demo_installer_v2.exe",
						location: "Downloads",
						path: "%USERPROFILE%\\Downloads\\demo_installer_v2.exe",
						extension: ".exe",
						size_kb: 2940.0,
						modified_at: "2026-12-10T14:22:00Z",
						created_at: "2026-12-10T14:22:00Z",
						recent_30d: true,
						sig_status: "HashMismatch",
						signer: "Unknown Demo Publisher",
						sha256:
							"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
						risk: "medium",
					},
				],
			},
			power_timeline: {
				status: "review",
				window_days: 30,
				total_events: 8,
				off_hours_wakes: 4,
				events: [
					{
						event_id: 507,
						event_type: "Modern Standby (Exit/Wake)",
						provider: "Microsoft-Windows-Kernel-Power",
						time_utc: "2026-12-27T03:12:41Z",
						local_hour: 3,
						off_hours: true,
						summary: "The system is exiting connected standby (Demo event).",
					},
					{
						event_id: 506,
						event_type: "Modern Standby (Entering)",
						provider: "Microsoft-Windows-Kernel-Power",
						time_utc: "2026-12-27T02:44:15Z",
						local_hour: 2,
						off_hours: false,
						summary: "The system is entering connected standby (Demo event).",
					},
					{
						event_id: 107,
						event_type: "Wake (Kernel-Power Resume)",
						provider: "Microsoft-Windows-Kernel-Power",
						time_utc: "2026-12-27T02:05:19Z",
						local_hour: 2,
						off_hours: true,
						summary: "The system has resumed from sleep (Demo event).",
					},
					{
						event_id: 42,
						event_type: "Sleep (Entering)",
						provider: "Microsoft-Windows-Kernel-Power",
						time_utc: "2026-12-26T23:59:10Z",
						local_hour: 23,
						off_hours: false,
						summary: "The system is entering sleep (Demo event).",
					},
					{
						event_id: 1,
						event_type: "Wake (Power-Troubleshooter)",
						provider: "Microsoft-Windows-Power-Troubleshooter",
						time_utc: "2026-12-26T04:18:02Z",
						local_hour: 4,
						off_hours: true,
						summary: "Wake Source: Timer - Scheduled task wake (Demo event).",
					},
					{
						event_id: 107,
						event_type: "Wake (Kernel-Power Resume)",
						provider: "Microsoft-Windows-Kernel-Power",
						time_utc: "2026-12-25T01:49:33Z",
						local_hour: 1,
						off_hours: true,
						summary: "The system has resumed from sleep (Demo event).",
					},
					{
						event_id: 1,
						event_type: "Wake (Power-Troubleshooter)",
						provider: "Microsoft-Windows-Power-Troubleshooter",
						time_utc: "2026-12-24T10:04:11Z",
						local_hour: 10,
						off_hours: false,
						summary: "Wake Source: Power Button (Demo event).",
					},
					{
						event_id: 42,
						event_type: "Sleep (Entering)",
						provider: "Microsoft-Windows-Kernel-Power",
						time_utc: "2026-12-23T22:45:00Z",
						local_hour: 22,
						off_hours: false,
						summary: "The system is entering sleep (Demo event).",
					},
				],
			},
			persistence: {
				status: "alert",
				suspicious_count: 3,
				run_keys: [
					{
						hive: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
						name: "NetUtilSyncDemo",
						command:
							'rundll32.exe "%USERPROFILE%\\AppData\\Local\\Temp\\CacheSync\\sync_helper.dll",Init',
						suspicious: true,
					},
					{
						hive: "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
						name: "SecurityHealth",
						command: "C:\\Windows\\system32\\SecurityHealthSystray.exe",
						suspicious: false,
					},
				],
				startup_items: [
					{
						scope: "User",
						name: "DemoCloudSync.lnk",
						path: "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\DemoCloudSync.lnk",
						modified_at: "2026-12-26T23:54:00Z",
					},
				],
				scheduled_tasks: [
					{
						name: "DemoHealthRefresh",
						path: "\\",
						state: "Ready",
						action:
							'powershell.exe -WindowStyle Hidden -File "%USERPROFILE%\\AppData\\Roaming\\NetUtilDemo\\update_check.ps1"',
						suspicious: true,
					},
					{
						name: "DemoBackupWeekly",
						path: "\\DemoTools\\",
						state: "Ready",
						action: "C:\\Program Files\\DemoBackup\\backup.exe --quiet",
						suspicious: false,
					},
				],
				auto_services: [
					{
						name: "DemoAudioHelper",
						display: "Demo Audio Control Service",
						state: "Running",
						path: "C:\\Program Files\\DemoAudio\\service.exe",
						suspicious: false,
					},
				],
				hosts_overrides: ["198.51.100.42 verify-example.invalid"],
			},
			network_snapshot: {
				status: "alert",
				listening_count: 3,
				outbound_count: 4,
				suspicious_count: 1,
				listening: [
					{
						local_ip: "127.0.0.1",
						local_port: 44500,
						pid: 6120,
						process: "rundll32",
						path: "%USERPROFILE%\\AppData\\Local\\Temp\\CacheSync\\sync_helper.dll",
						suspicious: true,
					},
					{
						local_ip: "0.0.0.0",
						local_port: 445,
						pid: 4,
						process: "System",
						path: "",
						suspicious: false,
					},
					{
						local_ip: "127.0.0.1",
						local_port: 5173,
						pid: 4412,
						process: "node",
						path: "C:\\Program Files\\nodejs\\node.exe",
						suspicious: false,
					},
				],
				outbound: [
					{
						local_ip: "192.0.2.15",
						local_port: 53411,
						remote_ip: "203.0.113.77",
						remote_port: 8443,
						pid: 6120,
						process: "rundll32",
						path: "%USERPROFILE%\\AppData\\Local\\Temp\\CacheSync\\sync_helper.dll",
						suspicious: true,
					},
					{
						local_ip: "192.0.2.15",
						local_port: 53302,
						remote_ip: "198.51.100.10",
						remote_port: 443,
						pid: 3890,
						process: "chrome",
						path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
						suspicious: false,
					},
					{
						local_ip: "192.0.2.15",
						local_port: 53288,
						remote_ip: "198.51.100.25",
						remote_port: 443,
						pid: 3890,
						process: "chrome",
						path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
						suspicious: false,
					},
					{
						local_ip: "192.0.2.15",
						local_port: 53110,
						remote_ip: "203.0.113.12",
						remote_port: 443,
						pid: 2104,
						process: "msedge",
						path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
						suspicious: false,
					},
				],
			},
			browser_extensions: {
				status: "alert",
				total_count: 3,
				high_risk_count: 1,
				items: [
					{
						browser: "Chrome",
						profile: "Default",
						id: "demoextaaaaaaaaaaaaaaaaaaaaaaaaa",
						name: "Demo PDF FastHelper (Suspicious Sample)",
						version: "1.9.4",
						high_risk_permissions: [
							"cookies",
							"webRequest",
							"clipboardRead",
							"<all_urls>",
						],
						permission_count: 7,
						risk: "high",
					},
					{
						browser: "Chrome",
						profile: "Default",
						id: "demoextbbbbbbbbbbbbbbbbbbbbbbbbb",
						name: "Demo Dark Reader Style",
						version: "4.2.0",
						high_risk_permissions: ["scripting"],
						permission_count: 3,
						risk: "medium",
					},
					{
						browser: "Edge",
						profile: "Default",
						id: "demoextccccccccccccccccccccccccc",
						name: "Demo Notes Offline",
						version: "2.0.1",
						high_risk_permissions: [],
						permission_count: 1,
						risk: "low",
					},
				],
			},
		},
	};

	/* Clean minimal Lucide-style inline SVG icons (1.75px stroke) */
	const ICONS = {
		defender_audit:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.5 4.5 5.6v5.8c0 4.9 3.2 9.1 7.5 10.3 4.3-1.2 7.5-5.4 7.5-10.3V5.6L12 2.5Z"/></svg>',
		suspicious_drops:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M12 12v4"/><path d="M12 18h.01"/></svg>',
		persistence:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8Z"/></svg>',
		browser_extensions:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M15 7V5a2 2 0 0 0-4 0v2H7a2 2 0 0 0-2 2v4h2a2 2 0 0 1 0 4H5v2a2 2 0 0 0 2 2h4v-2a2 2 0 0 1 4 0v2h2a2 2 0 0 0 2-2v-4h-2a2 2 0 0 1 0-4h2V9a2 2 0 0 0-2-2h-2Z"/></svg>',
		network_snapshot:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/></svg>',
		power_timeline:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>',
	};

	const CARD_ORDER = [
		"defender_audit",
		"suspicious_drops",
		"persistence",
		"browser_extensions",
		"network_snapshot",
		"power_timeline",
	];

	const I18N = {
		en: {
			dir: "ltr",
			langBtn: "AR",
			pageTitle: "CleanRoom — Offline Windows Security Check",
			offlinePill: "100% Offline · Private",
			heroTitle: "Check your Windows PC safely — completely offline.",
			heroSub:
				"No passwords, no cookies, no uploads. Everything runs locally on your machine.",
			step1Title: "Get the offline scanner",
			step1Caption: "Read-only Windows package · 13 KB",
			btnDownloadZip: "Download Scanner (ZIP)",
			step1Line1: "Unzip the folder.",
			step1Line2: "Turn Wi-Fi or Airplane Mode on (disconnect internet).",
			step1Line3a: "Right-click",
			step1Line3b: "and choose Run as administrator.",
			viewSourceLink: "View source (.ps1 / .bat)",
			step2Title: "Inspect your report",
			step2Caption: "Opened locally via FileReader · 0 bytes uploaded",
			dropPrefix: "Drop",
			dropSuffix: "here or click to choose",
			dropHint: "Found inside Desktop\\CleanRoom_Bundle_* after scanning",
			btnSample: "Try Sample Report",
			step2Foot: "Zero tracking. Zero external requests.",
			trust1: "Runs in Airplane Mode",
			trust2: "Never reads passwords or cookies",
			trust3: "Never executes scanned files",
			dropAnywhere: "Drop cleanroom_report.json to open it locally",
			btnWhatsapp: "Copy WhatsApp Summary",
			btnCopied: "Copied!",
			btnDownloadJson: "Download Clean JSON",
			btnLoadAnother: "Load Another",
			privacyLabel: "Hide when copying or downloading:",
			chkHost: "PC name",
			chkUser: "Username",
			chkIp: "Local IPs",
			checklistTitle: "Recovery checklist",
			checklistSub: "Saved privately on this device",
			btnResetChecklist: "Reset progress",
			footerNote: "CleanRoom · Open source (MIT) · Runs 100% in your browser",
			sourceModalTitle: "Scanner source code",
			sourceModalSub: "Inspect every line before running it on Windows.",
			shaLabel: "SHA-256:",
			netClean: "0 network commands",
			netCheck: "commands to review",
			sampleTag: "Sample report",
			localTag: "Local report",
			copyBtn: "Copy",
			copiedShort: "Copied",
			dropBanner: {
				activeTitle: "Private 1-Time Drop Active",
				activeBefore: "Scan offline, then reconnect Wi-Fi briefly and drop ",
				activeAfter: " below to send it directly in 1 click.",
				sendingTitle: "Sending report directly…",
				sendingText:
					"Uploading your sanitized JSON once to the private receiver.",
				sentTitle: "Report sent safely ✓ — Turn off Wi-Fi now!",
				sentText:
					"Your report was received once and the private link is now permanently closed.",
				errorTitle: "Private drop unavailable",
				errorText:
					"This 1-time drop link is closed or expired. Ask for a fresh link, or click Copy WhatsApp Summary.",
				tooLargeText:
					"This report exceeds the 5 MB direct drop limit. Click Copy WhatsApp Summary or Download Clean JSON.",
				sampleBefore: "Sample report loaded — drop your real ",
				sampleAfter: " to enable Direct Send.",
				btnSend: "Send Report Directly",
				btnSending: "Sending…",
				btnSent: "Sent safely ✓",
			},
			verdicts: {
				clean: "All Clear",
				review: "Needs Review",
				alert: "High Risk",
			},
			headlines: {
				clean: "No obvious signs of compromise were found.",
				review: "A few items need a closer look.",
				alert: "High-risk signs found. Click the flagged cards below.",
			},
			pills: {
				ok: "OK",
				warnOne: "1 Warning",
				warnMany: "{n} Warnings",
				critOne: "1 Critical",
				critMany: "{n} Critical",
			},
			toasts: {
				sample: "Sample report loaded (synthetic demo data).",
				loaded: "Report opened locally. Nothing was uploaded.",
				invalid: "Please choose a valid cleanroom_report.json file.",
				waCopied: "WhatsApp summary copied.",
				exported: "Clean JSON downloaded.",
				resetDone: "Checklist progress cleared.",
				pathCopied: "Copied to clipboard.",
			},
			categories: {
				defender_audit: {
					title: "Windows Defender",
					subtitle: "Threats and antivirus exclusions",
				},
				suspicious_drops: {
					title: "Suspicious Files",
					subtitle: "Unsigned or risky files in user folders",
				},
				persistence: {
					title: "Startup & Persistence",
					subtitle: "Run keys, scheduled tasks, and auto-start services",
				},
				browser_extensions: {
					title: "Browser Extensions",
					subtitle: "IDs and high-risk permissions only (no cookies)",
				},
				network_snapshot: {
					title: "Network & Hosts",
					subtitle: "Active connections and modified hosts entries",
				},
				power_timeline: {
					title: "Power & Sleep Timeline",
					subtitle: "Unexpected wake events (42, 1, 107, 506, 507)",
				},
			},
		},
		ar: {
			dir: "rtl",
			langBtn: "EN",
			pageTitle: "CleanRoom — فحص آمن لحاسوب Windows بدون إنترنت",
			offlinePill: "100% أوفلاين · خاص",
			heroTitle: "افحص حاسوب Windows بأمان — بدون إنترنت نهائياً.",
			heroSub:
				"بدون كلمات سر، بدون كوكيز، بدون رفع أي ملف. كل شيء يبقى على جهازك فقط.",
			step1Title: "حمّل أداة الفحص الأوفلاين",
			step1Caption: "حزمة قراءة فقط لـ Windows · حجم 13 KB",
			btnDownloadZip: "تحميل السكانر (ZIP)",
			step1Line1: "فك الضغط عن المجلد.",
			step1Line2: "شغّل وضع الطيران أو أطفئ Wi-Fi (اقطع الإنترنت).",
			step1Line3a: "اضغط بالزر الأيمن على",
			step1Line3b: "ثم اختر التشغيل كمسؤول (Run as administrator).",
			viewSourceLink: "عرض الكود المصدري (.ps1 / .bat)",
			step2Title: "اعرض تقريرك",
			step2Caption: "يُفتح محلياً عبر FileReader · صفر بايت يُرسل",
			dropPrefix: "اسحب ملف",
			dropSuffix: "هنا أو اضغط للاختيار",
			dropHint: "تجد الملف داخل Desktop\\CleanRoom_Bundle_* بعد انتهاء الفحص",
			btnSample: "جرّب تقريراً تجريبياً",
			step2Foot: "بدون تتبع. بدون أي اتصال خارجي.",
			trust1: "يعمل في وضع الطيران",
			trust2: "لا يقرأ كلمات السر أو الكوكيز",
			trust3: "لا يشغّل أي ملف مفحوص",
			dropAnywhere: "أفلت cleanroom_report.json لفتحه محلياً",
			btnWhatsapp: "نسخ ملخص واتساب",
			btnCopied: "تم النسخ!",
			btnDownloadJson: "تحميل JSON منقّى",
			btnLoadAnother: "فتح تقرير آخر",
			privacyLabel: "إخفاء عند النسخ أو التحميل:",
			chkHost: "اسم الجهاز",
			chkUser: "اسم المستخدم",
			chkIp: "العناوين المحلية",
			checklistTitle: "قائمة خطة الاسترجاع",
			checklistSub: "محفوظة على هذا الجهاز فقط",
			btnResetChecklist: "إعادة الضبط",
			footerNote: "CleanRoom · مفتوح المصدر (MIT) · يعمل 100% في متصفحك",
			sourceModalTitle: "الكود المصدري للسكانر",
			sourceModalSub: "راجع كل سطر قبل تشغيله على Windows.",
			shaLabel: "بصمة SHA-256:",
			netClean: "0 أوامر شبكة",
			netCheck: "أوامر تحتاج مراجعة",
			sampleTag: "تقرير تجريبي",
			localTag: "تقرير محلي",
			copyBtn: "نسخ",
			copiedShort: "نُسخ",
			dropBanner: {
				activeTitle: "رابط إرسال خاص (لمرة واحدة) مفعّل",
				activeBefore: "سكاني أوفلاين، من بعد شغّل الويفي غير شوية، طيّح ",
				activeAfter: " لتحت وكليكي باش يتصيفط مباشرة.",
				sendingTitle: "جاري إرسال التقرير مباشرة…",
				sendingText: "يتم إرسال ملف JSON المنقّى مرة واحدة للمستقبل الخاص.",
				sentTitle: "تم إرسال التقرير بأمان ✓ — تقدر تسدّ الويفي دابا!",
				sentText: "وصل التقرير بنجاح وتسدّ الرابط الخاص نهائياً.",
				errorTitle: "تعذّر الإرسال المباشر",
				errorText:
					"هاد الرابط ديال مرة واحدة تسدّ ولا سالا وقتو. طلب رابط جديد، ولا كليكي على نسخ ملخص واتساب.",
				tooLargeText:
					"حجم التقرير أكثر من 5 MB. كليكي على نسخ ملخص واتساب أو تحميل JSON منقّى.",
				sampleBefore: "تقرير تجريبي — طيّح ملف ",
				sampleAfter: " الحقيقي باش يتفعّل زر الإرسال المباشر.",
				btnSend: "إرسال التقرير مباشرة",
				btnSending: "جاري الإرسال…",
				btnSent: "تم الإرسال ✓",
			},
			verdicts: {
				clean: "سليم",
				review: "يحتاج مراجعة",
				alert: "خطر مرتفع",
			},
			headlines: {
				clean: "لم يُعثر على مؤشرات اختراق واضحة.",
				review: "توجد بعض العناصر التي تستحق المراجعة.",
				alert: "تم رصد مؤشرات خطر مرتفع. اضغط على البطاقات المميزة أدناه.",
			},
			pills: {
				ok: "سليم",
				warnOne: "تحذير واحد",
				warnMany: "{n} تحذيرات",
				critOne: "خطر واحد",
				critMany: "{n} عناصر حرجة",
			},
			toasts: {
				sample: "تم تحميل التقرير التجريبي (بيانات اصطناعية آمنة).",
				loaded: "تم فتح التقرير محلياً. لم يُرفع أي شيء.",
				invalid: "الرجاء اختيار ملف cleanroom_report.json صالح.",
				waCopied: "تم نسخ ملخص واتساب المنقّى.",
				exported: "تم تحميل ملف JSON المنقّى.",
				resetDone: "تم تصفير قائمة الاسترجاع.",
				pathCopied: "تم النسخ إلى الحافظة.",
			},
			categories: {
				defender_audit: {
					title: "Windows Defender",
					subtitle: "التهديدات والاستثناءات المضافة لمضاد الفيروسات",
				},
				suspicious_drops: {
					title: "ملفات مشبوهة",
					subtitle: "ملفات غير موقّعة أو عالية الخطورة في مجلدات المستخدم",
				},
				persistence: {
					title: "التشغيل التلقائي والثبات",
					subtitle: "مفاتيح Run والمهام المجدولة والخدمات",
				},
				browser_extensions: {
					title: "إضافات المتصفح",
					subtitle: "المعرّفات والصلاحيات الخطيرة فقط (بدون كوكيز)",
				},
				network_snapshot: {
					title: "الشبكة وملف Hosts",
					subtitle: "الاتصالات النشطة وتعديلات hosts",
				},
				power_timeline: {
					title: "سجل الطاقة والسكون",
					subtitle: "أحداث الاستيقاظ غير المتوقعة (42, 1, 107, 506, 507)",
				},
			},
		},
	};

	/* 3-Stage Recovery Checklist — exactly 9 focused items (0/9 done) */
	const CHECKLIST_STAGES = [
		{
			id: "now",
			en: "Now",
			ar: "الآن",
			items: [
				{
					id: "now_1",
					enT: "Disconnect internet",
					enD: "Turn on Airplane Mode or unplug Ethernet until review is done.",
					arT: "اقطع الإنترنت فوراً",
					arD: "شغّل وضع الطيران أو افصل الكابل حتى تنهي المراجعة.",
				},
				{
					id: "now_2",
					enT: "Keep the scan folder on a clean USB",
					enD: "Save CleanRoom_Bundle_* before deleting any files or resetting.",
					arT: "احتفظ بمجلد الفحص على USB نقي",
					arD: "احفظ CleanRoom_Bundle_* قبل حذف أي ملف أو فرمطة الجهاز.",
				},
				{
					id: "now_3",
					enT: "Use a separate clean device for accounts",
					enD: "Do not change passwords or sign in from the flagged PC.",
					arT: "استعمل جهازاً آخر سليماً لحساباتك",
					arD: "لا تغيّر كلمات السر أو تسجّل الدخول من الحاسوب المشكوك فيه.",
				},
			],
		},
		{
			id: "day",
			en: "Within 24h",
			ar: "خلال 24 ساعة",
			items: [
				{
					id: "day_1",
					enT: "Lock primary email & recovery",
					enD: "Change password, log out all sessions, check forwarding rules, enable 2FA.",
					arT: "أغلق الإيميل الرئيسي والاسترجاع",
					arD: "غيّر كلمة السر، أنهِ الجلسات، راجع التحويل التلقائي، وفعّل 2FA.",
				},
				{
					id: "day_2",
					enT: "Rotate critical tokens & sessions",
					enD: "Revoke API keys, cloud/ad-account tokens, and sign out all devices.",
					arT: "جدّد المفاتيح والجلسات الحساسة",
					arD: "ألغِ مفاتيح API وجلسات السحابة والحسابات الإعلانية على كل الأجهزة.",
				},
				{
					id: "day_3",
					enT: "Pause browser sync & audit extensions",
					enD: "Remove high-risk extensions before syncing any profile to a new PC.",
					arT: "أوقف مزامنة المتصفح وراجع الإضافات",
					arD: "احذف الإضافات الخطيرة قبل مزامنة الحساب مع جهاز جديد.",
				},
			],
		},
		{
			id: "week",
			en: "This Week",
			ar: "هذا الأسبوع",
			items: [
				{
					id: "week_1",
					enT: "Clean Windows reinstall via official USB",
					enD: "Build official Microsoft install media on a clean PC and wipe partitions.",
					arT: "إعادة تثبيت Windows نظيف عبر USB رسمي",
					arD: "أنشئ وسائط التثبيت من موقع Microsoft على جهاز سليم وامسح الأقسام.",
				},
				{
					id: "week_2",
					enT: "Check bank & billing statements",
					enD: "Dispute any unauthorized charges and confirm card limits.",
					arT: "راجع كشوفات البنك والفواتير",
					arD: "اعترض على أي معاملات غير معروفة وتأكد من حدود البطاقة.",
				},
				{
					id: "week_3",
					enT: "Re-run CleanRoom to confirm All Clear",
					enD: "Run the offline scanner again on the rebuilt PC and verify 0 exclusions.",
					arT: "أعد تشغيل CleanRoom للتأكد من سلامة الجهاز",
					arD: "شغّل الفحص الأوفلاين على النظام الجديد وتأكد من عدم وجود استثناءات.",
				},
			],
		},
	];

	/* State */
	let lang = safeGet(STORAGE_LANG) === "ar" ? "ar" : "en";
	let theme = safeGet(STORAGE_THEME) === "dark" ? "dark" : "light";
	let currentReport = null;
	let currentSourceKind = "sample"; // "sample" | "local"
	let currentFileName = "";
	let selectedCategory = null;
	let sourceCache = { ps1: null, bat: null };
	let activeSourceTab = "ps1";
	let toastTimer = null;
	let waResetTimer = null;
	let dragDepth = 0;

	/* Opt-In Direct 1-Shot Drop state (strictly in-memory only; NEVER persisted) */
	const DROP_MAX_BYTES = 5 * 1024 * 1024;
	const DROP_PROD_RE = /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/i;
	const DROP_LOCAL_RE = /^http:\/\/127\.0\.0\.1:(\d{2,5})$/i;
	const DROP_TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
	let dropEndpoint = null;
	let dropToken = null;
	let dropActive = false;
	let dropStatus = "idle"; // "idle" | "active" | "sending" | "sent" | "error" | "too_large"
	let dropClosed = false;
	let dropSentSha = "";
	let dropSentBytes = 0;

	function parseOptInDropParams() {
		const rawHash = window.location.hash ? window.location.hash.slice(1) : "";
		const rawSearch = window.location.search
			? window.location.search.slice(1)
			: "";
		const hashParams = new URLSearchParams(rawHash);
		const searchParams = new URLSearchParams(rawSearch);
		const hasDrop = hashParams.has("drop") || searchParams.has("drop");
		const hasToken = hashParams.has("t") || searchParams.has("t");
		const params = hashParams.has("drop") ? hashParams : searchParams;

		if (hasDrop || hasToken) {
			try {
				if (
					window.history &&
					typeof window.history.replaceState === "function"
				) {
					window.history.replaceState(null, "", window.location.pathname);
				}
			} catch (e) {}
		}

		if (!hasDrop || !hasToken) return;
		const candidateDrop = String(params.get("drop") || "").trim();
		const candidateToken = String(params.get("t") || "").trim();
		if (!DROP_TOKEN_RE.test(candidateToken)) return;

		let validOrigin = false;
		if (DROP_PROD_RE.test(candidateDrop)) {
			validOrigin = true;
		} else {
			const localMatch = candidateDrop.match(DROP_LOCAL_RE);
			if (localMatch) {
				const portNum = Number(localMatch[1]);
				if (portNum >= 1 && portNum <= 65535) validOrigin = true;
			}
		}
		if (!validOrigin) return;

		dropEndpoint = candidateDrop;
		dropToken = candidateToken;
		dropActive = true;
		dropStatus = "active";
		dropClosed = false;
	}

	function formatBytes(n) {
		const num = Number(n || 0);
		if (num >= 1024 * 1024) return (num / (1024 * 1024)).toFixed(2) + " MB";
		if (num >= 1024) return (num / 1024).toFixed(1) + " KB";
		return num + " B";
	}

	function setTextWithFileCode(el, before, after) {
		el.textContent = "";
		el.appendChild(document.createTextNode(before));
		const code = document.createElement("code");
		code.className = "ltr-code";
		code.setAttribute("dir", "ltr");
		code.textContent = "cleanroom_report.json";
		el.appendChild(code);
		el.appendChild(document.createTextNode(after));
	}

	function renderDropUi() {
		const banner = document.getElementById("drop-banner");
		const sendBtn = document.getElementById("btn-send-direct");
		const sendLabel = document.getElementById("btn-send-direct-label");
		const waBtn = document.getElementById("btn-whatsapp");
		const sampleNote = document.getElementById("drop-sample-note");

		if (!dropActive) {
			banner.hidden = true;
			sendBtn.hidden = true;
			sampleNote.hidden = true;
			waBtn.classList.add("btn-primary");
			waBtn.classList.remove("btn-secondary");
			return;
		}

		const db = I18N[lang].dropBanner;
		const titleEl = document.getElementById("drop-banner-title");
		const textEl = document.getElementById("drop-banner-text");
		const metaEl = document.getElementById("drop-banner-meta");
		const iconActive = document.getElementById("drop-icon-active");
		const iconSent = document.getElementById("drop-icon-sent");
		const iconError = document.getElementById("drop-icon-error");

		banner.hidden = false;
		iconActive.hidden = true;
		iconSent.hidden = true;
		iconError.hidden = true;
		metaEl.hidden = true;

		if (dropStatus === "sent") {
			banner.setAttribute("data-state", "sent");
			iconSent.hidden = false;
			titleEl.textContent = db.sentTitle;
			textEl.textContent = db.sentText;
			const parts = [];
			if (/^[a-f0-9]{12,64}$/i.test(dropSentSha)) {
				parts.push("SHA-256: " + dropSentSha.slice(0, 12));
			}
			if (dropSentBytes > 0) {
				parts.push(formatBytes(dropSentBytes));
			}
			if (parts.length > 0) {
				metaEl.textContent = parts.join(" · ");
				metaEl.hidden = false;
			}
		} else if (dropStatus === "error" || dropStatus === "too_large") {
			banner.setAttribute("data-state", "error");
			iconError.hidden = false;
			titleEl.textContent = db.errorTitle;
			textEl.textContent =
				dropStatus === "too_large" ? db.tooLargeText : db.errorText;
		} else if (dropStatus === "sending") {
			banner.setAttribute("data-state", "active");
			iconActive.hidden = false;
			titleEl.textContent = db.sendingTitle;
			textEl.textContent = db.sendingText;
		} else {
			banner.setAttribute("data-state", "active");
			iconActive.hidden = false;
			titleEl.textContent = db.activeTitle;
			setTextWithFileCode(textEl, db.activeBefore, db.activeAfter);
		}

		const isLocalReport =
			Boolean(currentReport) && currentSourceKind === "local";
		const isSampleReport =
			Boolean(currentReport) && currentSourceKind === "sample";

		if (isSampleReport && dropStatus !== "sent") {
			sampleNote.hidden = false;
			setTextWithFileCode(sampleNote, db.sampleBefore, db.sampleAfter);
		} else {
			sampleNote.hidden = true;
		}

		if (isLocalReport) {
			sendBtn.hidden = false;
			waBtn.classList.remove("btn-primary");
			waBtn.classList.add("btn-secondary");
			if (dropStatus === "sent") {
				sendLabel.textContent = db.btnSent;
				sendBtn.disabled = true;
			} else if (dropStatus === "sending") {
				sendLabel.textContent = db.btnSending;
				sendBtn.disabled = true;
			} else if (dropClosed || !dropToken) {
				sendLabel.textContent = db.btnSend;
				sendBtn.disabled = true;
			} else {
				sendLabel.textContent = db.btnSend;
				sendBtn.disabled = false;
			}
		} else {
			sendBtn.hidden = true;
			waBtn.classList.add("btn-primary");
			waBtn.classList.remove("btn-secondary");
		}
	}

	async function sendReportDirectly() {
		if (
			!dropActive ||
			!dropEndpoint ||
			!dropToken ||
			dropClosed ||
			dropStatus === "sending" ||
			dropStatus === "sent"
		) {
			return;
		}
		if (!currentReport || currentSourceKind !== "local") return;

		const clean = buildRedactedReport(currentReport);
		if (!clean || typeof clean !== "object" || Array.isArray(clean)) {
			showToast(I18N[lang].toasts.invalid);
			return;
		}

		const payload = JSON.stringify(clean);
		const byteLen =
			typeof TextEncoder === "function"
				? new TextEncoder().encode(payload).length
				: payload.length;
		if (byteLen > DROP_MAX_BYTES) {
			dropStatus = "too_large";
			renderDropUi();
			return;
		}

		const endpoint = dropEndpoint;
		const token = dropToken;
		dropStatus = "sending";
		renderDropUi();

		try {
			const res = await fetch(endpoint + "/upload", {
				method: "POST",
				mode: "cors",
				credentials: "omit",
				headers: {
					"Content-Type": "application/json",
					"X-CleanRoom-Token": token,
				},
				body: payload,
			});

			if (res.ok) {
				let data = null;
				try {
					data = await res.json();
				} catch (e) {}
				if (data && data.ok === true) {
					dropStatus = "sent";
					dropClosed = true;
					dropToken = null;
					dropEndpoint = null;
					dropSentSha = typeof data.sha256 === "string" ? data.sha256 : "";
					dropSentBytes = Number(data.bytes || byteLen);
					renderDropUi();
					window.scrollTo({ top: 0, behavior: "smooth" });
					return;
				}
			}

			if (res.status === 410 || res.status === 403) {
				dropClosed = true;
				dropToken = null;
				dropEndpoint = null;
			}
			dropStatus = res.status === 413 ? "too_large" : "error";
			renderDropUi();
			window.scrollTo({ top: 0, behavior: "smooth" });
		} catch (e) {
			dropStatus = "error";
			renderDropUi();
			window.scrollTo({ top: 0, behavior: "smooth" });
		}
	}

	/* Safe storage helpers */
	function safeGet(key) {
		try {
			return localStorage.getItem(key);
		} catch (e) {
			return null;
		}
	}

	function safeSet(key, val) {
		try {
			localStorage.setItem(key, val);
		} catch (e) {}
	}

	/* Strict HTML escaper — EVERY dynamic string must pass through esc() or textContent */
	function esc(val) {
		return String(val === null || val === undefined ? "" : val)
			.replace(/&/g, "&amp;")
			.replace(/</g, "&lt;")
			.replace(/>/g, "&gt;")
			.replace(/"/g, "&quot;")
			.replace(/'/g, "&#39;");
	}

	function showToast(msg) {
		const el = document.getElementById("toast");
		el.textContent = msg;
		el.classList.add("show");
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function () {
			el.classList.remove("show");
		}, 2600);
	}

	function copyText(text, onDone) {
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard
				.writeText(text)
				.then(function () {
					if (onDone) onDone();
				})
				.catch(function () {
					fallbackCopy(text);
					if (onDone) onDone();
				});
		} else {
			fallbackCopy(text);
			if (onDone) onDone();
		}
	}

	function fallbackCopy(text) {
		const ta = document.createElement("textarea");
		ta.value = text;
		ta.setAttribute("readonly", "");
		ta.style.position = "fixed";
		ta.style.opacity = "0";
		ta.style.top = "-9999px";
		document.body.appendChild(ta);
		ta.select();
		try {
			document.execCommand("copy");
		} catch (e) {}
		document.body.removeChild(ta);
	}

	/* Redaction helpers (identical security model to v1) */
	function redactSecrets(s) {
		if (typeof s !== "string") return s;
		return s
			.replace(
				/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
				"[REDACTED:JWT]",
			)
			.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi, "[REDACTED:BEARER]")
			.replace(/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/gi, "[REDACTED:GH_TOKEN]")
			.replace(/\bsk-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED:SK_KEY]")
			.replace(/\bAIza[0-9A-Za-z_-]{30,}\b/g, "[REDACTED:G_API_KEY]")
			.replace(
				/\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["']?[^\s"',;]{6,}/gi,
				"$1=[REDACTED]",
			);
	}

	function isLocalIp(ip) {
		if (typeof ip !== "string") return false;
		return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.2\.|0\.0\.0\.0|::1|fe80:)/i.test(
			ip.trim(),
		);
	}

	function buildRedactedReport(report) {
		const stripHost = document.getElementById("chk-strip-host").checked;
		const stripUser = document.getElementById("chk-strip-user").checked;
		const stripIp = document.getElementById("chk-strip-ip").checked;
		const sys = (report && report.modules && report.modules.system_info) || {};
		const rawHost = typeof sys.hostname === "string" ? sys.hostname : "";
		const rawUser = typeof sys.username === "string" ? sys.username : "";

		function walk(val, key) {
			if (val === null || val === undefined) return val;
			if (typeof val === "string") {
				let s = redactSecrets(val);
				if (stripHost && key === "hostname") return "[HOST-REDACTED]";
				if (stripUser && key === "username") return "[USER-REDACTED]";
				if (stripHost && rawHost.length > 2)
					s = s.split(rawHost).join("[HOST-REDACTED]");
				if (stripUser && rawUser.length > 2)
					s = s.split(rawUser).join("[USER-REDACTED]");
				if (stripIp && key === "local_ip") return "[LOCAL-IP]";
				if (stripIp && isLocalIp(s)) return "[LOCAL-IP]";
				return s;
			}
			if (Array.isArray(val))
				return val.map(function (it) {
					return walk(it, key);
				});
			if (typeof val === "object") {
				const out = {};
				Object.keys(val).forEach(function (k) {
					out[k] = walk(val[k], k);
				});
				return out;
			}
			return val;
		}
		return walk(report, "");
	}

	/* Level & count helpers */
	function normalizeLevel(st) {
		if (st === "alert" || st === "review" || st === "clean") return st;
		return "clean";
	}

	function getHostsOverrides(report) {
		const p = report && report.modules && report.modules.persistence;
		return p && Array.isArray(p.hosts_overrides) ? p.hosts_overrides : [];
	}

	function formatPill(level, count) {
		const p = I18N[lang].pills;
		if (level === "clean") return p.ok;
		if (level === "alert") {
			if (count === 1) return p.critOne;
			if (count > 1) return p.critMany.replace("{n}", String(count));
			return I18N[lang].verdicts.alert;
		}
		if (count === 1) return p.warnOne;
		if (count > 1) return p.warnMany.replace("{n}", String(count));
		return I18N[lang].verdicts.review;
	}

	function getCategoryMetrics(report, key) {
		const mods = (report && report.modules) || {};
		const m = mods[key] || {};
		const rawLevel = normalizeLevel(m.status);
		const isAr = lang === "ar";

		if (key === "defender_audit") {
			const threats = Number(
				m.threat_count || (m.threats && m.threats.length) || 0,
			);
			const excl = Number(m.exclusion_count || 0);
			const pillCount = threats > 0 ? threats : excl;
			const level = threats > 0 ? "alert" : excl > 0 ? "review" : rawLevel;
			const summary =
				threats === 0 && excl === 0
					? isAr
						? "لا توجد تهديدات أو استثناءات"
						: "No threats or exclusions found"
					: isAr
						? threats + " تهديد · " + excl + " استثناءات"
						: threats +
							(threats === 1 ? " threat" : " threats") +
							" · " +
							excl +
							(excl === 1 ? " exclusion" : " exclusions");
			return {
				level: level,
				pill: formatPill(level, pillCount),
				summary: summary,
			};
		}

		if (key === "suspicious_drops") {
			const high = Number(m.high_risk_cnt || 0);
			const flagged = Number(
				m.flagged_count || (m.items && m.items.length) || 0,
			);
			const pillCount = high > 0 ? high : flagged;
			const level = high > 0 ? "alert" : flagged > 0 ? "review" : rawLevel;
			const summary =
				flagged === 0
					? isAr
						? "لا توجد ملفات مشبوهة"
						: "No flagged files in user folders"
					: isAr
						? high + " عالي الخطورة · " + flagged + " ملف مرصود"
						: high + " high risk · " + flagged + " flagged";
			return {
				level: level,
				pill: formatPill(level, pillCount),
				summary: summary,
			};
		}

		if (key === "persistence") {
			const flags = Number(m.suspicious_count || 0);
			const level = rawLevel;
			const summary =
				flags === 0
					? isAr
						? "لا توجد عناصر تشغيل مشبوهة"
						: "No suspicious startup entries"
					: isAr
						? flags + " عناصر تشغيل مشبوهة"
						: flags +
							(flags === 1
								? " flagged startup entry"
								: " flagged startup entries");
			return { level: level, pill: formatPill(level, flags), summary: summary };
		}

		if (key === "browser_extensions") {
			const high = Number(m.high_risk_count || 0);
			const total = Number(m.total_count || (m.items && m.items.length) || 0);
			const level = high > 0 ? "alert" : rawLevel;
			const summary =
				high === 0
					? isAr
						? total + " إضافات مفحوصة بدون صلاحيات خطيرة"
						: total + " checked · no high-risk permissions"
					: isAr
						? high + " إضافة بصلاحيات عالية من أصل " + total
						: high + " high-risk of " + total + " checked";
			return { level: level, pill: formatPill(level, high), summary: summary };
		}

		if (key === "network_snapshot") {
			const netFlags = Number(m.suspicious_count || 0);
			const hosts = getHostsOverrides(report);
			const totalFlags = netFlags + hosts.length;
			const outCount = Number(
				m.outbound_count || (m.outbound && m.outbound.length) || 0,
			);
			const level = totalFlags > 0 ? "alert" : rawLevel;
			const summary =
				totalFlags === 0
					? isAr
						? outCount + " اتصالات نشطة · hosts سليم"
						: outCount + " outbound · default hosts file"
					: isAr
						? netFlags + " اتصال مشبوه · " + hosts.length + " تعديل hosts"
						: netFlags +
							" flagged socket" +
							(netFlags === 1 ? "" : "s") +
							" · " +
							hosts.length +
							" hosts edit" +
							(hosts.length === 1 ? "" : "s");
			return {
				level: level,
				pill: formatPill(level, totalFlags),
				summary: summary,
			};
		}

		/* power_timeline */
		const wakes = Number(m.off_hours_wakes || 0);
		const days = Number(m.window_days || 30);
		const level = wakes > 0 ? "review" : rawLevel;
		const summary =
			wakes === 0
				? isAr
					? "لا توجد أحداث استيقاظ ليلية غير متوقعة"
					: "No unexpected night wakes"
				: isAr
					? wakes + " استيقاظ ليلي خلال " + days + " يوماً"
					: wakes + " night wakes in last " + days + " days";
		return { level: level, pill: formatPill(level, wakes), summary: summary };
	}

	/* Theme & Language */
	function applyTheme() {
		document.documentElement.setAttribute("data-theme", theme);
		document.getElementById("icon-moon").hidden = theme === "dark";
		document.getElementById("icon-sun").hidden = theme !== "dark";
	}

	function applyI18n() {
		const t = I18N[lang];
		document.documentElement.lang = lang;
		document.documentElement.dir = t.dir;
		document.title = t.pageTitle;
		document.getElementById("btn-lang-label").textContent = t.langBtn;

		document.querySelectorAll("[data-i18n]").forEach(function (el) {
			const k = el.getAttribute("data-i18n");
			if (typeof t[k] === "string") el.textContent = t[k];
		});

		if (currentReport) {
			renderReport();
		}
		renderDropUi();
		renderChecklist();
	}

	/* Render Report View */
	function renderReport() {
		const t = I18N[lang];
		const r = currentReport;
		if (!r) return;

		document.getElementById("view-landing").hidden = true;
		document.getElementById("view-report").hidden = false;

		const score = Math.max(0, Math.min(100, Number(r.risk_score || 0)));
		const rawVerdict = String(
			r.verdict || (score >= 55 ? "ALERT" : score >= 20 ? "REVIEW" : "CLEAN"),
		).toLowerCase();
		const level =
			rawVerdict === "alert"
				? "alert"
				: rawVerdict === "review"
					? "review"
					: "clean";

		const banner = document.getElementById("verdict-banner");
		banner.setAttribute("data-level", level);

		const badge = document.getElementById("verdict-badge");
		badge.setAttribute("data-level", level);
		badge.textContent = t.verdicts[level];

		document.getElementById("verdict-score").textContent = score + " / 100";
		document.getElementById("source-tag").textContent =
			currentSourceKind === "sample"
				? t.sampleTag
				: currentFileName
					? t.localTag + " · " + currentFileName.slice(0, 28)
					: t.localTag;
		document.getElementById("verdict-headline").textContent =
			t.headlines[level];

		const sys = (r.modules && r.modules.system_info) || {};
		const ts = r.generated_at
			? String(r.generated_at).slice(0, 16).replace("T", " ") + " UTC"
			: "—";
		const host = sys.hostname || "REDACTED";
		const osLabel = sys.os_build
			? "Windows Build " + sys.os_build
			: sys.os_name || "Windows";
		document.getElementById("verdict-meta").textContent =
			host + " · " + osLabel + " · " + ts;

		renderStatusGrid();
		renderDetailPanel();
		renderDropUi();
	}

	function renderStatusGrid() {
		const t = I18N[lang];
		const grid = document.getElementById("status-grid");
		grid.innerHTML = "";

		CARD_ORDER.forEach(function (key) {
			const meta = t.categories[key];
			const info = getCategoryMetrics(currentReport, key);
			const btn = document.createElement("button");
			btn.type = "button";
			btn.className =
				"cat-card" + (selectedCategory === key ? " selected" : "");
			btn.setAttribute("data-level", info.level);
			btn.setAttribute(
				"aria-pressed",
				selectedCategory === key ? "true" : "false",
			);
			btn.setAttribute("data-category", key);
			btn.innerHTML =
				'<div class="cat-top">' +
				'<span class="cat-icon" aria-hidden="true">' +
				ICONS[key] +
				"</span>" +
				'<span class="status-pill" data-level="' +
				esc(info.level) +
				'">' +
				esc(info.pill) +
				"</span>" +
				"</div>" +
				"<div>" +
				'<h3 class="cat-title">' +
				esc(meta.title) +
				"</h3>" +
				'<p class="cat-summary">' +
				esc(info.summary) +
				"</p>" +
				"</div>";

			btn.addEventListener("click", function () {
				selectedCategory = selectedCategory === key ? null : key;
				renderStatusGrid();
				renderDetailPanel();
				if (selectedCategory) {
					const panel = document.getElementById("detail-panel");
					panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
				}
			});
			grid.appendChild(btn);
		});
	}

	function buildFindingRow(opts) {
		const t = I18N[lang];
		const level = normalizeLevel(opts.level);
		let html =
			'<div class="finding-row">' +
			'<div class="finding-row-top">' +
			'<div class="finding-title-group">' +
			'<span class="sev-dot" data-level="' +
			esc(level) +
			'" aria-hidden="true"></span>' +
			'<span class="finding-title" dir="auto">' +
			esc(opts.title) +
			"</span>" +
			"</div>";

		if (opts.badge) {
			html +=
				'<span class="status-pill" data-level="' +
				esc(level) +
				'">' +
				esc(opts.badge) +
				"</span>";
		}
		html += "</div>";

		if (opts.desc) {
			html += '<p class="finding-desc">' + esc(opts.desc) + "</p>";
		}

		(opts.tech || []).filter(Boolean).forEach(function (val) {
			html +=
				'<div class="tech-line">' +
				"<code>" +
				esc(val) +
				"</code>" +
				'<button type="button" class="mini-copy-btn" data-copy="' +
				esc(val) +
				'">' +
				esc(t.copyBtn) +
				"</button>" +
				"</div>";
		});

		html += "</div>";
		return html;
	}

	function buildSection(title, count, bodyHtml) {
		return (
			'<div><h3 class="finding-section-title"><span>' +
			esc(title) +
			"</span><span>" +
			esc(count) +
			'</span></h3><div class="finding-list">' +
			bodyHtml +
			"</div></div>"
		);
	}

	function renderDetailPanel() {
		const panel = document.getElementById("detail-panel");
		if (!selectedCategory || !currentReport || !currentReport.modules) {
			panel.hidden = true;
			return;
		}

		const key = selectedCategory;
		const t = I18N[lang];
		const isAr = lang === "ar";
		const catMeta = t.categories[key];
		const info = getCategoryMetrics(currentReport, key);
		const m = currentReport.modules[key] || {};

		document.getElementById("detail-icon").innerHTML = ICONS[key];
		document.getElementById("detail-title").textContent = catMeta.title;
		document.getElementById("detail-subtitle").textContent = catMeta.subtitle;
		const pill = document.getElementById("detail-pill");
		pill.textContent = info.pill;
		pill.setAttribute("data-level", info.level);

		let html = "";

		if (key === "defender_audit") {
			const threats = Array.isArray(m.threats) ? m.threats : [];
			const ex = m.exclusions || {};
			const exAll = []
				.concat(
					(ex.paths || []).map(function (v) {
						return { k: isAr ? "مسار" : "Path", v: v };
					}),
				)
				.concat(
					(ex.processes || []).map(function (v) {
						return { k: isAr ? "عملية" : "Process", v: v };
					}),
				)
				.concat(
					(ex.extensions || []).map(function (v) {
						return { k: isAr ? "امتداد" : "Extension", v: v };
					}),
				)
				.concat(
					(ex.ips || []).map(function (v) {
						return { k: "IP", v: v };
					}),
				);

			const tRows =
				threats.length === 0
					? '<div class="empty-state">' +
						esc(isAr ? "لم يتم تسجيل تهديدات." : "No threats recorded.") +
						"</div>"
					: threats
							.map(function (th) {
								const lvl = th.is_active || th.did_execute ? "alert" : "review";
								const desc = isAr
									? "نشط: " +
										(th.is_active ? "نعم" : "لا") +
										" · تم تشغيله: " +
										(th.did_execute ? "نعم" : "لا")
									: "Active: " +
										(th.is_active ? "Yes" : "No") +
										" · Executed: " +
										(th.did_execute ? "Yes" : "No");
								return buildFindingRow({
									level: lvl,
									title: th.name || th.threat_id || "Threat",
									badge: "Sev " + (th.severity_id || "?"),
									desc: desc,
									tech: (th.resources || []).slice(0, 3),
								});
							})
							.join("");
			html += buildSection(
				isAr ? "التهديدات المرصودة" : "Detected threats",
				threats.length,
				tRows,
			);

			const eRows =
				exAll.length === 0
					? '<div class="empty-state">' +
						esc(
							isAr
								? "لا توجد استثناءات مضافة في Defender."
								: "No Defender exclusions found.",
						) +
						"</div>"
					: exAll
							.map(function (it) {
								return buildFindingRow({
									level: "alert",
									title: it.k,
									badge: isAr ? "استثناء" : "Excluded",
									desc: isAr
										? "مستثنى من الفحص الفوري لمضاد الفيروسات."
										: "Skipped by real-time antivirus scanning.",
									tech: [it.v],
								});
							})
							.join("");
			html += buildSection(
				isAr ? "استثناءات مضاد الفيروسات" : "Antivirus exclusions",
				exAll.length,
				eRows,
			);
		} else if (key === "suspicious_drops") {
			const items = Array.isArray(m.items) ? m.items : [];
			const rows =
				items.length === 0
					? '<div class="empty-state">' +
						esc(
							isAr ? "لم يتم رصد ملفات مشبوهة." : "No suspicious files found.",
						) +
						"</div>"
					: items
							.map(function (d) {
								const lvl =
									d.risk === "high"
										? "alert"
										: d.risk === "medium"
											? "review"
											: "clean";
								const desc =
									(d.location || "") +
									" · " +
									(d.size_kb || 0) +
									" KB · " +
									(d.modified_at || "");
								const tech = [d.path];
								if (d.sha256) tech.push("SHA-256: " + d.sha256);
								return buildFindingRow({
									level: lvl,
									title: d.name || "Unknown file",
									badge: d.sig_status || String(d.risk || "").toUpperCase(),
									desc: desc,
									tech: tech,
								});
							})
							.join("");
			html += buildSection(
				(isAr ? "ملفات مرصودة (من أصل " : "Flagged files (of ") +
					(m.files_checked || 0) +
					(isAr ? ")" : " checked)"),
				items.length,
				rows,
			);
		} else if (key === "persistence") {
			const runs = Array.isArray(m.run_keys) ? m.run_keys : [];
			const startups = Array.isArray(m.startup_items) ? m.startup_items : [];
			const tasks = Array.isArray(m.scheduled_tasks) ? m.scheduled_tasks : [];
			const svcs = Array.isArray(m.auto_services) ? m.auto_services : [];

			const rRows = runs
				.map(function (r) {
					return buildFindingRow({
						level: r.suspicious ? "alert" : "clean",
						title: r.name,
						badge: r.suspicious
							? isAr
								? "مشبوه"
								: "Flagged"
							: isAr
								? "عادي"
								: "Run key",
						desc: r.hive || "",
						tech: [r.command],
					});
				})
				.concat(
					startups.map(function (s) {
						return buildFindingRow({
							level: "review",
							title: s.name,
							badge: isAr ? "بدء التشغيل" : "Startup",
							desc: s.modified_at || "",
							tech: [s.path],
						});
					}),
				)
				.join("");
			html += buildSection(
				isAr ? "مفاتيح Run ومجلد بدء التشغيل" : "Run keys & startup folder",
				runs.length + startups.length,
				rRows ||
					'<div class="empty-state">' +
						esc(isAr ? "لا توجد عناصر." : "No startup entries.") +
						"</div>",
			);

			const tRows = tasks
				.map(function (tk) {
					return buildFindingRow({
						level: tk.suspicious ? "alert" : "clean",
						title: tk.name,
						badge: tk.suspicious
							? isAr
								? "مهمة مشبوهة"
								: "Flagged task"
							: isAr
								? "مهمة"
								: "Task",
						desc: (tk.path || "") + " (" + (tk.state || "") + ")",
						tech: [tk.action],
					});
				})
				.concat(
					svcs.map(function (sv) {
						return buildFindingRow({
							level: sv.suspicious ? "alert" : "clean",
							title: sv.display || sv.name,
							badge: sv.suspicious
								? isAr
									? "خدمة مشبوهة"
									: "Flagged svc"
								: isAr
									? "خدمة"
									: "Service",
							desc: sv.state || "",
							tech: [sv.path],
						});
					}),
				)
				.join("");
			html += buildSection(
				isAr ? "المهام المجدولة والخدمات" : "Scheduled tasks & services",
				tasks.length + svcs.length,
				tRows ||
					'<div class="empty-state">' +
						esc(
							isAr
								? "لا توجد مهام أو خدمات مضافة."
								: "No third-party tasks or services.",
						) +
						"</div>",
			);
		} else if (key === "browser_extensions") {
			const exts = Array.isArray(m.items) ? m.items : [];
			const rows =
				exts.length === 0
					? '<div class="empty-state">' +
						esc(isAr ? "لا توجد إضافات مرصودة." : "No extensions reported.") +
						"</div>"
					: exts
							.map(function (e) {
								const lvl =
									e.risk === "high"
										? "alert"
										: e.risk === "medium"
											? "review"
											: "clean";
								const perms = Array.isArray(e.high_risk_permissions)
									? e.high_risk_permissions
									: [];
								const desc =
									(e.browser || "Browser") +
									" · v" +
									(e.version || "?") +
									" · " +
									(perms.length > 0
										? (isAr ? "صلاحيات عالية: " : "High-risk permissions: ") +
											perms.join(", ")
										: isAr
											? "لا توجد صلاحيات خطيرة"
											: "No high-risk permissions");
								return buildFindingRow({
									level: lvl,
									title: e.name || e.id,
									badge:
										e.risk === "high"
											? isAr
												? "عالية"
												: "High"
											: e.risk === "medium"
												? isAr
													? "متوسطة"
													: "Medium"
												: isAr
													? "منخفضة"
													: "Low",
									desc: desc,
									tech: [e.id],
								});
							})
							.join("");
			html += buildSection(
				isAr ? "الإضافات المثبّتة" : "Installed extensions",
				exts.length,
				rows,
			);
		} else if (key === "network_snapshot") {
			const hosts = getHostsOverrides(currentReport);
			const hRows =
				hosts.length === 0
					? '<div class="empty-state">' +
						esc(
							isAr
								? "ملف hosts في وضعه الافتراضي."
								: "Default hosts file (clean).",
						) +
						"</div>"
					: hosts
							.map(function (h) {
								return buildFindingRow({
									level: "alert",
									title: isAr
										? "إدخال مخصص في ملف hosts"
										: "Modified hosts entry",
									badge: "hosts",
									desc: isAr
										? "قد يعيد توجيه المواقع نحو عنوان مختلف."
										: "Can redirect websites to a different IP address.",
									tech: [h],
								});
							})
							.join("");
			html += buildSection(
				isAr ? "تعديلات ملف hosts" : "Hosts file entries",
				hosts.length,
				hRows,
			);

			const out = Array.isArray(m.outbound) ? m.outbound : [];
			const lst = Array.isArray(m.listening) ? m.listening : [];

			const oRows =
				out.length === 0
					? '<div class="empty-state">' +
						esc(
							isAr
								? "لا توجد اتصالات خارجية."
								: "No active outbound connections.",
						) +
						"</div>"
					: out
							.map(function (c) {
								return buildFindingRow({
									level: c.suspicious ? "alert" : "clean",
									title:
										(c.process || "process") +
										" → " +
										c.remote_ip +
										":" +
										c.remote_port,
									badge: c.suspicious
										? isAr
											? "مشبوه"
											: "Flagged"
										: isAr
											? "صادر"
											: "Outbound",
									desc:
										"PID " +
										c.pid +
										" · Local " +
										c.local_ip +
										":" +
										c.local_port,
									tech: [c.path],
								});
							})
							.join("");
			html += buildSection(
				isAr ? "الاتصالات الصادرة" : "Outbound connections",
				out.length,
				oRows,
			);

			if (lst.length > 0) {
				const lRows = lst
					.map(function (c) {
						return buildFindingRow({
							level: c.suspicious ? "alert" : "clean",
							title: (c.process || "process") + " :" + c.local_port,
							badge: c.suspicious
								? isAr
									? "مشبوه"
									: "Flagged"
								: isAr
									? "استماع"
									: "Listening",
							desc: "PID " + c.pid + " · Bind " + c.local_ip,
							tech: [c.path],
						});
					})
					.join("");
				html += buildSection(
					isAr ? "المنافذ المفتوحة (Listening)" : "Listening ports",
					lst.length,
					lRows,
				);
			}
		} else if (key === "power_timeline") {
			const evs = Array.isArray(m.events) ? m.events : [];
			const rows =
				evs.length === 0
					? '<div class="empty-state">' +
						esc(
							isAr
								? "لا توجد أحداث طاقة مسجّلة."
								: "No sleep/wake events recorded.",
						) +
						"</div>"
					: evs
							.map(function (ev) {
								return buildFindingRow({
									level: ev.off_hours ? "review" : "clean",
									title: "Event " + ev.event_id + " — " + (ev.event_type || ""),
									badge: ev.off_hours
										? isAr
											? "ليلي 00–06"
											: "Night 00–06h"
										: isAr
											? "عادي"
											: "Day",
									desc: (ev.time_utc || "") + " · " + (ev.summary || ""),
									tech: ev.provider ? [ev.provider] : [],
								});
							})
							.join("");
			html += buildSection(
				(isAr ? "آخر " : "Last ") +
					(m.window_days || 30) +
					(isAr ? " يوماً" : " days"),
				evs.length,
				rows,
			);
		}

		document.getElementById("detail-body").innerHTML = html;
		panel.hidden = false;
	}

	/* Recovery Checklist */
	function getChecklistState() {
		try {
			const raw = safeGet(STORAGE_CHECKLIST);
			const parsed = raw ? JSON.parse(raw) : {};
			return parsed && typeof parsed === "object" ? parsed : {};
		} catch (e) {
			return {};
		}
	}

	function renderChecklist() {
		const wrap = document.getElementById("checklist-stages");
		const state = getChecklistState();
		wrap.innerHTML = "";
		let total = 0;
		let done = 0;

		CHECKLIST_STAGES.forEach(function (stage) {
			const col = document.createElement("div");
			col.className = "stage-col";

			const h = document.createElement("h3");
			h.className = "stage-col-title";
			h.textContent = lang === "ar" ? stage.ar : stage.en;
			col.appendChild(h);

			stage.items.forEach(function (item) {
				total++;
				const checked = Boolean(state[item.id]);
				if (checked) done++;

				const lbl = document.createElement("label");
				lbl.className = "check-item" + (checked ? " done" : "");

				const cb = document.createElement("input");
				cb.type = "checkbox";
				cb.checked = checked;
				cb.addEventListener("change", function () {
					const next = getChecklistState();
					next[item.id] = cb.checked;
					safeSet(STORAGE_CHECKLIST, JSON.stringify(next));
					renderChecklist();
				});

				const box = document.createElement("div");
				const ti = document.createElement("span");
				ti.className = "check-item-title";
				ti.textContent = lang === "ar" ? item.arT : item.enT;
				const de = document.createElement("span");
				de.className = "check-item-desc";
				de.textContent = lang === "ar" ? item.arD : item.enD;
				box.appendChild(ti);
				box.appendChild(de);

				lbl.appendChild(cb);
				lbl.appendChild(box);
				col.appendChild(lbl);
			});

			wrap.appendChild(col);
		});

		const pct = total === 0 ? 0 : Math.round((done / total) * 100);
		document.getElementById("checklist-count").textContent = done + "/" + total;
		document.getElementById("checklist-fill").style.width = pct + "%";
	}

	/* Load Report */
	function loadReport(obj, kind, fileName) {
		if (!obj || typeof obj !== "object" || !obj.modules) {
			showToast(I18N[lang].toasts.invalid);
			return false;
		}
		currentReport = obj;
		currentSourceKind = kind;
		currentFileName = fileName || "";
		selectedCategory = null; // keep initial verdict view ultra-calm and scannable in 5 seconds
		renderReport();
		window.scrollTo({ top: 0, behavior: "smooth" });
		return true;
	}

	function handleFile(file) {
		if (!file) return;
		const reader = new FileReader();
		reader.onload = function (ev) {
			try {
				const parsed = JSON.parse(String(ev.target.result || ""));
				if (loadReport(parsed, "local", file.name)) {
					showToast(I18N[lang].toasts.loaded);
				}
			} catch (e) {
				showToast(I18N[lang].toasts.invalid);
			}
		};
		reader.readAsText(file, "utf-8");
	}

	/* 1-Click WhatsApp Summary */
	function copyWhatsAppSummary() {
		if (!currentReport) return;
		const t = I18N[lang];
		const clean = buildRedactedReport(currentReport);
		const sc = clean.summary_counts || {};
		const sys = (clean.modules && clean.modules.system_info) || {};
		const hosts = getHostsOverrides(clean);
		const score = Math.max(0, Math.min(100, Number(clean.risk_score || 0)));
		const verdict = String(
			clean.verdict ||
				(score >= 55 ? "ALERT" : score >= 20 ? "REVIEW" : "CLEAN"),
		).toUpperCase();
		const drops = (
			(clean.modules &&
				clean.modules.suspicious_drops &&
				clean.modules.suspicious_drops.items) ||
			[]
		).slice(0, 3);

		const lines =
			lang === "ar"
				? [
						"CleanRoom — ملخص الفحص (منقّى)",
						"النتيجة: " + score + "/100 (" + verdict + ")",
						"الجهاز: " +
							(sys.hostname || "REDACTED") +
							" | Build " +
							(sys.os_build || "—"),
						"Defender: " +
							(sc.defender_threats || 0) +
							" تهديد | " +
							(sc.defender_exclusions || 0) +
							" استثناءات",
						"ملفات مشبوهة (عالية): " + (sc.suspicious_drops_high || 0),
						"التشغيل التلقائي: " + (sc.persistence_flags || 0),
						"إضافات خطيرة: " + (sc.high_risk_extensions || 0),
						"الشبكة و Hosts: " + (sc.network_flags || 0) + " / " + hosts.length,
						"استيقاظ ليلي: " + (sc.off_hours_wakes || 0),
					]
				: [
						"CleanRoom — Scan Summary (Redacted)",
						"Verdict: " + score + "/100 (" + verdict + ")",
						"Host: " +
							(sys.hostname || "REDACTED") +
							" | Build " +
							(sys.os_build || "—"),
						"Defender: " +
							Number(sc.defender_threats || 0) +
							(Number(sc.defender_threats || 0) === 1
								? " threat"
								: " threats") +
							" | " +
							Number(sc.defender_exclusions || 0) +
							(Number(sc.defender_exclusions || 0) === 1
								? " exclusion"
								: " exclusions"),
						"Suspicious Files (High): " + (sc.suspicious_drops_high || 0),
						"Startup Flags: " + (sc.persistence_flags || 0),
						"High-Risk Extensions: " + (sc.high_risk_extensions || 0),
						"Network / Hosts: " +
							(sc.network_flags || 0) +
							" / " +
							hosts.length,
						"Night Wakes: " + (sc.off_hours_wakes || 0),
					];

		if (drops.length > 0) {
			lines.push(lang === "ar" ? "أبرز الملفات:" : "Top Files:");
			drops.forEach(function (d) {
				lines.push(
					"- " +
						(d.name || "file") +
						" [" +
						(d.sig_status || "unknown") +
						"] " +
						(d.sha256 ? d.sha256.slice(0, 12) + "…" : ""),
				);
			});
		}

		copyText(lines.join("\n"), function () {
			const lbl = document.getElementById("btn-whatsapp-label");
			lbl.textContent = t.btnCopied;
			clearTimeout(waResetTimer);
			waResetTimer = setTimeout(function () {
				lbl.textContent = I18N[lang].btnWhatsapp;
			}, 2000);
			showToast(t.toasts.waCopied);
		});
	}

	/* 1-Click Clean JSON Download */
	function downloadCleanJson() {
		if (!currentReport) return;
		const clean = buildRedactedReport(currentReport);
		const blob = new Blob([JSON.stringify(clean, null, 2)], {
			type: "application/json;charset=utf-8",
		});
		const url = URL.createObjectURL(blob);
		const a = document.createElement("a");
		a.href = url;
		a.download = "cleanroom_report_clean.json";
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		setTimeout(function () {
			URL.revokeObjectURL(url);
		}, 1000);
		showToast(I18N[lang].toasts.exported);
	}

	/* Source Transparency Modal (local relative files only) */
	async function openSourceModal(which) {
		const modal = document.getElementById("source-modal");
		modal.hidden = false;
		activeSourceTab = which || activeSourceTab || "ps1";
		await renderSourceTab(activeSourceTab);
	}

	async function renderSourceTab(which) {
		activeSourceTab = which;
		document.querySelectorAll(".file-tab").forEach(function (tab) {
			const isActive = tab.getAttribute("data-src") === which;
			tab.classList.toggle("active", isActive);
			tab.setAttribute("aria-selected", isActive ? "true" : "false");
		});

		const pre = document.getElementById("source-pre");
		const pill = document.getElementById("source-verify-pill");
		const hashRow = document.getElementById("source-hash-row");
		const shaVal = document.getElementById("source-sha-val");

		if (!sourceCache[which]) {
			pre.textContent = "Loading...";
			pill.hidden = true;
			hashRow.hidden = true;
			const target =
				which === "ps1"
					? "./collector/CleanRoom_Collector.ps1"
					: "./collector/RUN_CLEANROOM.bat";
			try {
				const res = await fetch(target, { cache: "no-store" });
				if (!res.ok) throw new Error("HTTP " + res.status);
				const buf = await res.arrayBuffer();
				const txt = new TextDecoder("utf-8").decode(buf);
				const netHits = (
					txt.match(
						/\b(Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|System\.Net\.Http|HttpClient|TcpClient|Start-BitsTransfer|Send-MailMessage|Resolve-DnsName|curl|wget)\b/gi,
					) || []
				).length;
				let hex = "";
				if (window.crypto && window.crypto.subtle) {
					const digest = await window.crypto.subtle.digest("SHA-256", buf);
					hex = Array.from(new Uint8Array(digest))
						.map(function (b) {
							return b.toString(16).padStart(2, "0");
						})
						.join("");
				}
				sourceCache[which] = { text: txt, netHits: netHits, sha256: hex };
			} catch (err) {
				pre.textContent =
					"Unable to preview inline from this origin. Use the download links below.";
				return;
			}
		}

		const data = sourceCache[which];
		pre.textContent = data.text;
		pill.hidden = false;
		if (data.netHits === 0) {
			pill.setAttribute("data-level", "clean");
			pill.textContent = I18N[lang].netClean;
		} else {
			pill.setAttribute("data-level", "alert");
			pill.textContent = data.netHits + " " + I18N[lang].netCheck;
		}
		if (data.sha256) {
			hashRow.hidden = false;
			shaVal.textContent = data.sha256;
		} else {
			hashRow.hidden = true;
		}
	}

	function closeSourceModal() {
		document.getElementById("source-modal").hidden = true;
	}

	/* Event Wiring */
	document.getElementById("btn-theme").addEventListener("click", function () {
		theme = theme === "light" ? "dark" : "light";
		safeSet(STORAGE_THEME, theme);
		applyTheme();
	});

	document.getElementById("btn-lang").addEventListener("click", function () {
		lang = lang === "en" ? "ar" : "en";
		safeSet(STORAGE_LANG, lang);
		applyI18n();
	});

	document.getElementById("brand-home").addEventListener("click", function (e) {
		if (!document.getElementById("view-report").hidden) {
			e.preventDefault();
			currentReport = null;
			selectedCategory = null;
			document.getElementById("view-report").hidden = true;
			document.getElementById("view-landing").hidden = false;
			window.scrollTo({ top: 0, behavior: "smooth" });
		}
	});

	document.getElementById("btn-sample").addEventListener("click", function () {
		loadReport(SAMPLE_REPORT, "sample", "");
		showToast(I18N[lang].toasts.sample);
	});

	document
		.getElementById("btn-load-another")
		.addEventListener("click", function () {
			currentReport = null;
			selectedCategory = null;
			document.getElementById("view-report").hidden = true;
			document.getElementById("view-landing").hidden = false;
			window.scrollTo({ top: 0, behavior: "smooth" });
		});

	document
		.getElementById("btn-send-direct")
		.addEventListener("click", sendReportDirectly);
	document
		.getElementById("btn-whatsapp")
		.addEventListener("click", copyWhatsAppSummary);
	document
		.getElementById("btn-download-json")
		.addEventListener("click", downloadCleanJson);
	document
		.getElementById("btn-close-detail")
		.addEventListener("click", function () {
			selectedCategory = null;
			renderStatusGrid();
			renderDetailPanel();
		});

	/* Delegated copy button handler inside detail panel (zero inline JS) */
	document
		.getElementById("detail-body")
		.addEventListener("click", function (e) {
			const btn = e.target.closest("[data-copy]");
			if (!btn) return;
			const val = btn.getAttribute("data-copy");
			copyText(val, function () {
				const prev = btn.textContent;
				btn.textContent = I18N[lang].copiedShort;
				setTimeout(function () {
					btn.textContent = prev;
				}, 1400);
				showToast(I18N[lang].toasts.pathCopied);
			});
		});

	/* Dropzone & File Input */
	const dropzone = document.getElementById("dropzone");
	const fileInput = document.getElementById("file-input");

	dropzone.addEventListener("click", function () {
		fileInput.click();
	});
	dropzone.addEventListener("keydown", function (e) {
		if (e.key === "Enter" || e.key === " ") {
			e.preventDefault();
			fileInput.click();
		}
	});
	fileInput.addEventListener("change", function () {
		if (fileInput.files && fileInput.files[0]) handleFile(fileInput.files[0]);
		fileInput.value = "";
	});
	dropzone.addEventListener("dragover", function (e) {
		e.preventDefault();
		dropzone.classList.add("dragover");
	});
	dropzone.addEventListener("dragleave", function () {
		dropzone.classList.remove("dragover");
	});
	dropzone.addEventListener("drop", function (e) {
		e.preventDefault();
		e.stopPropagation();
		dropzone.classList.remove("dragover");
		dragDepth = 0;
		document.getElementById("global-drop-overlay").hidden = true;
		if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
			handleFile(e.dataTransfer.files[0]);
		}
	});

	/* Global drop support so a user can swap reports anytime */
	window.addEventListener("dragenter", function (e) {
		if (
			e.dataTransfer &&
			e.dataTransfer.types &&
			Array.from(e.dataTransfer.types).indexOf("Files") !== -1
		) {
			dragDepth++;
			if (!document.getElementById("view-report").hidden) {
				document.getElementById("global-drop-overlay").hidden = false;
			}
		}
	});
	window.addEventListener("dragover", function (e) {
		e.preventDefault();
	});
	window.addEventListener("dragleave", function () {
		dragDepth = Math.max(0, dragDepth - 1);
		if (dragDepth === 0) {
			document.getElementById("global-drop-overlay").hidden = true;
		}
	});
	window.addEventListener("drop", function (e) {
		e.preventDefault();
		dragDepth = 0;
		document.getElementById("global-drop-overlay").hidden = true;
		if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
			handleFile(e.dataTransfer.files[0]);
		}
	});

	/* Collapsible Checklist */
	document
		.getElementById("btn-toggle-checklist")
		.addEventListener("click", function () {
			const btn = this;
			const content = document.getElementById("checklist-content");
			const expanded = btn.getAttribute("aria-expanded") === "true";
			btn.setAttribute("aria-expanded", expanded ? "false" : "true");
			content.hidden = expanded;
		});

	document
		.getElementById("btn-reset-checklist")
		.addEventListener("click", function () {
			safeSet(STORAGE_CHECKLIST, "{}");
			renderChecklist();
			showToast(I18N[lang].toasts.resetDone);
		});

	/* Source Modal wiring */
	document
		.getElementById("btn-open-source")
		.addEventListener("click", function () {
			openSourceModal("ps1");
		});
	document
		.getElementById("btn-open-source-report")
		.addEventListener("click", function () {
			openSourceModal("ps1");
		});
	document
		.getElementById("btn-close-source")
		.addEventListener("click", closeSourceModal);
	document
		.getElementById("source-modal")
		.addEventListener("click", function (e) {
			if (e.target === this) closeSourceModal();
		});
	document.querySelectorAll(".file-tab").forEach(function (tab) {
		tab.addEventListener("click", function () {
			renderSourceTab(tab.getAttribute("data-src"));
		});
	});
	window.addEventListener("keydown", function (e) {
		if (e.key === "Escape") closeSourceModal();
	});

	/* Boot */
	parseOptInDropParams();
	applyTheme();
	applyI18n();
})();
