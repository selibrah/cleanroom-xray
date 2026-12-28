/* CleanRoom X-Ray — 100% Client-Side Forensic Controller (Darija + FR/EN) */
(function () {
	"use strict";

	const PLAYBOOK_STORAGE_KEY = "cleanroom_xray_playbook_v1";

	const I18N = {
		ar: {
			dir: "rtl",
			langToggle: "FR · EN",
			subtitle: "فحص 3D Voxel للحاسوب · 100% وسط المتصفح · 0 رفع للإنترنت",
			offlineBadge: "OFFLINE · 0 UPLOAD",
			tabXray: "3D Voxel PC X-Ray",
			tabCollector: "تحميل السكانر (Offline)",
			tabPlaybook: "خطة الإنقاذ (Recovery)",
			stageTitle: "تشريح الحاسوب 3D Voxel (اسحب للتدوير · اضغط على أي مكعب)",
			stClean: "سليم",
			stReview: "مراجعة",
			stAlert: "خطر",
			dragHint: "اسحب الفأرة للتدوير · اضغط على مكعب للفحص",
			explodeLbl: "EXPLODE",
			riskLabel: "مؤشر الخطر (RISK SCORE)",
			dropTitle: "📂 جرّ وطلق cleanroom_report.json هنا",
			dropSub:
				"كيتقرا 100% فالمتصفح ديالك (FileReader) · حتى بايت ما كيطلع للويب",
			btnDemo: "⚡ تجربة Demo Scan",
			btnWa: "📋 نسخ تقرير WhatsApp",
			btnExport: "💾 تصدير JSON منقّى",
			redactTitle: "🔒 إزالة معلومات حساسة قبل النسخ / التصدير:",
			chkHost: "Hostname",
			chkUser: "Username",
			chkIp: "Local IPs",
			emptyInspector:
				'ضغط على "تجربة Demo Scan" أو طلق ملف cleanroom_report.json باش يبان التحليل المفصّل هنا.',
			proof1: "حتى طلب للإنترنت · كيخدم فوضع الطيران",
			proof2: "ما كيقراش Cookies ولا كلمات السر",
			proof3: "غير metadata و SHA-256 بلا تشغيل",
			proof4: "بصمة الكود المباشرة للتحقق",
			batDesc:
				"مشغّل شفاف كيفتح PowerShell قدام عينيك (بلا نوافذ مخفية) ويطلق السكانر الأوفلاين.",
			ps1Desc:
				"السكريبت الرئيسي ديال 7 وحدات قراءة فقط + شاشة Retro ASCII HUD + منقّي أسرار تلقائي.",
			dlBat: "📥 تحميل RUN_CLEANROOM.bat",
			dlPs1: "📥 تحميل CleanRoom_Collector.ps1",
			btnShowSrc: "👁️ قراءة الكود كامل",
			btnHideSrc: "🙈 إخفاء الكود",
			guideTitle: "طريقة الاستعمال الآمن (4 خطوات فوضع الطيران)",
			s1t: "اقطع الإنترنت",
			s1d: "حط البيسي فوضع الطيران (Airplane Mode) وطفّي Wi-Fi / حيد كابل الشبكة.",
			s2t: "حط الملفين فمجلد واحد",
			s2d: "جمع RUN_CLEANROOM.bat و CleanRoom_Collector.ps1 فنفس المجلد (مثلاً USB نقي).",
			s3t: "شغّل RUN_CLEANROOM.bat",
			s3d: "غادي تبان شاشة المسح [1/7]..[7/7] ويتخلّق مجلد CleanRoom_Bundle_* فوق البيرو.",
			s4t: "افتح التقرير هنا",
			s4d: "جرّ cleanroom_report.json للصفحة الأولى باش تشوف 3D Voxel X-Ray بلا حتى upload.",
			srcTitle: "مفتش الشفافية: كود CleanRoom_Collector.ps1",
			srcHint:
				'اضغط "قراءة الكود كامل" باش يتحمّل الكود من المستودع ويتفحص تلقائياً ضد أي أمر شبكة.',
			pbTitle: "تقدّم خطة الاحتواء والاسترجاع (محفوظة فالمتصفح localStorage)",
			btnResetPb: "إعادة التعيين",
			footerLeft:
				"CleanRoom X-Ray · أداة مفتوحة المصدر (MIT) · 100% Client-Side",
			toastDemo: "تعمّرات العيّنة التجريبية (Demo Scan) بنجاح!",
			toastLoaded: "تقرأ التقرير محلياً (0 رفع للإنترنت)!",
			toastInvalid: "الملف ماشي JSON صالح ديال CleanRoom.",
			toastNeedReport: "حمّل Demo Scan أو طلق ملف cleanroom_report.json أولاً.",
			toastWaCopied: "تنْسَخ التقرير المنقّى لـ WhatsApp!",
			toastExported: "تصدّر ملف cleanroom_report_redacted.json محلياً!",
			toastPbReset: "تصفّرات قائمة التحقق.",
			verdicts: {
				CLEAN: "سليم (CLEAN)",
				REVIEW: "مراجعة (REVIEW)",
				ALERT: "خطر (ALERT)",
			},
			noItems: "حتى عنصر مشبوه فهاد الوحدة.",
			modules: {
				defender_audit: {
					icon: "🛡️",
					short: "Defender",
					title: "🛡️ درع Windows Defender",
				},
				persistence: {
					icon: "🧬",
					short: "Persistence",
					title: "🧬 نواة الاستمرارية (Persistence)",
				},
				suspicious_drops: {
					icon: "📦",
					short: "Drops",
					title: "📦 ملفات مشبوهة (Drops & Hashes)",
				},
				network_snapshot: {
					icon: "🌐",
					short: "Network",
					title: "🌐 بورتات واتصالات الشبكة",
				},
				browser_extensions: {
					icon: "🧩",
					short: "Extensions",
					title: "🧩 إضافات المتصفح (Manifest)",
				},
				power_timeline: {
					icon: "🌙",
					short: "Power/Sleep",
					title: "🌙 جدول السكون والاستيقاظ",
				},
			},
		},
		fr: {
			dir: "ltr",
			langToggle: "الدارجة",
			subtitle:
				"3D Voxel PC forensic viewer · 100% local in browser · 0 upload",
			offlineBadge: "OFFLINE · 0 UPLOAD",
			tabXray: "3D Voxel PC X-Ray",
			tabCollector: "Download Collector (Offline)",
			tabPlaybook: "Recovery Playbook",
			stageTitle: "3D Voxel PC Anatomy (drag to rotate · click any cube)",
			stClean: "Clean",
			stReview: "Review",
			stAlert: "Alert",
			dragHint: "Drag canvas to orbit · Click module to inspect",
			explodeLbl: "EXPLODE",
			riskLabel: "RISK SCORE (0–100)",
			dropTitle: "📂 Drop cleanroom_report.json here",
			dropSub:
				"Parsed 100% locally via FileReader · zero bytes leave your device",
			btnDemo: "⚡ Load Demo Scan",
			btnWa: "📋 Copy Sanitized (WhatsApp)",
			btnExport: "💾 Export Redacted JSON",
			redactTitle: "🔒 Extra privacy stripping before copy / export:",
			chkHost: "Hostname",
			chkUser: "Username",
			chkIp: "Local IPs",
			emptyInspector:
				'Click "Load Demo Scan" or drop cleanroom_report.json to inspect forensic findings.',
			proof1: "Zero network calls · Airplane Mode ready",
			proof2: "Never reads cookies or saved passwords",
			proof3: "Metadata & SHA-256 only · never executes",
			proof4: "Live SHA-256 script integrity hash",
			batDesc:
				"Transparent launcher opening a visible PowerShell window (no hidden execution).",
			ps1Desc:
				"7 read-only forensic modules + Retro ASCII HUD + regex secret sanitizer.",
			dlBat: "📥 Download RUN_CLEANROOM.bat",
			dlPs1: "📥 Download CleanRoom_Collector.ps1",
			btnShowSrc: "👁️ View Full Source",
			btnHideSrc: "🙈 Hide Source",
			guideTitle: "Safe Offline Usage (4 Airplane Mode Steps)",
			s1t: "Disconnect Network",
			s1d: "Enable Airplane Mode and turn off Wi-Fi / unplug Ethernet before scanning.",
			s2t: "Place Both Files Together",
			s2d: "Keep RUN_CLEANROOM.bat and CleanRoom_Collector.ps1 in the same folder (or clean USB).",
			s3t: "Run RUN_CLEANROOM.bat",
			s3d: "Watch modules [1/7]..[7/7] run and create Desktop\\CleanRoom_Bundle_*.",
			s4t: "Inspect Locally Here",
			s4d: "Drag cleanroom_report.json into Tab 1 for instant 3D Voxel analysis (0 upload).",
			srcTitle: "Transparency Inspector: CleanRoom_Collector.ps1",
			srcHint:
				'Click "View Full Source" to fetch and auto-audit the script for network commands.',
			pbTitle: "Containment & Recovery Progress (saved in localStorage)",
			btnResetPb: "Reset Checklist",
			footerLeft: "CleanRoom X-Ray · Open Source (MIT) · 100% Client-Side",
			toastDemo: "Loaded realistic synthetic Demo Scan!",
			toastLoaded: "Report parsed locally (0 upload)!",
			toastInvalid: "Invalid file — please drop a valid CleanRoom JSON report.",
			toastNeedReport: "Load Demo Scan or drop cleanroom_report.json first.",
			toastWaCopied: "Sanitized WhatsApp summary copied!",
			toastExported: "Exported cleanroom_report_redacted.json locally!",
			toastPbReset: "Recovery checklist reset.",
			verdicts: { CLEAN: "CLEAN", REVIEW: "REVIEW", ALERT: "ALERT" },
			noItems: "No suspicious findings reported in this module.",
			modules: {
				defender_audit: {
					icon: "🛡️",
					short: "Defender",
					title: "🛡️ Defender Shield & Exclusions",
				},
				persistence: {
					icon: "🧬",
					short: "Persistence",
					title: "🧬 Persistence Core",
				},
				suspicious_drops: {
					icon: "📦",
					short: "Drops",
					title: "📦 Suspicious Drops & Hashes",
				},
				network_snapshot: {
					icon: "🌐",
					short: "Network",
					title: "🌐 Network Ports & Processes",
				},
				browser_extensions: {
					icon: "🧩",
					short: "Extensions",
					title: "🧩 Browser Extensions (Manifest)",
				},
				power_timeline: {
					icon: "🌙",
					short: "Power/Sleep",
					title: "🌙 Power / Sleep Timeline",
				},
			},
		},
	};

	const PLAYBOOK_PHASES = [
		{
			id: "urgent",
			cls: "p-urgent",
			ar: "المرحلة 1 · خلال ساعتين (العزل والحفظ)",
			fr: "Phase 1 · Next 2 Hours (Quarantine & Preserve)",
			items: [
				{
					id: "p1_1",
					arT: "قطع الإنترنت فوراً",
					arD: "دير Airplane Mode وطفي Wi-Fi باش تحبس أي تسريب أو تحكم عن بُعد.",
					frT: "Enable Airplane Mode",
					frD: "Cut Wi-Fi/Ethernet immediately to stop outbound exfiltration.",
				},
				{
					id: "p1_2",
					arT: "ما تمسحش الأدلة قبل السكان",
					arD: "احتفظ بمجلد CleanRoom_Bundle_* فوق USB نقي باش تبقى البصمات (SHA-256).",
					frT: "Preserve Forensic Evidence",
					frD: "Save CleanRoom_Bundle_* on a clean USB drive before wiping.",
				},
				{
					id: "p1_3",
					arT: "استعمل هاتف نقي فقط",
					arD: "جميع تبديل كلمات السر أو مراجعة الحسابات خاصها تدّار من جهاز آخر سليم 100%.",
					frT: "Switch to a Clean Device",
					frD: "Perform all password resets and account audits from a clean phone/PC.",
				},
				{
					id: "p1_4",
					arT: "وقف مزامنة المتصفح",
					arD: "ما ديرش Sync للـ Profile القديم على حتى جهاز جديد قبل الفحص.",
					frT: "Do NOT Sync Old Browser Profile",
					frD: "Avoid pulling rogue extensions or tainted cookies onto clean devices.",
				},
			],
		},
		{
			id: "lock",
			cls: "p-lock",
			ar: "المرحلة 2 · خلال 24 ساعة (قفل الحسابات والمفاتيح)",
			fr: "Phase 2 · Next 24 Hours (Identities, Sessions & Keys)",
			items: [
				{
					id: "p2_1",
					arT: "الإيميل الرئيسي + الاسترجاع",
					arD: "بدّل كلمة السر، حيد الجلسات القديمة، راجع قواعد التحويل (Forwarding) وشغّل 2FA.",
					frT: "Primary Email & Recovery",
					frD: "Reset password, revoke sessions, inspect forwarding rules, enforce 2FA.",
				},
				{
					id: "p2_2",
					arT: "Business Portfolios و System Users",
					arD: "راجع المشرفين، التطبيقات المتصلة (Connected Apps)، Token APIs وفعّل 2FA للجميع.",
					frT: "Business Portfolios & System Users",
					frD: "Audit admins, connected apps, system tokens, and enforce mandatory 2FA.",
				},
				{
					id: "p2_3",
					arT: "جلسات ومفاتيح Email Marketing",
					arD: "بطّل الـ API keys القديمة، راجع الإرسالات الأخيرة وخرج من جميع الأجهزة.",
					frT: "Email-Marketing Sessions & API Keys",
					frD: "Revoke API keys, log out all sessions, inspect recent sends/webhooks.",
				},
				{
					id: "p2_4",
					arT: "جلسات Cloud / GitHub / Hosting",
					arD: "دوّر المفاتيح (PATs, SSH, Cloud Tokens) وراجع الـ Audit Logs.",
					frT: "Cloud & Code Sessions",
					frD: "Rotate access tokens/SSH keys and check recent login/API audit logs.",
				},
				{
					id: "p2_5",
					arT: "حساب Admin ثاني احتياطي",
					arD: "أضف Admin ثاني موثوق مع مفاتيح استرجاع محفوظة بعيداً عن الحاسوب المصاب.",
					frT: "Second Admin Break-Glass",
					frD: "Verify a trusted backup admin and offline recovery codes.",
				},
			],
		},
		{
			id: "rebuild",
			cls: "p-rebuild",
			ar: "المرحلة 3 · خلال 7 أيام (فرمطة نظيفة والانطلاق)",
			fr: "Phase 3 · Next 7 Days (Clean Rebuild & Go-Live Gate)",
			items: [
				{
					id: "p3_1",
					arT: "صنّع USB ISO رسمي من جهاز نقي",
					arD: "حمّل Windows ISO الرسمي من Microsoft مباشرة فقط (بدون نسخ معدّلة).",
					frT: "Official USB ISO Wipe",
					frD: "Create Windows install media on a clean PC; wipe and reinstall partitions.",
				},
				{
					id: "p3_2",
					arT: "تثبيت نظيف بلا استعادة Profile",
					arD: "استعمل Password Manager موثوق وإضافات متصفح أساسية فقط.",
					frT: "Zero Profile Sync Rebuild",
					frD: "Start fresh; reinstall only essential verified software and extensions.",
				},
				{
					id: "p3_3",
					arT: "اعتراضات البنك / الإعلانات",
					arD: "قدّم Disputes لأي عمليات غير مصرح بها وراجع حدود البطاقة.",
					frT: "Bank & Ad Disputes",
					frD: "File disputes and monitor card/billing statements closely.",
				},
				{
					id: "p3_4",
					arT: "فحص CleanRoom X-Ray أخير",
					arD: "عاود شغّل السكانر الأوفلاين على الويندوز الجديد وتأكد من نتيجة CLEAN.",
					frT: "Final Go-Live CleanRoom Gate",
					frD: "Re-run the offline collector on the fresh OS and confirm CLEAN status.",
				},
				{
					id: "p3_5",
					arT: "مراقبة أسبوعية خفيفة",
					arD: "دوز Scan سريع بعد 7 أيام وتأكد ما كاين حتى Exclusion غريبة فـ Defender.",
					frT: "Day-7 Verification Check",
					frD: "Recheck Defender exclusions and startup entries 7 days after rebuild.",
				},
			],
		},
	];

	// Runtime State
	let lang = "ar";
	let currentReport = null;
	let currentSourceLabel = "IDLE";
	let selectedModule = "defender_audit";
	let sourceLoaded = false;
	let sourceVisible = false;
	let toastTimer = null;

	// Helpers
	function esc(str) {
		return String(str === null || str === undefined ? "" : str)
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

	function redactString(s) {
		if (typeof s !== "string") return s;
		let out = s;
		out = out.replace(
			/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
			"[REDACTED:JWT]",
		);
		out = out.replace(
			/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi,
			"[REDACTED:BEARER]",
		);
		out = out.replace(
			/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/gi,
			"[REDACTED:GH_TOKEN]",
		);
		out = out.replace(/\bsk-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED:SK_KEY]");
		out = out.replace(/\bAIza[0-9A-Za-z_-]{30,}\b/g, "[REDACTED:G_API_KEY]");
		out = out.replace(
			/\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["']?[^\s"',;]{6,}/gi,
			"$1=[REDACTED]",
		);
		return out;
	}

	function isLocalOrPrivateIp(ip) {
		if (typeof ip !== "string") return false;
		return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.2\.|0\.0\.0\.0|::1|fe80:)/i.test(
			ip.trim(),
		);
	}

	function buildRedactedClone(report) {
		const stripHost = document.getElementById("chk-strip-host").checked;
		const stripUser = document.getElementById("chk-strip-user").checked;
		const stripIp = document.getElementById("chk-strip-ip").checked;

		const rawHost =
			report && report.modules && report.modules.system_info
				? report.modules.system_info.hostname
				: "";
		const rawUser =
			report && report.modules && report.modules.system_info
				? report.modules.system_info.username
				: "";

		function walk(val, keyName) {
			if (val === null || val === undefined) return val;
			if (typeof val === "string") {
				let s = redactString(val);
				if (stripHost && keyName === "hostname") return "[HOST-REDACTED]";
				if (stripUser && keyName === "username") return "[USER-REDACTED]";
				if (stripHost && rawHost && rawHost.length > 2)
					s = s.split(rawHost).join("[HOST-REDACTED]");
				if (stripUser && rawUser && rawUser.length > 2)
					s = s.split(rawUser).join("[USER-REDACTED]");
				if (stripIp && keyName === "local_ip") return "[LOCAL-IP]";
				if (stripIp && isLocalOrPrivateIp(s)) return "[LOCAL-IP]";
				return s;
			}
			if (Array.isArray(val))
				return val.map(function (it) {
					return walk(it, keyName);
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

	function normalizeState(st) {
		if (st === "alert" || st === "review" || st === "clean") return st;
		return "idle";
	}

	function getModuleCountBadge(report, key) {
		if (!report || !report.modules || !report.modules[key]) return "—";
		const m = report.modules[key];
		switch (key) {
			case "defender_audit":
				return "T:" + (m.threat_count || 0) + " E:" + (m.exclusion_count || 0);
			case "persistence":
				return String(m.suspicious_count || 0) + " flag";
			case "suspicious_drops":
				return String(m.flagged_count || 0) + " file";
			case "network_snapshot":
				return (
					"L:" + (m.listening_count || 0) + " O:" + (m.outbound_count || 0)
				);
			case "browser_extensions":
				return String(m.total_count || 0) + " ext";
			case "power_timeline":
				return String(m.off_hours_wakes || 0) + " 🌙";
			default:
				return "—";
		}
	}

	// Initialize 3D Voxel Engine
	const voxelEngine = window.CleanRoomVoxelEngine.createEngine({
		pixCanvas: document.getElementById("voxel-pix"),
		hudCanvas: document.getElementById("voxel-hud"),
		onSelect: function (key) {
			selectedModule = key;
			renderSubsystems();
			renderInspector();
		},
	});

	// Build 20-segment risk gauge track
	const riskTrack = document.getElementById("risk-track");
	for (let i = 0; i < 20; i++) {
		const seg = document.createElement("div");
		seg.className = "risk-seg";
		riskTrack.appendChild(seg);
	}

	function applyI18n() {
		const t = I18N[lang];
		document.documentElement.lang = lang;
		document.documentElement.dir = t.dir;
		document.getElementById("btn-lang").textContent = t.langToggle;

		document.querySelectorAll("[data-i18n]").forEach(function (el) {
			const k = el.getAttribute("data-i18n");
			if (t[k] !== undefined) el.textContent = t[k];
		});

		const toggleSrcBtn = document.getElementById("btn-toggle-source");
		toggleSrcBtn.textContent = sourceVisible ? t.btnHideSrc : t.btnShowSrc;

		syncVoxelEngine();
		renderScoreCard();
		renderSubsystems();
		renderInspector();
		renderPlaybook();
	}

	function syncVoxelEngine() {
		const t = I18N[lang];
		const nextStates = {};
		const nextCounts = {};
		const nextLabels = {};
		Object.keys(t.modules).forEach(function (k) {
			nextLabels[k] = t.modules[k].short;
			if (currentReport && currentReport.modules && currentReport.modules[k]) {
				nextStates[k] = normalizeState(currentReport.modules[k].status);
				nextCounts[k] = getModuleCountBadge(currentReport, k);
			} else {
				nextStates[k] = "idle";
				nextCounts[k] = "—";
			}
		});
		voxelEngine.updateData(nextStates, nextCounts, nextLabels);
		voxelEngine.setSelected(selectedModule);
	}

	function renderScoreCard() {
		const t = I18N[lang];
		const srcPill = document.getElementById("loaded-source-pill");
		srcPill.textContent = currentSourceLabel;
		srcPill.className =
			"chip " + (currentReport ? "chip-clean" : "chip-neutral");

		const numEl = document.getElementById("risk-score-num");
		const badgeEl = document.getElementById("verdict-badge");
		const segs = riskTrack.querySelectorAll(".risk-seg");

		if (!currentReport) {
			numEl.textContent = "--";
			numEl.style.color = "var(--text)";
			badgeEl.textContent = "WAITING";
			badgeEl.className = "verdict-badge verdict-idle";
			segs.forEach(function (s) {
				s.className = "risk-seg";
			});
			document.getElementById("meta-host").textContent = "HOST: —";
			document.getElementById("meta-os").textContent = "OS: —";
			document.getElementById("meta-ts").textContent = "UTC: —";
			return;
		}

		const score = Math.max(
			0,
			Math.min(100, Number(currentReport.risk_score || 0)),
		);
		const verdict = String(
			currentReport.verdict ||
				(score >= 55 ? "ALERT" : score >= 20 ? "REVIEW" : "CLEAN"),
		).toUpperCase();
		const vCls =
			verdict === "ALERT" ? "alert" : verdict === "REVIEW" ? "review" : "clean";

		numEl.textContent = score + "/100";
		numEl.style.color =
			vCls === "alert"
				? "var(--crimson)"
				: vCls === "review"
					? "var(--amber)"
					: "var(--emerald)";
		badgeEl.textContent = t.verdicts[verdict] || verdict;
		badgeEl.className = "verdict-badge verdict-" + vCls;

		const activeSegs = Math.round((score / 100) * segs.length);
		segs.forEach(function (s, idx) {
			if (idx < activeSegs) s.className = "risk-seg on-" + vCls;
			else s.className = "risk-seg";
		});

		const sys =
			(currentReport.modules && currentReport.modules.system_info) || {};
		document.getElementById("meta-host").textContent =
			"HOST: " + (sys.hostname || "—");
		document.getElementById("meta-os").textContent =
			"OS: " +
			(sys.os_build ? "Win Build " + sys.os_build : sys.os_name || "—");
		document.getElementById("meta-ts").textContent =
			"UTC: " +
			(currentReport.generated_at
				? String(currentReport.generated_at).slice(0, 16).replace("T", " ")
				: "—");
	}

	function renderSubsystems() {
		const t = I18N[lang];
		const strip = document.getElementById("subsystem-strip");
		strip.innerHTML = "";
		Object.keys(t.modules).forEach(function (key) {
			const m = t.modules[key];
			const st =
				currentReport && currentReport.modules && currentReport.modules[key]
					? normalizeState(currentReport.modules[key].status)
					: "idle";
			const btn = document.createElement("button");
			btn.type = "button";
			btn.className = "sub-tile" + (selectedModule === key ? " active" : "");
			btn.setAttribute("data-state", st);
			btn.innerHTML =
				'<div class="sub-top"><span>' +
				esc(m.icon + " " + m.short) +
				"</span>" +
				'<span class="chip chip-' +
				(st === "idle" ? "neutral" : st) +
				'">' +
				esc(st.toUpperCase()) +
				"</span></div>" +
				'<div class="sub-meta">' +
				esc(getModuleCountBadge(currentReport, key)) +
				"</div>";
			btn.addEventListener("click", function () {
				selectedModule = key;
				voxelEngine.setSelected(key);
				renderSubsystems();
				renderInspector();
			});
			strip.appendChild(btn);
		});
	}

	function renderItem(lvl, title, badgeText, details) {
		const lines = details
			.filter(Boolean)
			.map(function (d) {
				return '<span class="finding-code">' + esc(d) + "</span>";
			})
			.join("");
		return (
			'<div class="finding-item lvl-' +
			esc(lvl) +
			'">' +
			'<div class="finding-head"><span>' +
			esc(title) +
			"</span>" +
			(badgeText
				? '<span class="chip chip-' +
					esc(lvl) +
					'">' +
					esc(badgeText) +
					"</span>"
				: "") +
			"</div>" +
			lines +
			"</div>"
		);
	}

	function renderInspector() {
		const t = I18N[lang];
		const modMeta = t.modules[selectedModule] || t.modules.defender_audit;
		const titleEl = document.getElementById("inspector-title");
		const chipEl = document.getElementById("inspector-chip");
		const bodyEl = document.getElementById("inspector-body");

		titleEl.textContent = modMeta.title;

		if (
			!currentReport ||
			!currentReport.modules ||
			!currentReport.modules[selectedModule]
		) {
			chipEl.textContent = "IDLE";
			chipEl.className = "chip chip-neutral";
			bodyEl.innerHTML =
				'<div class="detail-empty">' + esc(t.emptyInspector) + "</div>";
			return;
		}

		const mod = currentReport.modules[selectedModule];
		const st = normalizeState(mod.status);
		chipEl.textContent = st.toUpperCase();
		chipEl.className = "chip chip-" + (st === "idle" ? "neutral" : st);

		let html = "";

		if (selectedModule === "defender_audit") {
			const ex = mod.exclusions || {};
			const exAll = []
				.concat(
					(ex.paths || []).map(function (v) {
						return { k: "PATH", v: v };
					}),
				)
				.concat(
					(ex.processes || []).map(function (v) {
						return { k: "PROC", v: v };
					}),
				)
				.concat(
					(ex.extensions || []).map(function (v) {
						return { k: "EXT", v: v };
					}),
				)
				.concat(
					(ex.ips || []).map(function (v) {
						return { k: "IP", v: v };
					}),
				);

			html +=
				'<div class="finding-group"><h4><span>EXCLUSIONS</span><span>' +
				exAll.length +
				"</span></h4>";
			if (exAll.length === 0) {
				html += renderItem("clean", "No Defender exclusions found", "OK", []);
			} else {
				exAll.forEach(function (it) {
					html += renderItem("alert", it.v, it.k, [
						"Excluded from real-time antivirus scanning",
					]);
				});
			}
			html += "</div>";

			const threats = mod.threats || [];
			html +=
				'<div class="finding-group"><h4><span>THREATS</span><span>' +
				threats.length +
				"</span></h4>";
			if (threats.length === 0) {
				html += renderItem("clean", "No threat records", "OK", []);
			} else {
				threats.forEach(function (th) {
					html += renderItem(
						th.is_active || th.did_execute ? "alert" : "review",
						th.name || th.threat_id,
						"SEV " + (th.severity_id || "?"),
						[
							"Active: " + th.is_active + " | Executed: " + th.did_execute,
							(th.resources || []).join(" , "),
						],
					);
				});
			}
			html += "</div>";
		} else if (selectedModule === "persistence") {
			const runs = mod.run_keys || [];
			const tasks = mod.scheduled_tasks || [];
			const svcs = mod.auto_services || [];
			const hosts = mod.hosts_overrides || [];
			const startups = mod.startup_items || [];

			html +=
				'<div class="finding-group"><h4><span>HOSTS OVERRIDES</span><span>' +
				hosts.length +
				"</span></h4>";
			if (hosts.length === 0)
				html += renderItem("clean", "Default hosts file", "OK", []);
			else
				hosts.forEach(function (h) {
					html += renderItem("alert", h, "HOSTS", []);
				});
			html += "</div>";

			html +=
				'<div class="finding-group"><h4><span>RUN KEYS &amp; STARTUP</span><span>' +
				(runs.length + startups.length) +
				"</span></h4>";
			runs.forEach(function (r) {
				html += renderItem(
					r.suspicious ? "alert" : "clean",
					r.name,
					r.suspicious ? "SUSP" : "RUN",
					[r.hive, r.command],
				);
			});
			startups.forEach(function (s) {
				html += renderItem("review", s.name, "STARTUP", [
					s.path,
					s.modified_at,
				]);
			});
			html += "</div>";

			html +=
				'<div class="finding-group"><h4><span>TASKS &amp; SERVICES</span><span>' +
				(tasks.length + svcs.length) +
				"</span></h4>";
			tasks.forEach(function (tk) {
				html += renderItem(
					tk.suspicious ? "alert" : "clean",
					tk.name,
					tk.suspicious ? "TASK!" : "TASK",
					[tk.path + " (" + tk.state + ")", tk.action],
				);
			});
			svcs.forEach(function (sv) {
				html += renderItem(
					sv.suspicious ? "alert" : "clean",
					sv.display || sv.name,
					sv.suspicious ? "SVC!" : "SVC",
					[sv.path],
				);
			});
			html += "</div>";
		} else if (selectedModule === "suspicious_drops") {
			const items = mod.items || [];
			html +=
				'<div class="finding-group"><h4><span>CHECKED: ' +
				(mod.files_checked || 0) +
				"</span><span>FLAGGED: " +
				items.length +
				"</span></h4>";
			if (items.length === 0) {
				html += renderItem("clean", t.noItems, "OK", []);
			} else {
				items.forEach(function (d) {
					const lvl =
						d.risk === "high"
							? "alert"
							: d.risk === "medium"
								? "review"
								: "clean";
					html += renderItem(
						lvl,
						d.name,
						d.sig_status || d.risk.toUpperCase(),
						[
							d.location + " · " + d.size_kb + " KB · " + d.modified_at,
							d.path,
							d.sha256 ? "SHA-256: " + d.sha256 : "",
						],
					);
				});
			}
			html += "</div>";
		} else if (selectedModule === "network_snapshot") {
			const out = mod.outbound || [];
			const lst = mod.listening || [];

			html +=
				'<div class="finding-group"><h4><span>OUTBOUND TCP</span><span>' +
				out.length +
				"</span></h4>";
			if (out.length === 0)
				html += renderItem(
					"clean",
					"No external outbound connections",
					"OK",
					[],
				);
			else
				out.forEach(function (c) {
					html += renderItem(
						c.suspicious ? "alert" : "clean",
						c.process + " → " + c.remote_ip + ":" + c.remote_port,
						c.suspicious ? "SUSP" : "OUT",
						[
							"PID " + c.pid + " · Local " + c.local_ip + ":" + c.local_port,
							c.path,
						],
					);
				});
			html += "</div>";

			html +=
				'<div class="finding-group"><h4><span>LISTENING PORTS</span><span>' +
				lst.length +
				"</span></h4>";
			lst.forEach(function (c) {
				html += renderItem(
					c.suspicious ? "alert" : "clean",
					c.process + " :" + c.local_port,
					c.suspicious ? "SUSP" : "LISTEN",
					["PID " + c.pid + " · Bind " + c.local_ip, c.path],
				);
			});
			html += "</div>";
		} else if (selectedModule === "browser_extensions") {
			const exts = mod.items || [];
			html +=
				'<div class="finding-group"><h4><span>MANIFEST AUDIT</span><span>' +
				exts.length +
				"</span></h4>";
			if (exts.length === 0) {
				html += renderItem("clean", t.noItems, "OK", []);
			} else {
				exts.forEach(function (e) {
					const lvl =
						e.risk === "high"
							? "alert"
							: e.risk === "medium"
								? "review"
								: "clean";
					html += renderItem(
						lvl,
						e.name,
						e.browser + " · " + e.risk.toUpperCase(),
						[
							"v" + e.version + " · ID: " + e.id + " (" + e.profile + ")",
							(e.high_risk_permissions || []).length > 0
								? "Risky perms: " + e.high_risk_permissions.join(", ")
								: "No high-risk permissions declared",
						],
					);
				});
			}
			html += "</div>";
		} else if (selectedModule === "power_timeline") {
			const evs = mod.events || [];
			html +=
				'<div class="finding-group"><h4><span>LAST ' +
				(mod.window_days || 30) +
				" DAYS</span><span>NIGHT WAKES: " +
				(mod.off_hours_wakes || 0) +
				"</span></h4>";
			if (evs.length === 0) {
				html += renderItem("clean", t.noItems, "OK", []);
			} else {
				evs.forEach(function (ev) {
					html += renderItem(
						ev.off_hours ? "review" : "clean",
						"ID " + ev.event_id + " · " + ev.event_type,
						ev.off_hours ? "00-06h" : "DAY",
						[ev.time_utc + " (" + ev.provider + ")", ev.summary],
					);
				});
			}
			html += "</div>";
		}

		bodyEl.innerHTML = html;
	}

	function loadReportObject(obj, label) {
		if (!obj || typeof obj !== "object" || !obj.modules) {
			showToast(I18N[lang].toastInvalid);
			return false;
		}
		currentReport = obj;
		currentSourceLabel = label;

		// Auto-select first ALERT module for immediate visual impact
		const order = [
			"defender_audit",
			"persistence",
			"suspicious_drops",
			"network_snapshot",
			"browser_extensions",
			"power_timeline",
		];
		const firstAlert = order.find(function (k) {
			return obj.modules[k] && obj.modules[k].status === "alert";
		});
		if (firstAlert) selectedModule = firstAlert;

		syncVoxelEngine();
		renderScoreCard();
		renderSubsystems();
		renderInspector();
		return true;
	}

	// WhatsApp Summary Formatter
	function copyWhatsAppSummary() {
		const t = I18N[lang];
		if (!currentReport) {
			showToast(t.toastNeedReport);
			return;
		}
		const clean = buildRedactedClone(currentReport);
		const sc = clean.summary_counts || {};
		const mods = clean.modules || {};
		const sys = mods.system_info || {};
		const drops = (
			(mods.suspicious_drops && mods.suspicious_drops.items) ||
			[]
		).slice(0, 3);
		const lines =
			lang === "ar"
				? [
						"🧊 *CleanRoom X-Ray Report (Sanitized)*",
						"• النتيجة: *" + clean.risk_score + "/100 [" + clean.verdict + "]*",
						"• الجهاز: " +
							(sys.hostname || "REDACTED") +
							" | Build " +
							(sys.os_build || "—"),
						"• Defender Threats: " +
							(sc.defender_threats || 0) +
							" | Exclusions: " +
							(sc.defender_exclusions || 0),
						"• Suspicious Drops (High): " + (sc.suspicious_drops_high || 0),
						"• Persistence Flags: " + (sc.persistence_flags || 0),
						"• Network Flags: " + (sc.network_flags || 0),
						"• High-Risk Extensions: " + (sc.high_risk_extensions || 0),
						"• Off-Hours Wakes (00-06h): " + (sc.off_hours_wakes || 0),
					]
				: [
						"🧊 *CleanRoom X-Ray Report (Sanitized)*",
						"• Score: *" + clean.risk_score + "/100 [" + clean.verdict + "]*",
						"• Host: " +
							(sys.hostname || "REDACTED") +
							" | Build " +
							(sys.os_build || "—"),
						"• Defender Threats: " +
							(sc.defender_threats || 0) +
							" | Exclusions: " +
							(sc.defender_exclusions || 0),
						"• Suspicious Drops (High): " + (sc.suspicious_drops_high || 0),
						"• Persistence Flags: " + (sc.persistence_flags || 0),
						"• Network Flags: " + (sc.network_flags || 0),
						"• High-Risk Extensions: " + (sc.high_risk_extensions || 0),
						"• Off-Hours Wakes (00-06h): " + (sc.off_hours_wakes || 0),
					];

		if (drops.length > 0) {
			lines.push("• Top Drops:");
			drops.forEach(function (d) {
				lines.push(
					"  - " +
						d.name +
						" [" +
						d.sig_status +
						"] " +
						(d.sha256 ? d.sha256.slice(0, 12) + "…" : ""),
				);
			});
		}
		lines.push("• Viewer: https://selibrah.github.io/cleanroom-xray/");

		const text = lines.join("\n");
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard
				.writeText(text)
				.then(function () {
					showToast(t.toastWaCopied);
				})
				.catch(function () {
					fallbackCopy(text);
					showToast(t.toastWaCopied);
				});
		} else {
			fallbackCopy(text);
			showToast(t.toastWaCopied);
		}
	}

	function fallbackCopy(text) {
		const ta = document.createElement("textarea");
		ta.value = text;
		ta.style.position = "fixed";
		ta.style.opacity = "0";
		document.body.appendChild(ta);
		ta.select();
		try {
			document.execCommand("copy");
		} catch (e) {}
		document.body.removeChild(ta);
	}

	function exportRedactedJson() {
		const t = I18N[lang];
		if (!currentReport) {
			showToast(t.toastNeedReport);
			return;
		}
		const clean = buildRedactedClone(currentReport);
		const blob = new Blob([JSON.stringify(clean, null, 2)], {
			type: "application/json;charset=utf-8",
		});
		const url = URL.createObjectURL(blob);
		const a = document.createElement("a");
		a.href = url;
		a.download = "cleanroom_report_redacted.json";
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		setTimeout(function () {
			URL.revokeObjectURL(url);
		}, 1000);
		showToast(t.toastExported);
	}

	// Collector Transparency Loader + Live SHA-256 + Offline Audit
	async function loadCollectorSource(showPre) {
		const metaEl = document.getElementById("source-meta");
		const preEl = document.getElementById("source-code-pre");
		const auditPill = document.getElementById("source-audit-pill");
		const shaEl = document.getElementById("collector-sha-short");

		if (!sourceLoaded) {
			try {
				const res = await fetch("./collector/CleanRoom_Collector.ps1", {
					cache: "no-store",
				});
				if (!res.ok) throw new Error("HTTP " + res.status);
				const txt = await res.text();
				const lineCount = txt.split(/\r?\n/).length;

				// Live client-side check for network cmdlets
				const netRegex =
					/\b(Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|System\.Net\.Http|HttpClient|TcpClient|Start-BitsTransfer|Send-MailMessage|Resolve-DnsName|curl|wget)\b/gi;
				const hits = txt.match(netRegex) || [];

				if (window.crypto && window.crypto.subtle) {
					const buf = new TextEncoder().encode(txt);
					const digest = await window.crypto.subtle.digest("SHA-256", buf);
					const hex = Array.from(new Uint8Array(digest))
						.map(function (b) {
							return b.toString(16).padStart(2, "0");
						})
						.join("");
					shaEl.textContent = "SHA-256 " + hex.slice(0, 12) + "…";
					metaEl.textContent =
						"Lines: " +
						lineCount +
						" · Network cmdlets detected: " +
						hits.length +
						" · SHA-256: " +
						hex;
				} else {
					shaEl.textContent = lineCount + " LINES";
					metaEl.textContent =
						"Lines: " +
						lineCount +
						" · Network cmdlets detected: " +
						hits.length;
				}

				auditPill.textContent =
					hits.length === 0
						? "PASS · 0 NETWORK CMDS"
						: "CHECK · " + hits.length + " HITS";
				auditPill.style.color =
					hits.length === 0 ? "var(--emerald)" : "var(--crimson)";
				preEl.textContent = txt;
				sourceLoaded = true;
			} catch (err) {
				metaEl.textContent =
					"Unable to fetch collector source: " + String(err.message || err);
				auditPill.textContent = "FETCH ERROR";
			}
		}

		if (showPre !== undefined) {
			sourceVisible = showPre;
			preEl.style.display = sourceVisible ? "block" : "none";
			document.getElementById("btn-toggle-source").textContent = sourceVisible
				? I18N[lang].btnHideSrc
				: I18N[lang].btnShowSrc;
		}
	}

	// Recovery Playbook (localStorage)
	function getPlaybookState() {
		try {
			const raw = localStorage.getItem(PLAYBOOK_STORAGE_KEY);
			return raw ? JSON.parse(raw) : {};
		} catch (e) {
			return {};
		}
	}

	function savePlaybookState(state) {
		try {
			localStorage.setItem(PLAYBOOK_STORAGE_KEY, JSON.stringify(state));
		} catch (e) {}
	}

	function renderPlaybook() {
		const wrap = document.getElementById("playbook-phases");
		const state = getPlaybookState();
		wrap.innerHTML = "";
		let total = 0;
		let done = 0;

		PLAYBOOK_PHASES.forEach(function (ph) {
			const card = document.createElement("div");
			card.className = "panel phase-card " + ph.cls;

			const head = document.createElement("div");
			head.className = "panel-head";
			head.innerHTML =
				'<h3 class="panel-title">' +
				esc(lang === "ar" ? ph.ar : ph.fr) +
				"</h3>";
			card.appendChild(head);

			const list = document.createElement("div");
			list.className = "check-list";

			ph.items.forEach(function (item) {
				total++;
				const checked = !!state[item.id];
				if (checked) done++;

				const lbl = document.createElement("label");
				lbl.className = "check-item" + (checked ? " done" : "");

				const cb = document.createElement("input");
				cb.type = "checkbox";
				cb.checked = checked;
				cb.addEventListener("change", function () {
					const st = getPlaybookState();
					st[item.id] = cb.checked;
					savePlaybookState(st);
					renderPlaybook();
				});

				const txt = document.createElement("div");
				txt.className = "check-text";
				txt.innerHTML =
					"<strong>" +
					esc(lang === "ar" ? item.arT : item.frT) +
					"</strong>" +
					"<span>" +
					esc(lang === "ar" ? item.arD : item.frD) +
					"</span>";

				lbl.appendChild(cb);
				lbl.appendChild(txt);
				list.appendChild(lbl);
			});

			card.appendChild(list);
			wrap.appendChild(card);
		});

		const pct = total === 0 ? 0 : Math.round((done / total) * 100);
		document.getElementById("pb-stats").textContent =
			done + " / " + total + " (" + pct + "%)";
		document.getElementById("pb-progress-fill").style.width = pct + "%";
	}

	// Event Wiring
	document.getElementById("btn-lang").addEventListener("click", function () {
		lang = lang === "ar" ? "fr" : "ar";
		applyI18n();
	});

	document.querySelectorAll(".tab-btn").forEach(function (btn) {
		btn.addEventListener("click", function () {
			const target = btn.getAttribute("data-tab");
			document.querySelectorAll(".tab-btn").forEach(function (b) {
				const active = b.getAttribute("data-tab") === target;
				b.classList.toggle("active", active);
				b.setAttribute("aria-selected", active ? "true" : "false");
			});
			document.querySelectorAll(".tab-panel").forEach(function (p) {
				p.classList.toggle("active", p.id === "panel-" + target);
			});
			if (target === "xray") voxelEngine.resize();
			if (target === "collector" && !sourceLoaded) loadCollectorSource(false);
		});
	});

	document.querySelectorAll(".cam-btn").forEach(function (btn) {
		btn.addEventListener("click", function () {
			const mode = btn.getAttribute("data-cam");
			document.querySelectorAll(".cam-btn").forEach(function (b) {
				b.classList.toggle("active", b === btn);
			});
			voxelEngine.setCamera(mode);
		});
	});

	document
		.getElementById("explode-slider")
		.addEventListener("input", function (e) {
			voxelEngine.setExplode(Number(e.target.value) / 100);
		});

	// Demo Scan loader
	document
		.getElementById("btn-demo")
		.addEventListener("click", async function () {
			try {
				const res = await fetch("./demo_report.json", { cache: "no-store" });
				if (!res.ok) throw new Error("HTTP " + res.status);
				const data = await res.json();
				if (loadReportObject(data, "DEMO SCAN")) {
					showToast(I18N[lang].toastDemo);
				}
			} catch (err) {
				showToast("Demo load error: " + String(err.message || err));
			}
		});

	document
		.getElementById("btn-whatsapp")
		.addEventListener("click", copyWhatsAppSummary);
	document
		.getElementById("btn-export")
		.addEventListener("click", exportRedactedJson);

	// Drag & Drop FileReader
	const dropzone = document.getElementById("dropzone");
	const fileInput = document.getElementById("file-input");

	function handleFile(file) {
		if (!file) return;
		const reader = new FileReader();
		reader.onload = function (ev) {
			try {
				const parsed = JSON.parse(String(ev.target.result || ""));
				if (loadReportObject(parsed, "LOCAL: " + file.name.slice(0, 20))) {
					showToast(I18N[lang].toastLoaded);
				}
			} catch (e) {
				showToast(I18N[lang].toastInvalid);
			}
		};
		reader.readAsText(file, "utf-8");
	}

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
		dropzone.classList.remove("dragover");
		if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
			handleFile(e.dataTransfer.files[0]);
		}
	});

	document
		.getElementById("btn-toggle-source")
		.addEventListener("click", function () {
			loadCollectorSource(!sourceVisible);
		});

	document
		.getElementById("btn-reset-pb")
		.addEventListener("click", function () {
			savePlaybookState({});
			renderPlaybook();
			showToast(I18N[lang].toastPbReset);
		});

	// Boot
	applyI18n();
})();
