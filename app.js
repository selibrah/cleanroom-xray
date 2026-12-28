/* CleanRoom X-Ray v3 — 100% Client-Side Evidence & Receipts Viewer
   0 external requests | 0 pixel art | Strict esc()/textContent | cleanroom.v3 + v1 compat */
(function () {
	"use strict";

	const STORAGE_CHECKLIST = "cleanroom_v2_checklist";
	const STORAGE_THEME = "cleanroom_v2_theme";
	const STORAGE_LANG = "cleanroom_v2_lang";

	/* Opt-In Direct 1-Shot Drop state (strictly in-memory; NEVER persisted) */
	const DROP_MAX_BYTES = 5 * 1024 * 1024;
	const DROP_PROD_RE = /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/i;
	const DROP_LOCAL_RE = /^http:\/\/127\.0\.0\.1:(\d{2,5})$/i;
	const DROP_TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
	const SHA256_RE = /^[a-f0-9]{64}$/i;
	const SCANNER_ZIP_SHA256 = "cc2752d5b81e298635619446135bd4c3587ddb4217f27a3662aaeae940870122";
	const COLLECTOR_PS1_SHA256 = "590ddf39fbe71860c15360b31f7d6fe38eb8e5d2bc20108151db1fcd396e33e5";
	let tlFilterCat = "all";
	let tlFilterDate = "";

	let dropEndpoint = null;
	let dropToken = null;
	let dropActive = false;
	let dropStatus = "idle";
	let dropClosed = false;
	let dropSentSha = "";
	let dropSentBytes = 0;

	let theme = safeGet(STORAGE_THEME) === "dark" ? "dark" : "light";
	const storedLang = safeGet(STORAGE_LANG);
	let lang = storedLang === "ar" ? "ar" : storedLang === "fr" ? "fr" : "en";
	let currentReport = null;
	let currentSourceKind = "sample";
	let currentFileName = "";
	let selectedCategory = null;
	let activeSourceTab = "ps1";
	const sourceCache = {};

	/* Embedded synthetic cleanroom.v3 demo report (mirrors demo_report.json, 0 PII, RFC 5737) */
	const SAMPLE_REPORT = {
  "schema_version": "cleanroom.v3",
  "generated_at": "2026-12-28T11:20:00Z",
  "collector": {
    "name": "CleanRoom X-Ray v3.4 Deep Evidence Collector",
    "version": "3.4.0",
    "offline": true,
    "read_only": true,
    "sanitized": true,
    "zero_network_verified": true
  },
  "collector_manifest": {
    "total_elapsed_ms": 14820,
    "json_bytes": 18420,
    "budget_ms": 180000,
    "truncated": false,
    "trimmed_lists": [],
    "zero_network_verified": true,
    "preflight": {
      "is_admin": true,
      "network_online": false,
      "online_adapters": [],
      "running_lock_holders": [
        "chrome"
      ],
      "continue_with_locks": true,
      "consent": {
        "profiles": true,
        "browsers": true,
        "logs_evtx": true,
        "static_iocs": true
      }
    },
    "modules": {
      "system_info": {
        "status": "GRANTED",
        "found_count": 1,
        "error_count": 0,
        "elapsed_ms": 620
      },
      "profile_coverage": {
        "status": "GRANTED",
        "found_count": 2,
        "error_count": 0,
        "elapsed_ms": 2140
      },
      "adspower_forensics": {
        "status": "GRANTED",
        "found_count": 4,
        "error_count": 0,
        "elapsed_ms": 1310
      },
      "browser_supply_chain": {
        "status": "GRANTED",
        "found_count": 4,
        "error_count": 0,
        "elapsed_ms": 1680
      },
      "binary_static_triage": {
        "status": "GRANTED",
        "found_count": 3,
        "error_count": 0,
        "elapsed_ms": 1920
      },
      "script_static_iocs": {
        "status": "GRANTED",
        "found_count": 2,
        "error_count": 0,
        "elapsed_ms": 840
      },
      "execution_artifacts": {
        "status": "GRANTED",
        "found_count": 6,
        "error_count": 0,
        "elapsed_ms": 1150
      },
      "defender_audit": {
        "status": "GRANTED",
        "found_count": 3,
        "error_count": 0,
        "elapsed_ms": 960
      },
      "mbam_logs": {
        "status": "NEEDS_ADMIN",
        "found_count": 0,
        "error_count": 1,
        "elapsed_ms": 120
      },
      "stealth_persistence": {
        "status": "GRANTED",
        "found_count": 4,
        "error_count": 0,
        "elapsed_ms": 1480
      },
      "evtx_timeline": {
        "status": "GRANTED",
        "found_count": 5,
        "error_count": 0,
        "elapsed_ms": 1820
      },
      "rmm_and_network": {
        "status": "GRANTED",
        "found_count": 4,
        "error_count": 0,
        "elapsed_ms": 780
      },
      "root_cause_attribution": {
        "status": "GRANTED",
        "found_count": 9,
        "error_count": 0,
        "elapsed_ms": 4820
      }
    },
    "module_budget_ms": 35000
  },
  "risk_score": 74,
  "verdict": "ACTION_REQUIRED",
  "risk_breakdown": [
    {
      "factor": "Defender threat detections present (1)",
      "points": 30,
      "category": "defender_audit"
    },
    {
      "factor": "Defender exclusions configured (2)",
      "points": 20,
      "category": "defender_audit"
    },
    {
      "factor": "High-risk unsigned/packed/dropped binaries (1)",
      "points": 10,
      "category": "binary_static_triage"
    },
    {
      "factor": "Browser shortcut --load-extension hijack (1)",
      "points": 25,
      "category": "browser_supply_chain"
    },
    {
      "factor": "Remote access / tunnel software detected (1)",
      "points": 12,
      "category": "rmm_and_network"
    }
  ],
  "summary_counts": {
    "profiles_scanned": 2,
    "profiles_expected": 2,
    "defender_threats": 1,
    "defender_exclusions": 2,
    "mbam_entries": 0,
    "binary_high_risk": 1,
    "script_high_risk": 1,
    "high_risk_extensions": 1,
    "hijacked_links": 1,
    "persistence_flags": 3,
    "evtx_events": 5,
    "true_wakes": 2,
    "off_hours_wakes": 1,
    "rmm_tools": 1,
    "network_flags": 3
  },
  "access_audit": [
    {
      "module": "system_info",
      "status": "GRANTED",
      "scope": "OS metadata & Defender flags",
      "reason": "Read successfully."
    },
    {
      "module": "profile_coverage",
      "status": "GRANTED",
      "scope": "2/2 profiles + shared roots",
      "reason": "All discovered profiles readable."
    },
    {
      "module": "adspower_forensics",
      "status": "GRANTED",
      "scope": "AdsPower Global & peer anti-detects",
      "reason": "Read-only manifest/binary/log scan."
    },
    {
      "module": "browser_supply_chain",
      "status": "GRANTED",
      "scope": "Chrome/Edge/Brave/Opera/Firefox + shortcuts",
      "reason": "0 cookies/logins read."
    },
    {
      "module": "binary_static_triage",
      "status": "GRANTED",
      "scope": "Top 3 unsigned/recent binaries",
      "reason": "FileShare.ReadWrite single-pass triage."
    },
    {
      "module": "script_static_iocs",
      "status": "GRANTED",
      "scope": "Top 2 scripts (head 4KB + tail 2KB)",
      "reason": "Zero execution; secrets redacted."
    },
    {
      "module": "execution_artifacts",
      "status": "GRANTED",
      "scope": "Prefetch, BAM, AppSwitched, RunMRU, LNK",
      "reason": "All sources read."
    },
    {
      "module": "defender_audit",
      "status": "GRANTED",
      "scope": "Defender threats, detections, exclusions",
      "reason": "Read via Get-MpPreference/Threat/Detection."
    },
    {
      "module": "mbam_logs",
      "status": "NEEDS_ADMIN",
      "scope": "MBAMService JSON metadata only",
      "reason": "MBAMService ACL denied in sample preview."
    },
    {
      "module": "stealth_persistence",
      "status": "GRANTED",
      "scope": "Run/Tasks XML/WMI/PS-Profiles/COM/BITS",
      "reason": "All persistence checks completed."
    },
    {
      "module": "evtx_timeline",
      "status": "GRANTED",
      "scope": "Strict Provider+ID EVTX query",
      "reason": "Completed under 2s."
    },
    {
      "module": "rmm_and_network",
      "status": "GRANTED",
      "scope": "RMM/Proxy/Firewall/DNS/SSH/RDP/SMB",
      "reason": "100% offline audit."
    },
    {
      "module": "cloud_adspower",
      "status": "MANUAL_CLOUD_REQUIRED",
      "scope": "Anti-detect cloud console",
      "reason": "Remote team members and API keys require manual review."
    },
    {
      "module": "cloud_meta_ads",
      "status": "MANUAL_CLOUD_REQUIRED",
      "scope": "Ad platform Business Settings",
      "reason": "System Users and Partner roles require manual review."
    },
    {
      "module": "cloud_dev_hosting",
      "status": "MANUAL_CLOUD_REQUIRED",
      "scope": "GitHub/Vercel/Email cloud accounts",
      "reason": "OAuth apps and active web sessions require manual review."
    }
  ],
  "user_action_prompts": [
    {
      "id": "cloud_adspower",
      "severity": "high",
      "target_module": "adspower_forensics",
      "title_en": "Check Anti-Detect Browser Cloud Console (Manual)",
      "title_ar": "\u062a\u0634\u064a\u0643\u064a \u0627\u0644\u0643\u0648\u0646\u0633\u0648\u0644 \u062f\u064a\u0627\u0644 AdsPower / Anti-Detect \u064a\u062f\u0648\u064a\u0627\u064b",
      "steps_en": [
        "From a clean phone, review Team Members and remove unknown users.",
        "Revoke unused Local/Cloud API keys and check Active Devices/Sessions.",
        "Verify the synced browser extensions list."
      ],
      "steps_ar": [
        "\u0645\u0646 \u062a\u0644\u064a\u0641\u0648\u0646 \u0646\u0642\u064a\u060c \u0634\u0648\u0641 Team Members \u0648\u062d\u064a\u062f \u0623\u064a \u0648\u0627\u062d\u062f \u0645\u0627 \u0643\u062a\u0639\u0631\u0641\u0648\u0634.",
        "\u0623\u0644\u063a\u064a API keys \u0627\u0644\u0644\u064a \u0645\u0627 \u062e\u062f\u0627\u0645\u0634 \u0628\u064a\u0647\u0645 \u0648\u0634\u0648\u0641 Active Devices / Sessions.",
        "\u062a\u0623\u0643\u062f \u0645\u0646 \u0644\u0627\u0626\u062d\u0629 extensions \u0627\u0644\u0644\u064a \u062f\u0627\u064a\u0632\u0629 \u0628\u0640 sync."
      ]
    },
    {
      "id": "cloud_meta_ads",
      "severity": "high",
      "target_module": "rmm_and_network",
      "title_en": "Check Ad Platform Business Settings (Manual)",
      "title_ar": "\u062a\u0634\u064a\u0643\u064a \u0625\u0639\u062f\u0627\u062f\u0627\u062a Meta / Business Settings \u064a\u062f\u0648\u064a\u0627\u064b",
      "steps_en": [
        "Open Business Settings -> Users -> People, Partners, and System Users.",
        "Inspect Ad Accounts, Pages, and Instagram roles for unknown admins.",
        "Confirm hardware/app 2FA and review recent security alerts."
      ],
      "steps_ar": [
        "\u062f\u062e\u0644 \u0644\u0640 Business Settings \u2192 People \u0648 Partners \u0648 System Users.",
        "\u0631\u0627\u062c\u0639 Admins \u062f\u064a\u0627\u0644 Ad Accounts \u0648 Pages \u0648 Instagram.",
        "\u0641\u0639\u0651\u0644 2FA \u0648\u0631\u0627\u062c\u0639 \u0622\u062e\u0631 \u0627\u0644\u062a\u0646\u0628\u064a\u0647\u0627\u062a \u0627\u0644\u0623\u0645\u0646\u064a\u0629."
      ]
    },
    {
      "id": "cloud_dev_hosting",
      "severity": "medium",
      "target_module": "browser_supply_chain",
      "title_en": "Review GitHub, Vercel & Email Authorized Apps (Manual)",
      "title_ar": "\u0631\u0627\u062c\u0639 \u062a\u0637\u0628\u064a\u0642\u0627\u062a \u0648\u062c\u0644\u0633\u0627\u062a GitHub \u0648 Vercel \u0648\u0627\u0644\u0625\u064a\u0645\u064a\u0644",
      "steps_en": [
        "Revoke unfamiliar OAuth apps, PAT tokens, and active browser sessions.",
        "Check email forwarding rules and recovery phone/email.",
        "Verify SSH keys registered on GitHub and hosting accounts."
      ],
      "steps_ar": [
        "\u0623\u0644\u063a\u064a OAuth apps \u0648 tokens \u0648 sessions \u0627\u0644\u0644\u064a \u0645\u0627 \u0643\u062a\u0639\u0631\u0641\u0647\u0645\u0634.",
        "\u062a\u0634\u064a\u0643\u064a forwarding rules \u0641\u0627\u0644\u0625\u064a\u0645\u064a\u0644 \u0648\u0631\u0642\u0645/\u0625\u064a\u0645\u064a\u0644 \u0627\u0644\u0627\u0633\u062a\u0631\u062c\u0627\u0639.",
        "\u062a\u0623\u0643\u062f \u0645\u0646 SSH keys \u0627\u0644\u0644\u064a \u0645\u0633\u062c\u0651\u0644\u0629 \u0641\u0640 GitHub \u0648\u0627\u0644\u0640 hosting."
      ]
    },
    {
      "id": "mbam_needs_admin",
      "severity": "medium",
      "target_module": "mbam_logs",
      "title_en": "Re-run as Administrator for Malwarebytes JSON logs",
      "title_ar": "\u0639\u0627\u0648\u062f \u0634\u063a\u0651\u0644 RUN_CLEANROOM.bat \u0643\u0640 Administrator \u0639\u0644\u0649 \u0648\u062f Malwarebytes",
      "steps_en": [
        "Right-click RUN_CLEANROOM.bat and select Run as administrator.",
        "Only .json metadata files are read (never .quar or .data payloads)."
      ],
      "steps_ar": [
        "\u062f\u064a\u0631 right-click \u0639\u0644\u0649 RUN_CLEANROOM.bat \u0648\u0627\u062e\u062a\u0627\u0631 Run as administrator.",
        "\u0643\u064a\u0642\u0631\u0627 \u063a\u064a\u0631 \u0645\u0644\u0641\u0627\u062a .json \u062f\u064a\u0627\u0644 metadata (\u0639\u0645\u0631\u0647 \u0645\u0627 \u0643\u064a\u0642\u0631\u0627 .quar \u0648\u0644\u0627 .data)."
      ]
    }
  ],
  "modules": {
    "system_info": {
      "status": "review",
      "identity_masked": true,
      "hostname": "PC-DEMO84",
      "username": "[USER_01_a4f9]",
      "os_name": "Microsoft Windows 11 Pro (Demo Sample)",
      "os_version": "10.0.22631",
      "os_build": "22631",
      "architecture": "64-bit",
      "uptime_hours": 18.4,
      "is_admin": true,
      "powershell_ver": "5.1.22621",
      "network_online": false,
      "defender_status": {
        "available": true,
        "antivirus_enabled": true,
        "realtime_protection": true,
        "behavior_monitor_enabled": true,
        "ioav_protection_enabled": true,
        "tamper_protected": false,
        "signature_age_days": 1,
        "quick_scan_age_days": 9
      }
    },
    "profile_coverage": {
      "status": "clean",
      "expected_sids": [
        "S-1-5-21-000000000-000000000-000000000-1001",
        "S-1-5-21-000000000-000000000-000000000-1002"
      ],
      "scanned_profiles": [
        {
          "rid": "1001",
          "profile_tag": "[USER_01_a4f9]",
          "is_current": true,
          "dir_status": "ok",
          "hku_mounted": true,
          "roots_ok": 5,
          "denied_count": 0
        },
        {
          "rid": "1002",
          "profile_tag": "[USER_02_c8e1]",
          "is_current": false,
          "dir_status": "ok",
          "hku_mounted": false,
          "roots_ok": 5,
          "denied_count": 0
        }
      ],
      "shared_roots_ok": true,
      "unscanned_sids": [],
      "coverage_complete": true,
      "drop_hits": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "name": "python311.dll",
          "path": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Temp\\python311.dll",
          "size_bytes": 412672,
          "mtime_utc": "2026-12-26T22:14:09Z",
          "kind": "high_priority"
        },
        {
          "profile_tag": "[USER_02_c8e1]",
          "name": "helper_sync.tmp.js",
          "path": "C:\\Users\\[USER_02_c8e1]\\AppData\\Local\\Temp\\helper_sync.tmp.js",
          "size_bytes": 18420,
          "mtime_utc": "2026-12-27T01:40:12Z",
          "kind": "high_priority_script"
        }
      ],
      "hku_run_keys": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "hive": "HKU\\Run",
          "name": "DemoUpdater",
          "command": "powershell.exe -WindowStyle Hidden -File C:\\Users\\[USER_01_a4f9]\\AppData\\Roaming\\sync.ps1"
        }
      ]
    },
    "adspower_forensics": {
      "status": "review",
      "installed": true,
      "binaries": [
        {
          "name": "AdsPower Global.exe",
          "path": "C:\\Program Files\\AdsPower Global\\AdsPower Global.exe",
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sig_status": "Valid",
          "signer": "SunBrowser Demo Corp",
          "company_name": "AdsPower",
          "file_version": "6.8.1",
          "mtime_utc": "2026-11-12T10:00:00Z"
        }
      ],
      "shortcuts": [
        {
          "lnk_path": "C:\\Users\\[USER_01_a4f9]\\Desktop\\AdsPower.lnk",
          "target_path": "C:\\Program Files\\AdsPower Global\\AdsPower Global.exe",
          "arguments": ""
        }
      ],
      "extensions": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "source": "cwd_global/extension",
          "name": "Demo Cookie Helper",
          "version": "1.0.2",
          "permissions": [
            "cookies",
            "<all_urls>"
          ],
          "manifest": "C:\\Users\\[USER_01_a4f9]\\AppData\\Roaming\\adspower_global\\cwd_global\\extension\\demo\\manifest.json",
          "mtime_utc": "2026-12-26T22:18:00Z"
        }
      ],
      "rpa_items": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "name": "demo_task.rpa",
          "size_bytes": 2480,
          "mtime_utc": "2026-12-25T14:22:00Z"
        }
      ],
      "sanitized_logs": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "log_file": "api.log",
          "line": "[2026-12-27 01:41:02] INFO local api listening on 127.0.0.1:50325 token=[REDACTED]"
        }
      ],
      "local_api_50325": {
        "listening": true,
        "pid": 4128,
        "process_name": "AdsPower Global"
      },
      "peer_anti_detects": [
        {
          "name": "GoLogin",
          "profile_tag": "[USER_02_c8e1]",
          "path": "C:\\Users\\[USER_02_c8e1]\\AppData\\Roaming\\GoLogin",
          "profile_count": 0,
          "binaries": [],
          "extensions": []
        },
        {
          "name": "ixBrowser",
          "profile_tag": "[USER_01_a4f9]",
          "path": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Programs\\ixBrowser",
          "profile_count": 2,
          "binaries": [
            {
              "name": "ixBrowser.exe",
              "sha256": "0000000000000000000000000000000000000000000000000000000000000002",
              "sig_status": "Valid",
              "signer": "Demo Publisher (Synthetic)",
              "size_bytes": 1048576,
              "mtime_utc": "2026-12-20T09:10:00Z"
            }
          ],
          "extensions": []
        }
      ],
      "flag_count": 1
    },
    "browser_supply_chain": {
      "status": "alert",
      "total_count": 3,
      "high_risk_count": 1,
      "dev_mode_profiles": [
        "[USER_01_a4f9] Chrome/Default"
      ],
      "hijacked_links": [
        {
          "lnk_path": "C:\\Users\\[USER_01_a4f9]\\Desktop\\Google Chrome.lnk",
          "target_path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "arguments": "--load-extension=\"C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\DemoExt\"",
          "mtime_utc": "2026-12-27T01:43:15Z"
        }
      ],
      "items": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "browser": "Chrome",
          "profile": "Default",
          "ext_id": "demounpackedext00000000000000001",
          "name": "Meta Ad Export Helper (Sample)",
          "version": "0.9.4",
          "location": 4,
          "update_url": "",
          "permissions": [
            "cookies",
            "nativeMessaging",
            "<all_urls>"
          ],
          "flags": [
            "unpacked_location_4",
            "dev_mode_active",
            "missing_update_url",
            "nativeMessaging",
            "cookies_plus_all_urls"
          ],
          "risk_level": "high",
          "path": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\DemoExt"
        },
        {
          "profile_tag": "[USER_01_a4f9]",
          "browser": "Edge",
          "profile": "Default",
          "ext_id": "demoedgeext000000000000000000002",
          "name": "Privacy Reader (Sample)",
          "version": "2.4.1",
          "location": 1,
          "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
          "permissions": [
            "storage"
          ],
          "flags": [],
          "risk_level": "low",
          "path": "demoedgeext\\2.4.1_0"
        },
        {
          "profile_tag": "[USER_02_c8e1]",
          "browser": "Firefox",
          "profile": "demo.default-release",
          "ext_id": "demo-addon@example.invalid",
          "name": "uBlock Demo",
          "version": "1.61.0",
          "location": "app-profile",
          "update_url": "",
          "permissions": [],
          "flags": [],
          "risk_level": "low",
          "path": "extensions\\demo.xpi"
        }
      ]
    },
    "binary_static_triage": {
      "status": "alert",
      "checked_count": 3,
      "unsigned_count": 2,
      "packed_count": 1,
      "high_risk_cnt": 1,
      "items": [
        {
          "name": "python311.dll",
          "path": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Temp\\python311.dll",
          "size_bytes": 412672,
          "mtime_utc": "2026-12-26T22:14:09Z",
          "ctime_utc": "2026-12-26T22:14:08Z",
          "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
          "hash_scope": "full",
          "entropy": 7.642,
          "is_packed": true,
          "pe_valid": true,
          "pe_machine": "x64",
          "pe_compile_utc": "2026-12-24T04:11:00Z",
          "is_dll": true,
          "sig_status": "NotSigned",
          "signer": "",
          "issuer": "",
          "thumbprint": "",
          "cert_not_after": "",
          "company_name": "",
          "product_name": "",
          "original_filename": "loader.dll",
          "internal_name": "loader",
          "file_description": "Synthetic sample DLL",
          "file_version": "0.0.1",
          "zone_id": 3,
          "host_url": "https://cdn-demo.example.invalid/pkg.zip",
          "referrer_url": "",
          "flags": [
            "unsigned_or_invalid_sig",
            "high_entropy_packed",
            "downloaded_from_internet",
            "suspicious_location",
            "known_sideload_or_drop_name"
          ],
          "risk_level": "high"
        },
        {
          "name": "Set_up_demo.exe",
          "path": "C:\\Users\\[USER_01_a4f9]\\Downloads\\Set_up_demo.exe",
          "size_bytes": 1245184,
          "mtime_utc": "2026-12-26T22:10:02Z",
          "ctime_utc": "2026-12-26T22:10:01Z",
          "sha256": "486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7",
          "hash_scope": "full",
          "entropy": 6.418,
          "is_packed": false,
          "pe_valid": true,
          "pe_machine": "x64",
          "pe_compile_utc": "2026-12-20T12:00:00Z",
          "is_dll": false,
          "sig_status": "NotSigned",
          "signer": "",
          "company_name": "Unknown Demo",
          "product_name": "Installer",
          "original_filename": "setup.exe",
          "zone_id": 3,
          "host_url": "https://downloads.example.invalid/Set_up_demo.exe",
          "flags": [
            "unsigned_or_invalid_sig",
            "downloaded_from_internet",
            "known_sideload_or_drop_name"
          ],
          "risk_level": "medium"
        },
        {
          "name": "AdsPower Global.exe",
          "path": "C:\\Program Files\\AdsPower Global\\AdsPower Global.exe",
          "size_bytes": 14820352,
          "mtime_utc": "2026-11-12T10:00:00Z",
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "hash_scope": "full",
          "entropy": 6.122,
          "is_packed": false,
          "pe_valid": true,
          "pe_machine": "x64",
          "pe_compile_utc": "2026-11-10T08:30:00Z",
          "is_dll": false,
          "sig_status": "Valid",
          "signer": "SunBrowser Demo Corp",
          "zone_id": -1,
          "flags": [],
          "risk_level": "low"
        }
      ]
    },
    "script_static_iocs": {
      "status": "alert",
      "checked_count": 2,
      "high_risk_cnt": 1,
      "items": [
        {
          "name": "helper_sync.tmp.js",
          "path": "C:\\Users\\[USER_02_c8e1]\\AppData\\Local\\Temp\\helper_sync.tmp.js",
          "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
          "size_bytes": 18420,
          "mtime_utc": "2026-12-27T01:40:12Z",
          "markers": [
            "adspower",
            "commerce_ads",
            "telegram_bot",
            "char_decode"
          ],
          "external_urls": [
            "https://api.telegram.org/bot[REDACTED]/sendMessage"
          ],
          "obfuscation_score": 65,
          "head_preview": "/* Synthetic sample */ const cfg={endpoint:'https://api.telegram.org/bot[API_KEY]', target:'adspower', note:'[REDACTED]'};",
          "risk_level": "high"
        },
        {
          "name": "manifest.json",
          "path": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\DemoExt\\manifest.json",
          "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
          "size_bytes": 540,
          "mtime_utc": "2026-12-27T01:42:00Z",
          "markers": [
            "commerce_ads"
          ],
          "external_urls": [],
          "obfuscation_score": 0,
          "head_preview": "{\"manifest_version\":3,\"name\":\"Meta Ad Export Helper (Sample)\",\"permissions\":[\"cookies\",\"nativeMessaging\"]}",
          "risk_level": "medium"
        }
      ]
    },
    "execution_artifacts": {
      "status": "clean",
      "prefetch_status": "GRANTED",
      "bam_status": "GRANTED",
      "prefetch": [
        {
          "name": "RUNDLL32.EXE-88A1B2C3.pf",
          "size_bytes": 19240,
          "ctime_utc": "2026-12-27T01:40:15Z",
          "mtime_utc": "2026-12-27T01:40:20Z"
        },
        {
          "name": "POWERSHELL.EXE-99D4E5F6.pf",
          "size_bytes": 32110,
          "ctime_utc": "2026-12-27T01:41:02Z",
          "mtime_utc": "2026-12-27T01:41:08Z"
        }
      ],
      "bam": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "path": "\\Device\\HarddiskVolume3\\Users\\[USER_01_a4f9]\\Downloads\\Set_up_demo.exe",
          "exec_utc": "2026-12-26T22:11:40Z"
        },
        {
          "profile_tag": "[USER_02_c8e1]",
          "path": "\\Device\\HarddiskVolume3\\Windows\\System32\\rundll32.exe",
          "exec_utc": "2026-12-27T01:40:14Z"
        }
      ],
      "app_switched": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "app": "AdsPower Global.exe",
          "switches": 24
        }
      ],
      "run_mru": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "slot": "a",
          "command": "powershell -w hidden -file C:\\Users\\[USER_01_a4f9]\\AppData\\Roaming\\sync.ps1"
        }
      ],
      "recent_lnk": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "lnk_name": "Set_up_demo.lnk",
          "target_path": "C:\\Users\\[USER_01_a4f9]\\Downloads\\Set_up_demo.exe",
          "arguments": "",
          "mtime_utc": "2026-12-26T22:10:40Z"
        }
      ],
      "zone_identifier": [
        {
          "path": "C:\\Users\\[USER_01_a4f9]\\Downloads\\Set_up_demo.exe",
          "zone_id": 3,
          "host_url": "https://downloads.example.invalid/Set_up_demo.exe",
          "referrer_url": ""
        }
      ]
    },
    "defender_audit": {
      "status": "alert",
      "threat_count": 1,
      "detection_count": 1,
      "exclusion_count": 2,
      "exclusions": {
        "paths": [
          "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Temp"
        ],
        "processes": [],
        "extensions": [
          ".dll"
        ],
        "ips": []
      },
      "threats": [
        {
          "threat_id": "2147900001",
          "name": "TrojanSpy:Win32/DemoStealer!ml",
          "severity_id": 5,
          "is_active": false,
          "did_execute": true,
          "resources": [
            "file:_C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Temp\\python311.dll"
          ]
        }
      ],
      "detections": [
        {
          "threat_id": "2147900001",
          "detected_at": "2026-12-27T01:44:12Z",
          "process": "C:\\Windows\\System32\\rundll32.exe",
          "action_ok": true,
          "resources": [
            "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Temp\\python311.dll"
          ]
        }
      ]
    },
    "mbam_logs": {
      "status": "review",
      "installed": true,
      "access": "NEEDS_ADMIN",
      "count": 0,
      "items": []
    },
    "stealth_persistence": {
      "status": "alert",
      "suspicious_count": 3,
      "run_keys": [
        {
          "hive": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
          "name": "DemoUpdater",
          "command": "powershell.exe -WindowStyle Hidden -File C:\\Users\\[USER_01_a4f9]\\AppData\\Roaming\\sync.ps1",
          "suspicious": true
        }
      ],
      "startup_items": [
        {
          "name": "AdsPower.lnk",
          "path": "C:\\Users\\[USER_01_a4f9]\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\AdsPower.lnk",
          "mtime_utc": "2026-11-12T10:05:00Z",
          "suspicious": false
        }
      ],
      "non_ms_services": [],
      "scheduled_tasks": [
        {
          "task_path": "\\",
          "task_name": "DemoBrowserSync",
          "state": "Ready",
          "hidden": true,
          "author": "[USER_01_a4f9]",
          "command": "rundll32.exe",
          "arguments": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Temp\\python311.dll,Entry",
          "suspicious": true
        }
      ],
      "wmi_subs": [
        {
          "class": "__EventConsumer",
          "name": "DemoConsumer",
          "detail": "powershell.exe -NoP -W Hidden -File C:\\ProgramData\\demo.ps1",
          "suspicious": true
        }
      ],
      "ps_profiles": [],
      "winlogon": {
        "shell": "explorer.exe",
        "userinit": "C:\\Windows\\system32\\userinit.exe,",
        "suspicious": false
      },
      "ifeo": [],
      "app_init": {
        "dlls": "",
        "load_enabled": 0,
        "suspicious": false
      },
      "hkcu_com_hijacks": [],
      "bits_jobs": [],
      "bits_status": "GRANTED",
      "hosts_overrides": [
        "198.51.100.42 telemetry.example.invalid"
      ]
    },
    "evtx_timeline": {
      "status": "review",
      "security_status": "ok",
      "total_events": 5,
      "true_wakes": 2,
      "off_hours_wakes": 1,
      "events": [
        {
          "record_id": 88421,
          "utc_timestamp": "2026-12-27T01:44:12Z",
          "channel": "Defender",
          "provider": "Microsoft-Windows-Windows Defender",
          "event_id": 1116,
          "level": "Warning",
          "wake_source": "",
          "is_off_hours": true,
          "summary": "Microsoft Defender Antivirus has detected malware: TrojanSpy:Win32/DemoStealer!ml"
        },
        {
          "record_id": 88418,
          "utc_timestamp": "2026-12-27T01:41:05Z",
          "channel": "PowerShell",
          "provider": "Microsoft-Windows-PowerShell",
          "event_id": 4104,
          "level": "Warning",
          "wake_source": "",
          "is_off_hours": true,
          "summary": "Creating Scriptblock text: ... api.telegram.org/bot[API_KEY] token=[REDACTED]"
        },
        {
          "record_id": 88410,
          "utc_timestamp": "2026-12-27T01:38:00Z",
          "channel": "Power-Troubleshooter",
          "provider": "Microsoft-Windows-Power-Troubleshooter",
          "event_id": 1,
          "level": "Information",
          "wake_source": "Timer - Windows will execute 'DemoBrowserSync'",
          "is_off_hours": true,
          "summary": "The system has returned from a low power state. Wake Source: Timer - DemoBrowserSync"
        },
        {
          "record_id": 88390,
          "utc_timestamp": "2026-12-26T22:13:04Z",
          "channel": "System/SCM",
          "provider": "Service Control Manager",
          "event_id": 7045,
          "level": "Information",
          "wake_source": "",
          "is_off_hours": false,
          "summary": "A service was installed in the system: DemoRemoteHelper"
        },
        {
          "record_id": 88340,
          "utc_timestamp": "2026-12-26T16:12:00Z",
          "channel": "Power-Troubleshooter",
          "provider": "Microsoft-Windows-Power-Troubleshooter",
          "event_id": 1,
          "level": "Information",
          "wake_source": "Power Button",
          "is_off_hours": false,
          "summary": "The system has returned from a low power state. Wake Source: Power Button"
        }
      ]
    },
    "rmm_and_network": {
      "status": "review",
      "suspicious_count": 3,
      "rmm_tools": [
        {
          "tool": "AnyDesk",
          "source": "installed_app",
          "detail": "8.0.10"
        }
      ],
      "anydesk_traces": [
        {
          "file": "connection_trace.txt",
          "profile_tag": "[USER_01_a4f9]",
          "direction": "Incoming",
          "timestamp": "2026-12-27 01:39:11",
          "remote_id": "100000001",
          "is_incoming": true,
          "line": "Incoming | 2026-12-27 01:39:11 | ID=100000001"
        }
      ],
      "wininet_proxies": [],
      "winhttp_proxy": "Direct access (no proxy server).",
      "port_proxy": "",
      "firewall_rules": [
        {
          "name": "Demo Python Inbound",
          "direction": "Inbound",
          "program": "C:\\Users\\[USER_01_a4f9]\\AppData\\Local\\Programs\\Python\\python.exe"
        }
      ],
      "dns_cache": [
        {
          "entry": "cdn-demo.example.invalid",
          "flagged": false
        },
        {
          "entry": "demo-tunnel.trycloudflare.com",
          "flagged": true
        }
      ],
      "flagged_dns_cnt": 1,
      "ssh_auth_keys": [
        {
          "profile_tag": "[USER_01_a4f9]",
          "exists": true,
          "key_count": 1,
          "mtime_utc": "2026-12-27T01:46:00Z"
        }
      ],
      "rdp_enabled": false,
      "smb_shares": [
        {
          "name": "ADMIN$",
          "path": "C:\\Windows",
          "description": "Remote Admin"
        }
      ],
      "listening_ports": [
        {
          "local_addr": "127.0.0.1",
          "local_port": 50325,
          "pid": 4128,
          "process": "AdsPower Global"
        }
      ],
      "outbound_conns": [
        {
          "remote_addr": "203.0.113.19",
          "remote_port": 443,
          "pid": 4128,
          "process": "chrome"
        }
      ],
      "anydesk_incoming_count": 1,
      "anydesk_portable": []
    },
    "root_cause_attribution": {
      "schema_note": "cleanroom.v3.4 module 13 (synthetic RFC 5737 sample, read-only, retention-honest)",
      "elapsed_ms": 4820,
      "timed_out": false,
      "sort_order": "newest_first",
      "av_forensic_history": {
        "mplog_status": "OK",
        "malwarebytes_status": "EMPTY",
        "verified_families": [
          "Trojan:Win32/ExampleSample!MTB"
        ],
        "defender_mplog": [
          {
            "source": "defender_mplog",
            "log_file": "MPLog-20261201-000000.log",
            "timestamp_utc": "2026-11-18T14:22:10Z",
            "family": "Trojan:Win32/ExampleSample!MTB",
            "action": "Quarantine",
            "path": "C:\\Users\\[USER_01_a1b2]\\Downloads\\sample_pkg\\launcher.exe",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha1": "",
            "proof_type": "PRESENCE_ONLY"
          }
        ],
        "defender_events": [
          {
            "event_id": 1116,
            "timestamp_utc": "2026-11-18T14:22:08Z",
            "family": "Trojan:Win32/ExampleSample!MTB",
            "severity": "Severe",
            "category": "Trojan",
            "path": "file:_C:\\Users\\[USER_01_a1b2]\\Downloads\\sample_pkg\\launcher.exe",
            "process_name": "C:\\Windows\\explorer.exe",
            "action": "Quarantine",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha1": "",
            "proof_type": "PRESENCE_ONLY"
          }
        ],
        "malwarebytes": [],
        "prior_reports": [
          {
            "report_file": "cleanroom_report_prev.json",
            "report_utc": "2026-11-20T09:10:00Z",
            "path": "C:\\Users\\[USER_01_a1b2]\\AppData\\Local\\Temp\\orphan_helper.dll",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "risk_level": "high",
            "family": "UNATTRIBUTED_FAMILY",
            "proof_type": "PRESENCE_ONLY"
          }
        ]
      },
      "execution_evidence": {
        "prefetch_status": "OK",
        "prefetch_total": 148,
        "prefetch": [
          {
            "name": "INSTALLER.EXE-1A2B3C4D.pf",
            "created_utc": "2026-11-18T14:21:03Z",
            "last_write_utc": "2026-11-18T14:21:04Z",
            "size_bytes": 41288,
            "match_reason": "matched_pattern",
            "proof_type": "EXECUTION_PROOF"
          },
          {
            "name": "POWERSHELL.EXE-9F8E7D6C.pf",
            "created_utc": "2026-11-18T14:21:11Z",
            "last_write_utc": "2026-11-18T14:21:12Z",
            "size_bytes": 52410,
            "match_reason": "matched_pattern",
            "proof_type": "EXECUTION_PROOF"
          }
        ],
        "bam_status": "OK",
        "bam_total": 62,
        "bam_dam": [
          {
            "source": "BAM",
            "profile_tag": "[USER_01_a1b2]",
            "path": "\\Device\\HarddiskVolume3\\Users\\[USER_01_a1b2]\\Downloads\\sample_pkg\\launcher.exe",
            "last_exec_utc": "2026-11-18T14:21:03Z",
            "proof_type": "EXECUTION_PROOF"
          }
        ],
        "amcache": {
          "status": "LOCKED_HIVE_SKIPPED",
          "size_bytes": 18432000,
          "last_write_utc": "2026-12-27T08:15:00Z"
        },
        "shimcache": {
          "status": "OK",
          "size_bytes": 294912,
          "user_paths": [
            {
              "path": "C:\\Users\\[USER_01_a1b2]\\Downloads\\sample_pkg\\launcher.exe",
              "proof_type": "PRESENCE_ONLY"
            }
          ]
        },
        "security_4688": [],
        "powershell_4104": [
          {
            "event_id": 4104,
            "timestamp_utc": "2026-11-18T14:21:12Z",
            "summary": "Sample script block containing encoded launcher flag -Enc [REDACTED]",
            "proof_type": "EXECUTION_PROOF"
          }
        ],
        "task_scheduler_events": [],
        "mru_and_archive_traces": [
          {
            "profile_tag": "[USER_01_a1b2]",
            "source": "RecentZip",
            "value": "sample_pkg.zip",
            "proof_type": "PRESENCE_ONLY"
          }
        ]
      },
      "download_and_archive_origin": {
        "browser_history_status": {
          "Chrome/Default": "OK",
          "Edge/Default": "OK"
        },
        "browser_downloads": [
          {
            "profile_tag": "[USER_01_a1b2]",
            "browser": "Chrome",
            "filename": "sample_pkg.zip",
            "url": "https://downloads.example.invalid/files/sample_pkg.zip?token=[REDACTED]",
            "proof_type": "PRESENCE_ONLY"
          }
        ],
        "zone_identifier_items": [
          {
            "profile_tag": "[USER_01_a1b2]",
            "path": "C:\\Users\\[USER_01_a1b2]\\Downloads\\sample_pkg.zip",
            "filename": "sample_pkg.zip",
            "mtime_utc": "2026-11-18T14:20:41Z",
            "zone_id": 3,
            "host_url": "https://downloads.example.invalid/files/sample_pkg.zip?sig=[REDACTED]",
            "referrer_url": "https://portal.example.invalid/",
            "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "proof_type": "PRESENCE_ONLY"
          }
        ]
      },
      "exfil_and_secondary_traces": {
        "srum": {
          "exists": true,
          "size_bytes": 14680064,
          "last_write_utc": "2026-12-27T11:30:00Z",
          "status": "OK",
          "top_apps": [
            {
              "app_id": "C:\\Users\\[USER_01_a1b2]\\AppData\\Local\\SampleApp\\app.exe",
              "bytes_sent": 4823104,
              "bytes_received": 12490220,
              "proof_type": "PRESENCE_ONLY"
            }
          ]
        },
        "bits_client": [],
        "firewall_log": {
          "status": "DISABLED",
          "size_bytes": 0,
          "oldest_utc": "",
          "newest_utc": ""
        },
        "temp_staging": [
          {
            "path": "C:\\Users\\[USER_01_a1b2]\\AppData\\Local\\Temp\\orphan_helper.dll",
            "extension": ".dll",
            "size_bytes": 184320,
            "mtime_utc": "2026-11-18T14:21:14Z",
            "sig_status": "",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "proof_type": "PRESENCE_ONLY"
          }
        ]
      },
      "extension_deep_audit": {
        "total_count": 2,
        "unpacked_count": 1,
        "high_sink_count": 1,
        "items": [
          {
            "profile_tag": "[USER_01_a1b2]",
            "browser": "Chrome",
            "profile": "Default",
            "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "name": "Sample Unpacked Utility",
            "version": "1.0.2",
            "manifest_version": 3,
            "location": 4,
            "state": 1,
            "state_label": "active",
            "from_webstore": false,
            "install_time_utc": "2026-11-19T08:05:12Z",
            "granted_permissions": [
              "cookies",
              "storage"
            ],
            "permissions": [
              "cookies",
              "scripting"
            ],
            "host_permissions": [
              "https://*/*"
            ],
            "has_content_scripts": true,
            "has_background": true,
            "externally_connectable": false,
            "path": "C:\\Users\\[USER_01_a1b2]\\Desktop\\sample-unpacked-ext",
            "source_files_scanned": 4,
            "sensitive_sinks": [
              "chrome.cookies",
              "localStorage",
              "fetch("
            ],
            "external_domains": [
              "https://api.example.invalid"
            ],
            "capability_flag": "high_capability_sinks",
            "proof_type": "CAPABILITY_ONLY"
          },
          {
            "profile_tag": "[USER_01_a1b2]",
            "browser": "Edge",
            "profile": "Default",
            "id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "name": "Sample Removed Extension",
            "version": "2.1.0",
            "manifest_version": 3,
            "location": 1,
            "state": 0,
            "state_label": "disabled",
            "from_webstore": true,
            "install_time_utc": "2026-08-10T16:40:00Z",
            "granted_permissions": [
              "storage"
            ],
            "permissions": [
              "storage"
            ],
            "host_permissions": [],
            "has_content_scripts": false,
            "has_background": false,
            "externally_connectable": false,
            "path": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\\2.1.0_0",
            "source_files_scanned": 0,
            "sensitive_sinks": [],
            "external_domains": [],
            "capability_flag": "standard",
            "proof_type": "CAPABILITY_ONLY"
          }
        ]
      },
      "retention_windows": {
        "defender_events": {
          "source": "defender_events",
          "status": "OK",
          "oldest_utc": "2026-09-12T00:00:00Z",
          "newest_utc": "2026-12-27T11:25:00Z",
          "total_count": 42,
          "note": "Windows Defender/Operational IDs 1116,1117,1118,1119,5007."
        },
        "security_4688": {
          "source": "security_4688",
          "status": "NOT_AUDITED",
          "oldest_utc": "2026-12-10T04:00:00Z",
          "newest_utc": "2026-12-27T11:29:00Z",
          "total_count": 0,
          "note": "Process Creation auditing (4688) not enabled on host."
        },
        "powershell_4104": {
          "source": "powershell_4104",
          "status": "OK",
          "oldest_utc": "2026-10-01T00:00:00Z",
          "newest_utc": "2026-12-27T11:20:00Z",
          "total_count": 118,
          "note": "PowerShell Script Block Logging active."
        },
        "prefetch": {
          "source": "prefetch",
          "status": "OK",
          "oldest_utc": "2026-10-18T07:10:00Z",
          "newest_utc": "2026-12-27T11:28:00Z",
          "total_count": 148,
          "note": "Windows Prefetch full observed window."
        },
        "bam": {
          "source": "bam",
          "status": "OK",
          "oldest_utc": "2026-11-15T09:00:00Z",
          "newest_utc": "2026-12-27T11:27:00Z",
          "total_count": 62,
          "note": "BAM/DAM State\\UserSettings observed window."
        },
        "srum": {
          "source": "srum",
          "status": "OK",
          "oldest_utc": "2026-11-28T00:00:00Z",
          "newest_utc": "2026-12-27T11:00:00Z",
          "total_count": 1,
          "note": "SRUDB.dat size=14680064 bytes."
        },
        "bits": {
          "source": "bits",
          "status": "EMPTY",
          "oldest_utc": "",
          "newest_utc": "",
          "total_count": 0,
          "note": "Zero events currently retained in channel."
        },
        "firewall": {
          "source": "firewall",
          "status": "DISABLED",
          "oldest_utc": "",
          "newest_utc": "",
          "total_count": 0,
          "note": "pfirewall.log not present (Windows Firewall file logging OFF)."
        }
      },
      "timeline": [
        {
          "timestamp_utc": "2026-12-27T11:30:00Z",
          "category": "execution_proof",
          "source": "security_4688",
          "proof_type": "RETENTION_GAP",
          "confidence": "High",
          "summary": "Retention gap on security_4688: NOT_AUDITED Process Creation auditing disabled."
        },
        {
          "timestamp_utc": "2026-11-20T09:10:00Z",
          "category": "suspicious_binary",
          "source": "prior_report",
          "proof_type": "PRESENCE_ONLY",
          "confidence": "Medium",
          "summary": "Prior report hash: Temp\\orphan_helper.dll sha256=bbbbbbbbbbbb"
        },
        {
          "timestamp_utc": "2026-11-19T08:05:12Z",
          "category": "extension_install",
          "source": "extension_deep_audit",
          "proof_type": "CAPABILITY_ONLY",
          "confidence": "Medium",
          "summary": "Extension Chrome loc=4 (active): Sample Unpacked Utility sinks=3"
        },
        {
          "timestamp_utc": "2026-11-18T14:22:10Z",
          "category": "av_detection",
          "source": "defender_mplog",
          "proof_type": "PRESENCE_ONLY",
          "confidence": "High",
          "summary": "Defender MPLog: Trojan:Win32/ExampleSample!MTB Quarantine Downloads\\sample_pkg\\launcher.exe"
        },
        {
          "timestamp_utc": "2026-11-18T14:21:12Z",
          "category": "execution_proof",
          "source": "powershell_4104",
          "proof_type": "EXECUTION_PROOF",
          "confidence": "High",
          "summary": "PowerShell 4104: Sample script block containing encoded launcher flag -Enc [REDACTED]"
        },
        {
          "timestamp_utc": "2026-11-18T14:21:03Z",
          "category": "execution_proof",
          "source": "bam",
          "proof_type": "EXECUTION_PROOF",
          "confidence": "High",
          "summary": "BAM exec: \\Device\\HarddiskVolume3\\Users\\[USER_01_a1b2]\\Downloads\\sample_pkg\\launcher.exe"
        },
        {
          "timestamp_utc": "2026-11-18T14:20:41Z",
          "category": "download_origin",
          "source": "zone_identifier",
          "proof_type": "PRESENCE_ONLY",
          "confidence": "High",
          "summary": "ZoneId=3: sample_pkg.zip from https://downloads.example.invalid"
        }
      ]
    }
  }
};

	/* Native Moroccan Darija (Arabic script) dictionary for standard prompt IDs (overrides ASCII-only .ps1 fallbacks) */
	const DARIJA_PROMPTS = {
		cloud_adspower: {
			title: "تشيكي الكونسول ديال AdsPower / Anti-Detect يدوياً",
			steps: [
				"من تليفون نقي، شوف Team Members وحيد أي واحد ما كتعرفوش.",
				"ألغي API keys اللي ما خدامش بيهم وشوف Active Devices / Sessions.",
				"تأكد من لائحة extensions اللي دايزة بـ sync.",
			],
		},
		cloud_meta_ads: {
			title: "تشيكي إعدادات Meta / Business Settings يدوياً",
			steps: [
				"دخل لـ Business Settings → People و Partners و System Users.",
				"راجع Admins ديال Ad Accounts و Pages و Instagram.",
				"فعّل 2FA وراجع آخر التنبيهات الأمنية.",
			],
		},
		cloud_dev_hosting: {
			title: "راجع تطبيقات وجلسات GitHub و Vercel والإيميل",
			steps: [
				"ألغي OAuth apps و tokens و sessions اللي ما كتعرفهمش.",
				"تشيكي forwarding rules فالإيميل ورقم/إيميل الاسترجاع.",
				"تأكد من SSH keys اللي مسجّلة فـ GitHub والـ hosting.",
			],
		},
		needs_admin_rerun: {
			title: "عاود شغّل RUN_CLEANROOM.bat كـ Administrator",
			steps: [
				"دير right-click على RUN_CLEANROOM.bat واختار Run as administrator.",
				"Security EVTX و Prefetch و BAM و Malwarebytes و profiles الآخرين كيحتاجو Admin.",
			],
		},
		mbam_needs_admin: {
			title: "عاود شغّل RUN_CLEANROOM.bat كـ Administrator على ود Malwarebytes",
			steps: [
				"دير right-click على RUN_CLEANROOM.bat واختار Run as administrator.",
				"كيقرا غير ملفات .json ديال metadata (عمره ما كيقرا .quar ولا .data).",
			],
		},
		unscanned_profiles: {
			title: "بعض حسابات Windows ما تقدّرش يتفحّصو",
			steps: [
				"عاود شغّل RUN_CLEANROOM.bat كـ Administrator باش يتفحّص كل C:\\Users\\*.",
				"راجع أي حسابات محلية ثانية فـ Windows Settings → Accounts.",
			],
		},
		wifi_online: {
			title: "فـ الفحوصات الجاية طفي Wi-Fi / فعّل Airplane Mode",
			steps: [
				"طفي الإنترنت قبل ما تخدم RUN_CLEANROOM.bat باش يبقى الفحص معزول 100%.",
				"رجّع الإنترنت غير من بعد ما تشوف cleanroom_report.json.",
			],
		},
	};

	const CARD_ORDER = [
		"defender_mbam",
		"profiles_adspower",
		"binaries_scripts",
		"browsers",
		"execution",
		"persistence",
		"evtx",
		"network",
	];

	const ICONS = {
		defender_mbam:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.5 4.5 5.6v5.8c0 4.9 3.2 9.1 7.5 10.3 4.3-1.2 7.5-5.4 7.5-10.3V5.6L12 2.5Z"/><path d="m9.2 12.2 2 2 3.8-4"/></svg>',
		profiles_adspower:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
		binaries_scripts:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="m9 15 2 2 4-4"/></svg>',
		browsers:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/></svg>',
		execution:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg>',
		persistence:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v6M12 16v6M4.9 4.9l4.2 4.2M14.9 14.9l4.2 4.2M2 12h6M16 12h6M4.9 19.1l4.2-4.2M14.9 9.1l4.2-4.2"/></svg>',
		evtx: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
		network:
			'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01M6 17.5h.01"/></svg>',
	};

	const CHECKLIST_STAGES = [
		{
			en: "Immediate",
			ar: "دابا حالاً",
			items: [
				{
					id: "c1",
					en: "Keep infected PC offline (Airplane Mode)",
					ar: "خلي البيسي مقطوع من الإنترنت (Airplane Mode)",
				},
				{
					id: "c2",
					en: "Change key passwords from a clean phone",
					ar: "بدّل كلمات السر المهمة من تليفون نقي",
				},
				{
					id: "c3",
					en: "Revoke unknown AdsPower / Meta / GitHub sessions",
					ar: "ألغي الجلسات الغريبة فـ AdsPower و Meta و GitHub",
				},
			],
		},
		{
			en: "Verify PC",
			ar: "تأكيد البيسي",
			items: [
				{
					id: "c4",
					en: "Remove Defender exclusions & hijacked .lnk flags",
					ar: "حيد استثناءات Defender وأعلام --load-extension",
				},
				{
					id: "c5",
					en: "Run Microsoft Defender Offline Scan",
					ar: "شغّل Microsoft Defender Offline Scan",
				},
				{
					id: "c6",
					en: "Review WMI, Scheduled Tasks XML & Run keys",
					ar: "راجع WMI و Scheduled Tasks و Run keys",
				},
			],
		},
		{
			en: "Harden",
			ar: "الحماية",
			items: [
				{
					id: "c7",
					en: "Re-enable Tamper Protection & Real-Time Shield",
					ar: "فعّل Tamper Protection و Real-Time Protection",
				},
				{
					id: "c8",
					en: "Enable hardware/app 2FA on all business accounts",
					ar: "فعّل 2FA فكاع الحسابات المهنية",
				},
				{
					id: "c9",
					en: "If stealer confirmed, clean-reinstall Windows",
					ar: "إلا تأكد stealer، عاود ثبّت Windows من الزيرو",
				},
			],
		},
	];

	const I18N = {
		en: {
			dir: "ltr",
			langBtn: "FR",
			pageTitle: "CleanRoom — Offline Windows Security Check",
			offlinePill: "100% Offline · Private",
			heroTitle: "Check your Windows PC safely — completely offline.",
			heroSub:
				"Deep evidence and cryptographic receipts. No passwords, no cookies, no uploads.",
			step1Title: "Get the offline scanner",
			step1Caption: "Read-only v3.4 package · 13 deep modules · 57 KB",
			btnDownloadZip: "Download Scanner (ZIP)",
			step1Line1: "Unzip the folder and close AdsPower/browsers if possible.",
			step1Line2: "Turn Wi-Fi or Airplane Mode on (disconnect internet).",
			step1Line3a: "Right-click",
			step1Line3b: "and choose Run as administrator.",
			accessNoteTitle: "What access & steps are needed?",
			accessNote1:
				"Run as Administrator: unlocks Security EVTX, Prefetch, BAM, Malwarebytes JSON metadata, and all Windows user profiles.",
			accessNote2:
				"Wi-Fi / Airplane Mode ON: keeps the scan completely air-gapped during collection.",
			accessNote3:
				"Close browsers / AdsPower: reduces file locks (or continue safely with read-only FileShare.ReadWrite).",
			accessNote4:
				"Cloud consoles stay manual: AdsPower team/API keys, Meta Business Settings, and GitHub/Vercel sessions are reviewed manually from a clean device.",
			viewSourceLink: "View source (.ps1 / .bat)",
			step2Title: "Inspect your report",
			step2Caption: "Opened locally via FileReader · 0 bytes uploaded",
			dropPrefix: "Drop",
			dropSuffix: "here or click to choose",
			dropHint: "Found inside Desktop\\CleanRoom_Bundle_* (supports v3 & v1)",
			btnSample: "Try Sample Report (v3.4)",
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
			actionCardTitle: "Action needed from you",
			checklistTitle: "Recovery checklist",
			checklistSub: "Saved privately on this device",
			btnResetChecklist: "Reset progress",
			footerNote: "CleanRoom · Open source (MIT) · Runs 100% in your browser",
			sourceModalTitle: "Scanner & cleaner source code",
			sourceModalSub: "Inspect every line before running it on Windows.",
			cleanerBadge:
				"OPT-IN CLEANER · PREVIEW & QUARANTINE FIRST · 100% OFFLINE",
			cleanerTitle: "Step 4 · Safe Auto-Cleanup Kit (Optional)",
			cleanerSub:
				"Separate v3.3 package (15 KB). The read-only scanner above stays 100% untouched.",
			cleanerBullet1:
				"Detects generic DLL-sideloading trap folders and matching setup archives in Documents, Downloads, and Desktop.",
			cleanerBullet2:
				"Flags plaintext API token scripts in Downloads and Desktop (shows secret type labels only — never logs values).",
			cleanerBullet3:
				"Removes or quarantines portable AnyDesk binaries in Downloads, Desktop, and TEMP (trace file clearing asks separately).",
			cleanerBullet4:
				"Cleans orphan %TEMP% DLLs, temporary .tmp.js scripts, and unsigned root binaries older than 1 hour.",
			cleanerBullet5:
				"Audits Chrome, Edge, and Brave Developer Mode & unpacked extensions read-only, plus optional Windows Defender scan.",
			cleanerNoteLine:
				"Always shows a Dry-Run preview before touching anything, defaults to Quarantine (.disabled suffix), and saves cleanup_receipt.txt with SHA-256 hashes on your Desktop.",
			cleanerWarnTitle: "Manual step still required:",
			cleanerWarnText:
				"Password changes, API token revocations, 2FA, and signing out of all active sessions must still be done from a clean phone or separate PC.",
			cleanerBtnDownload: "Download Safe Cleaner (ZIP)",
			cleanerViewSource: "Inspect cleaner source (.ps1 / .bat)",
			shaLabel: "SHA-256:",
			netClean: "0 network calls",
			netCheck: "matches found",
			sampleTag: "Sample v3 report",
			localTag: "Local file",
			verdicts: {
				clean: "Clean",
				review: "Needs Review",
				alert: "Action Required",
			},
			headlines: {
				clean: "No high-risk receipts found in this scan",
				review: "Review the flagged evidence and access items below",
				alert: "High-risk indicators found — review receipts carefully",
			},
			pills: {
				ok: "OK",
				warnOne: "1 flag",
				warnMany: "{n} flags",
				critOne: "1 alert",
				critMany: "{n} alerts",
			},
			categories: {
				defender_mbam: {
					title: "Defender & Malwarebytes",
					sub: "Threats, exclusions & MBAM JSON metadata",
				},
				profiles_adspower: {
					title: "Profiles & AdsPower",
					sub: "Multi-profile coverage & anti-detects",
				},
				binaries_scripts: {
					title: "Binaries & Temp Scripts",
					sub: "PE, entropy, Zone.Id & VirusTotal hashes",
				},
				browsers: {
					title: "Browsers & Extensions",
					sub: "Chrome/Edge/Brave/Opera/Firefox & .lnk",
				},
				execution: {
					title: "Execution Receipts",
					sub: "Prefetch, BAM, AppSwitched, RunMRU & LNK",
				},
				persistence: {
					title: "Persistence & Stealth",
					sub: "WMI, Tasks XML, PS-Profiles, COM & Hosts",
				},
				evtx: {
					title: "EVTX Timeline",
					sub: "True wakes, PS 4104, SCM 7045 & Security",
				},
				network: {
					title: "Remote Access & Network",
					sub: "RMM, Proxy, Firewall, DNS, SSH & Ports",
				},
			},
			drop: {
				activeTitle: "Direct private return link ready",
				activeText:
					"After you load your real cleanroom_report.json, click Send Report Directly to deliver it once to the reviewer's receiver. Nothing is sent automatically.",
				btnSend: "Send Report Directly",
				btnSending: "Sending…",
				btnSent: "Report Sent",
				sentTitle: "Report delivered (1-shot complete)",
				sentText:
					"Your sanitized report was received and this link is now closed.",
				sampleBlocked:
					"Direct send is disabled for the sample report. Load your own cleanroom_report.json first.",
				tooLarge:
					"Report exceeds the 5 MB direct-drop limit. Use Download Clean JSON instead.",
				errorTitle: "Could not send directly",
				errorText:
					"Receiver unreachable or expired. Use Copy WhatsApp Summary or Download Clean JSON.",
			},
			toasts: {
				copied: "Copied to clipboard",
				exported: "Sanitized JSON downloaded",
				invalidJson: "Not a valid CleanRoom JSON report",
				reset: "Checklist reset",
			},
		},
		fr: {
			dir: "ltr",
			langBtn: "AR",
			pageTitle: "CleanRoom — Vérification de sécurité Windows hors ligne",
			offlinePill: "100% Hors ligne · Privé",
			heroTitle: "Vérifiez votre PC Windows en toute sécurité — 100% hors ligne.",
			heroSub: "Preuves détaillées et reçus cryptographiques. Zéro mot de passe, zéro cookie, zéro upload.",
			step1Title: "Télécharger le scanner hors ligne",
			step1Caption: "Paquet lecture seule v3.4 · 13 modules · 57 KB",
			btnDownloadZip: "Télécharger le Scanner (ZIP)",
			step1Line1: "Décompressez le dossier et fermez AdsPower/les navigateurs si possible.",
			step1Line2: "Coupez le Wi-Fi ou activez le Mode Avion.",
			step1Line3a: "Faites un clic droit sur",
			step1Line3b: "et choisissez Exécuter en tant qu'administrateur.",
			accessNoteTitle: "Quels accès et étapes sont nécessaires ?",
			accessNote1: "Administrateur : débloque Security EVTX, Prefetch, BAM, Malwarebytes JSON et tous les profils Windows.",
			accessNote2: "Wi-Fi coupé / Mode Avion : garde la collecte 100% isolée.",
			accessNote3: "Fermer navigateurs / AdsPower : réduit les verrous (sinon lecture seule FileShare.ReadWrite).",
			accessNote4: "Consoles cloud manuelles : AdsPower, Meta Business Settings et GitHub/Vercel se vérifient sur un appareil sain.",
			viewSourceLink: "Voir le code source (.ps1 / .bat)",
			step2Title: "Inspecter votre rapport",
			step2Caption: "Ouvert localement via FileReader · 0 octet envoyé",
			dropPrefix: "Déposez",
			dropSuffix: "ici ou cliquez pour choisir",
			dropHint: "Dans Desktop\\CleanRoom_Bundle_* (supporte v3 et v1)",
			btnSample: "Essayer le rapport exemple (v3.4)",
			step2Foot: "Zéro pistage. Zéro requête externe.",
			trust1: "Fonctionne en Mode Avion",
			trust2: "Ne lit jamais mots de passe ni cookies",
			trust3: "N'exécute jamais les fichiers analysés",
			dropAnywhere: "Déposez cleanroom_report.json pour l'ouvrir localement",
			btnWhatsapp: "Copier le résumé WhatsApp",
			btnCopied: "Copié !",
			btnDownloadJson: "Télécharger JSON nettoyé",
			btnLoadAnother: "Charger un autre",
			privacyLabel: "Masquer lors de la copie ou du téléchargement :",
			chkHost: "Nom du PC",
			chkUser: "Utilisateur",
			chkIp: "IP locales",
			actionCardTitle: "Actions demandées",
			checklistTitle: "Liste de récupération",
			checklistSub: "Sauvegardée localement sur cet appareil",
			btnResetChecklist: "Réinitialiser",
			footerNote: "CleanRoom · Open source (MIT) · 100% dans votre navigateur",
			sourceModalTitle: "Code source du scanner et du nettoyeur",
			sourceModalSub: "Inspectez chaque ligne avant exécution sur Windows.",
			cleanerBadge: "NETTOYEUR OPTIONNEL · APERÇU & QUARANTAINE · 100% HORS LIGNE",
			cleanerTitle: "Étape 4 · Kit de nettoyage sûr (Optionnel)",
			cleanerSub: "Paquet séparé v3.3 (15 KB). Le scanner en lecture seule reste intact.",
			cleanerBullet1: "Détecte les dossiers pièges de DLL-sideloading et archives setup dans Documents, Downloads et Desktop.",
			cleanerBullet2: "Signale les scripts contenant des jetons API en clair (affiche uniquement le type, jamais la valeur).",
			cleanerBullet3: "Met en quarantaine ou supprime les binaires AnyDesk portables dans Downloads, Desktop et TEMP.",
			cleanerBullet4: "Nettoie les DLL orphelines dans %TEMP%, les scripts .tmp.js et exécutables non signés de plus d'1 heure.",
			cleanerBullet5: "Audite en lecture seule le mode développeur et extensions décompressées (Chrome, Edge, Brave).",
			cleanerNoteLine: "Affiche toujours un aperçu Dry-Run avant toute action, quarantaine (.disabled) par défaut, et reçu SHA-256.",
			cleanerWarnTitle: "Étape manuelle requise :",
			cleanerWarnText: "Rotation des mots de passe, révocation des clés API, 2FA et déconnexion des sessions depuis un appareil sain.",
			cleanerBtnDownload: "Télécharger le nettoyeur (ZIP)",
			cleanerViewSource: "Inspecter le code du nettoyeur (.ps1 / .bat)",
			shaLabel: "SHA-256:",
			netClean: "0 appel réseau",
			netCheck: "correspondances",
			sampleTag: "Rapport exemple v3.4",
			localTag: "Fichier local",
			verdicts: { clean: "Sain", review: "À vérifier", alert: "Action requise" },
			headlines: {
				clean: "Aucune preuve critique trouvée dans ce scan",
				review: "Vérifiez les indices et éléments d'accès ci-dessous",
				alert: "Indicateurs à haut risque détectés — vérifiez les preuves",
			},
			pills: { ok: "OK", warnOne: "1 alerte", warnMany: "{n} alertes", critOne: "1 critique", critMany: "{n} critiques" },
			categories: {
				defender_mbam: { title: "Defender & Malwarebytes", sub: "Menaces, exclusions & JSON MBAM" },
				profiles_adspower: { title: "Profils & AdsPower", sub: "Couverture multi-profil & anti-detect" },
				binaries_scripts: { title: "Binaires & Scripts Temp", sub: "PE, entropie, Zone.Id & VirusTotal" },
				browsers: { title: "Navigateurs & Extensions", sub: "Chrome/Edge/Brave/Opera/Firefox & .lnk" },
				execution: { title: "Reçus d'exécution", sub: "Prefetch, BAM, AppSwitched, RunMRU & LNK" },
				persistence: { title: "Persistance & Furtivité", sub: "WMI, Tasks XML, PS-Profiles, COM & Hosts" },
				evtx: { title: "Chronologie EVTX", sub: "Réveils réels, PS 4104, SCM 7045 & Security" },
				network: { title: "Accès distant & Réseau", sub: "RMM, Proxy, Firewall, DNS, SSH & Ports" },
			},
			drop: {
				activeTitle: "Lien de retour privé prêt",
				activeText: "Après avoir chargé votre vrai cleanroom_report.json, cliquez sur Envoyer le rapport directement.",
				btnSend: "Envoyer le rapport directement",
				btnSending: "Envoi…",
				btnSent: "Rapport envoyé",
				sentTitle: "Rapport livré (lien fermé)",
				sentText: "Votre rapport nettoyé a été reçu et ce lien est désormais fermé.",
				sampleBlocked: "L'envoi direct est désactivé pour le rapport exemple.",
				tooLarge: "Le rapport dépasse 5 Mo. Utilisez Télécharger JSON nettoyé.",
				errorTitle: "Envoi direct impossible",
				errorText: "Récepteur inaccessible ou expiré. Utilisez WhatsApp ou Télécharger JSON.",
			},
			toasts: {
				copied: "Copié dans le presse-papiers",
				exported: "JSON nettoyé téléchargé",
				invalidJson: "Ce fichier n'est pas un rapport CleanRoom valide",
				reset: "Liste réinitialisée",
			},
		},
		ar: {
			dir: "rtl",
			langBtn: "EN",
			pageTitle: "CleanRoom — فحص Windows بأمان وبدون إنترنت",
			offlinePill: "100% أوفلاين · خاص",
			heroTitle: "فحص البيسي Windows ديالك بأمان — أوفلاين كامل.",
			heroSub:
				"أدلة وإيصالات تشفيرية دقيقة. بلا باسووردات، بلا كوكيز، وبلا رفع ملفات.",
			step1Title: "تيليشارجي الفاحص أوفلاين",
			step1Caption: "حزمة v3.4 للقراءة فقط · 13 وحدة · 57 KB",
			btnDownloadZip: "تحميل الفاحص (ZIP)",
			step1Line1: "فكّ الضغط وسدّ AdsPower والمتصفحات إلا قدرتي.",
			step1Line2: "طفي Wi-Fi ولا فعّل Airplane Mode (اقطع الإنترنت).",
			step1Line3a: "دير right-click على",
			step1Line3b: "واختار Run as administrator.",
			accessNoteTitle: "شنو الـ Access والخطوات اللي خاصك؟",
			accessNote1:
				"Run as Administrator: كيحل Security EVTX و Prefetch و BAM وملفات Malwarebytes .json وجميع حسابات Windows.",
			accessNote2:
				"Wi-Fi طافي / Airplane Mode: كيخلي الفحص معزول 100% بلا إنترنت.",
			accessNote3:
				"سدّ المتصفحات و AdsPower: كينقص أقفال الملفات (وإلا بقاو محلولين كيكمل بأمان بـ FileShare.ReadWrite).",
			accessNote4:
				"لوحات Cloud كتتشيكى يدوياً: فريق AdsPower و API keys و Meta Business Settings و GitHub/Vercel من تليفون نقي.",
			viewSourceLink: "شوف الكود (.ps1 / .bat)",
			step2Title: "حلّل التقرير ديالك",
			step2Caption: "كيتحل محلياً فالمتصفح · 0 بايت مرفوع",
			dropPrefix: "حطّ",
			dropSuffix: "هنا ولا كليكي تختارو",
			dropHint: "تلقاه وسط Desktop\\CleanRoom_Bundle_* (كيدعم v3 و v1)",
			btnSample: "جرّب تقرير تجريبي (v3.4)",
			step2Foot: "صفر تتبع. صفر اتصالات خارجية.",
			trust1: "كيخدم فـ Airplane Mode",
			trust2: "عمره ما كيقرا باسووردات ولا كوكيز",
			trust3: "عمره ما كيشغّل الملفات المفحوصة",
			dropAnywhere: "حطّ cleanroom_report.json باش يتحل محلياً",
			btnWhatsapp: "نسخ ملخص واتساب",
			btnCopied: "تنسخ!",
			btnDownloadJson: "تحميل JSON منقّى",
			btnLoadAnother: "ملف آخر",
			privacyLabel: "خبّي عند النسخ أو التحميل:",
			chkHost: "اسم الجهاز",
			chkUser: "اسم المستخدم",
			chkIp: "IPs المحلية",
			actionCardTitle: "خطوات مطلوبة منك",
			checklistTitle: "قائمة الاسترجاع",
			checklistSub: "محفوظة محلياً غير فهاد الجهاز",
			btnResetChecklist: "مسح التقدم",
			footerNote: "CleanRoom · مفتوح المصدر (MIT) · كيخدم 100% فالمتصفح",
			sourceModalTitle: "كود الفاحص والمنظّف",
			sourceModalSub: "راجع كل سطر قبل ما تشغّلو على Windows.",
			cleanerBadge: "منظّف اختياري · معاينة وحجر قبل أي حذف · 100% أوفلاين",
			cleanerTitle: "الخطوة 4 · حزمة التنظيف الآمن (اختيارية)",
			cleanerSub:
				"حزمة v3.3 منفصلة (15 KB). الفاحص اللي الفوق كيبقى 100% للقراءة فقط وما كيتبدّل فيه والو.",
			cleanerBullet1:
				"كيكتاشف مجلدات فخاخ DLL-sideloading وأرشيفات setup المطابقة فـ Documents و Downloads و Desktop بطريقة عامة.",
			cleanerBullet2:
				"كيحدّد سكريبتات اللي فيها مفاتيح API مكتوبة بوضوح فـ Downloads و Desktop (كيبان غير النوع — عمره ما كيطبَع القيمة).",
			cleanerBullet3:
				"كيحجر ولا كيمسح نسخ AnyDesk المحمولة فـ Downloads و Desktop و TEMP (ومسح trace كيسوّل عليه بوحدو).",
			cleanerBullet4:
				"كينظّف ملفات DLL اليتيمة فـ %TEMP% وسكريبتات .tmp.js والملفات التنفيذية بلا توقيع اللي فاتت ساعة.",
			cleanerBullet5:
				"كيفحّص وضع المطوّر والإضافات المفكوكة فـ Chrome و Edge و Brave للقراءة فقط، مع خيار فحص Windows Defender.",
			cleanerNoteLine:
				"ديما كيورّيك معاينة كاملة (Dry-Run) قبل ما يقيس حتى ملف، وكيبدا بخيار الحجر (.disabled) مع وصل cleanup_receipt.txt فيها SHA-256 فوق Desktop.",
			cleanerWarnTitle: "خطوة يدوية ضرورية:",
			cleanerWarnText:
				"تبديل الباسووردات وإلغاء API tokens وتفعيل 2FA والخروج من جميع الأجهزة خاصو يتدار ديما من تليفون ولا بيسي نقي.",
			cleanerBtnDownload: "تحميل المنظّف الآمن (ZIP)",
			cleanerViewSource: "شوف كود المنظّف (.ps1 / .bat)",
			shaLabel: "SHA-256:",
			netClean: "0 اتصالات شبكة",
			netCheck: "نتائج للمراجعة",
			sampleTag: "تقرير تجريبي v3",
			localTag: "ملف محلي",
			verdicts: { clean: "سليم", review: "خاصو مراجعة", alert: "إجراء مطلوب" },
			headlines: {
				clean: "ما بان حتى مؤشر خطير فهاد الفحص",
				review: "راجع الأدلة وعناصر الصلاحية لتحت",
				alert: "تلقاو مؤشرات خطيرة — راجع الإيصالات مزيان",
			},
			pills: {
				ok: "سليم",
				warnOne: "تنبيه واحد",
				warnMany: "{n} تنبيهات",
				critOne: "خطر واحد",
				critMany: "{n} أخطار",
			},
			categories: {
				defender_mbam: {
					title: "Defender و Malwarebytes",
					sub: "التهديدات والاستثناءات وملفات JSON",
				},
				profiles_adspower: {
					title: "الحسابات و AdsPower",
					sub: "تغطية Windows Profiles و Anti-Detect",
				},
				binaries_scripts: {
					title: "الملفات والسكريبتات",
					sub: "PE و Entropy و Zone.Id و VirusTotal",
				},
				browsers: {
					title: "المتصفحات والإضافات",
					sub: "Chrome/Edge/Brave/Opera/Firefox و .lnk",
				},
				execution: {
					title: "إيصالات التشغيل",
					sub: "Prefetch و BAM و RunMRU و LNK",
				},
				persistence: {
					title: "الاستمرارية والتخفي",
					sub: "WMI و Tasks XML و COM و Hosts",
				},
				evtx: {
					title: "سجل أحداث EVTX",
					sub: "استيقاظ حقيقي و PS 4104 و SCM 7045",
				},
				network: {
					title: "الوصول عن بُعد والشبكة",
					sub: "RMM و Proxy و Firewall و DNS و SSH",
				},
			},
			drop: {
				activeTitle: "رابط إرسال خاص (مرة واحدة) واجد",
				activeText:
					"من بعد ما تحط cleanroom_report.json الحقيقي ديالك، كليكي إرسال التقرير مباشرة. ما كيتصيفط والو أوتوماتيكياً.",
				btnSend: "إرسال التقرير مباشرة",
				btnSending: "كيتصيفط…",
				btnSent: "تصيفط التقرير",
				sentTitle: "وصل التقرير بنجاح (رابط مسدود)",
				sentText: "وصل التقرير المنقّى وهاد الرابط تسدّ نهائياً.",
				sampleBlocked:
					"الإرسال المباشر معطّل للتقرير التجريبي. حط التقرير الحقيقي ديالك الأول.",
				tooLarge: "حجم التقرير فات 5 MB. استعمل تحميل JSON منقّى.",
				errorTitle: "تعذّر الإرسال المباشر",
				errorText:
					"الرابط سالا ولا ما واصلش. استعمل نسخ ملخص واتساب أو تحميل JSON.",
			},
			toasts: {
				copied: "تنسخ بنجاح",
				exported: "تحمّل JSON منقّى",
				invalidJson: "هاد الملف ماشي تقرير CleanRoom صالح",
				reset: "تم مسح التقدم",
			},
		},
	};

	/* Helpers */
	function safeGet(k) {
		try {
			return window.localStorage.getItem(k);
		} catch (e) {
			return null;
		}
	}
	function safeSet(k, v) {
		try {
			window.localStorage.setItem(k, v);
		} catch (e) {}
	}
	function esc(v) {
		return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
			return c === "&"
				? "&amp;"
				: c === "<"
					? "&lt;"
					: c === ">"
						? "&gt;"
						: c === '"'
							? "&quot;"
							: "&#39;";
		});
	}
	function showToast(msg) {
		const el = document.getElementById("toast");
		if (!el) return;
		el.textContent = msg;
		el.classList.add("show");
		clearTimeout(showToast._t);
		showToast._t = setTimeout(function () {
			el.classList.remove("show");
		}, 2200);
	}
	function copyText(text, onDone) {
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(
				function () {
					if (onDone) onDone();
				},
				function () {
					fallbackCopy(text);
					if (onDone) onDone();
				},
			);
		} else {
			fallbackCopy(text);
			if (onDone) onDone();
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
	function formatBytes(n) {
		const num = Number(n || 0);
		if (num >= 1024 * 1024) return (num / (1024 * 1024)).toFixed(2) + " MB";
		if (num >= 1024) return (num / 1024).toFixed(1) + " KB";
		return num + " B";
	}
	function normalizeLevel(st) {
		const s = String(st || "").toLowerCase();
		if (s === "alert" || s === "action_required" || s === "high")
			return "alert";
		if (s === "review" || s === "medium" || s === "warn" || s === "needs_admin")
			return "review";
		return "clean";
	}
	function isLocalIp(ip) {
		return /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|::1|fe80:)/i.test(
			String(ip || ""),
		);
	}
	function redactSecrets(s) {
		let out = String(s == null ? "" : s);
		out = out.replace(
			/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
			"[JWT]",
		);
		out = out.replace(
			/\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|EAAB[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]+|bot\d+:[A-Za-z0-9_-]{20,})\b/g,
			"[API_KEY]",
		);
		out = out.replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, "[EMAIL]");
		return out;
	}
	function buildRedactedReport(report) {
		const stripHost = document.getElementById("chk-strip-host").checked;
		const stripUser = document.getElementById("chk-strip-user").checked;
		const stripIp = document.getElementById("chk-strip-ip").checked;
		const sys = (report.modules && report.modules.system_info) || {};
		const rawHost =
			stripHost && sys.hostname && sys.hostname !== "REDACTED"
				? sys.hostname
				: "";
		const rawUser =
			stripUser &&
			sys.username &&
			sys.username !== "REDACTED" &&
			!/^\[USER_/.test(sys.username)
				? sys.username
				: "";

		function walk(val, key) {
			if (val == null) return val;
			if (typeof val === "string") {
				if (key === "sha256" || key === "sha1" || key === "md5" || key === "hash" || key === "thumbprint")
					return val;
				let s = redactSecrets(val);
				if (
					stripIp &&
					/^(local_addr|remote_addr|ip)$/.test(key) &&
					isLocalIp(s)
				)
					s = "[LOCAL_IP]";
				if (rawHost && s.includes(rawHost))
					s = s.split(rawHost).join("PC-REDACTED");
				if (rawUser && s.includes(rawUser))
					s = s.split(rawUser).join("[USER_REDACTED]");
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

	/* Safe VirusTotal hash lookup link (hash only, NEVER uploads!) */
	function vtLinkHtml(sha) {
		if (!SHA256_RE.test(String(sha || ""))) return "";
		const clean = String(sha).toLowerCase();
		return (
			'<div class="hash-line">' +
			'<code class="hash-code">' +
			esc(clean) +
			"</code>" +
			'<a class="vt-link" href="https://www.virustotal.com/gui/file/' +
			esc(clean) +
			'" target="_blank" rel="noopener noreferrer">' +
			"VirusTotal ↗</a></div>"
		);
	}

	/* Normalize both cleanroom.v3 and legacy cleanroom.v1 seamlessly */
	function normalizeReport(raw) {
		const schema = String((raw && raw.schema_version) || "cleanroom.v1");
		const isV3 =
			schema.indexOf("v3") !== -1 ||
			Boolean(raw.collector_manifest || raw.access_audit);
		const mods = (raw && raw.modules) || {};
		if (isV3) {
			return {
				raw: raw,
				schema: schema,
				isV3: true,
				sys: mods.system_info || {},
				profiles: mods.profile_coverage || {},
				adspower: mods.adspower_forensics || {},
				browsers: mods.browser_supply_chain || {},
				binaries: mods.binary_static_triage || {},
				scripts: mods.script_static_iocs || {},
				execution: mods.execution_artifacts || {},
				defender: mods.defender_audit || {},
				mbam: mods.mbam_logs || {},
				persistence: mods.stealth_persistence || {},
				evtx: mods.evtx_timeline || {},
				network: mods.rmm_and_network || {},
				attribution: mods.root_cause_attribution || null,
			};
		}
		// Legacy cleanroom.v1 compatibility adapter
		const v1Drops =
			(mods.suspicious_drops && mods.suspicious_drops.items) || [];
		const v1Ext =
			(mods.browser_extensions && mods.browser_extensions.items) || [];
		const v1Pers = mods.persistence || {};
		const v1Pwr = mods.power_timeline || {};
		const v1Net = mods.network_snapshot || {};
		return {
			raw: raw,
			schema: schema,
			isV3: false,
			sys: mods.system_info || {},
			profiles: { scanned_profiles: [], expected_sids: [], drop_hits: [] },
			adspower: {
				installed: false,
				binaries: [],
				extensions: [],
				rpa_items: [],
				sanitized_logs: [],
				peer_anti_detects: [],
				local_api_50325: { listening: false },
			},
			browsers: {
				status: (mods.browser_extensions || {}).status || "clean",
				total_count: v1Ext.length,
				high_risk_count: (mods.browser_extensions || {}).high_risk_count || 0,
				dev_mode_profiles: [],
				hijacked_links: [],
				items: v1Ext,
			},
			binaries: {
				status: (mods.suspicious_drops || {}).status || "clean",
				checked_count: v1Drops.length,
				high_risk_cnt: (mods.suspicious_drops || {}).high_risk_cnt || 0,
				items: v1Drops,
			},
			scripts: { checked_count: 0, high_risk_cnt: 0, items: [] },
			execution: {
				status: "clean",
				prefetch_status: "N/A",
				bam_status: "N/A",
				prefetch: [],
				bam: [],
				app_switched: [],
				run_mru: [],
				recent_lnk: [],
				zone_identifier: [],
			},
			defender: mods.defender_audit || {},
			mbam: { installed: false, access: "N/A", count: 0, items: [] },
			persistence: {
				status: v1Pers.status || "clean",
				suspicious_count: v1Pers.suspicious_count || 0,
				run_keys: v1Pers.run_keys || [],
				startup_items: v1Pers.startup_items || [],
				non_ms_services: v1Pers.services || [],
				scheduled_tasks: v1Pers.scheduled_tasks || [],
				wmi_subs: [],
				ps_profiles: [],
				winlogon: {},
				ifeo: [],
				app_init: {},
				hkcu_com_hijacks: [],
				bits_jobs: [],
				hosts_overrides: v1Pers.hosts_overrides || [],
			},
			evtx: {
				status: v1Pwr.status || "clean",
				security_status: "n/a",
				total_events: (v1Pwr.events || []).length,
				true_wakes: v1Pwr.off_hours_wakes || 0,
				off_hours_wakes: v1Pwr.off_hours_wakes || 0,
				events: (v1Pwr.events || []).map(function (e) {
					return {
						utc_timestamp: e.timestamp || e.utc_timestamp || "",
						channel: "Power (v1)",
						event_id: e.event_id || 1,
						summary: e.summary || e.message || "",
						is_off_hours: Boolean(e.off_hours),
					};
				}),
			},
			network: {
				status: v1Net.status || "clean",
				suspicious_count: v1Net.suspicious_count || 0,
				rmm_tools: [],
				anydesk_incoming_count: 0,
				anydesk_portable: [],
				anydesk_traces: [],
				wininet_proxies: [],
				firewall_rules: [],
				dns_cache: [],
				flagged_dns_cnt: 0,
				ssh_auth_keys: [],
				rdp_enabled: false,
				smb_shares: [],
				listening_ports: v1Net.listening || [],
				outbound_conns: v1Net.outbound || [],
			},
			attribution: null,
		};
	}

	/* Opt-In 1-Shot Direct Drop */
	function parseOptInDropParams() {
		const rawHash = window.location.hash ? window.location.hash.slice(1) : "";
		const rawSearch = window.location.search
			? window.location.search.slice(1)
			: "";
		const hp = new URLSearchParams(rawHash);
		const sp = new URLSearchParams(rawSearch);
		const hasDrop = hp.has("drop") || sp.has("drop");
		const hasToken = hp.has("t") || sp.has("t");
		const params = hp.has("drop") ? hp : sp;
		if (hasDrop || hasToken) {
			try {
				if (window.history && window.history.replaceState)
					window.history.replaceState(null, "", window.location.pathname);
			} catch (e) {}
		}
		if (!hasDrop || !hasToken) return;
		const ep = String(params.get("drop") || "").trim();
		const tok = String(params.get("t") || "").trim();
		if (!DROP_TOKEN_RE.test(tok)) return;
		let ok = DROP_PROD_RE.test(ep);
		if (!ok) {
			const m = ep.match(DROP_LOCAL_RE);
			if (m && Number(m[1]) >= 1 && Number(m[1]) <= 65535) ok = true;
		}
		if (!ok) return;
		dropEndpoint = ep;
		dropToken = tok;
		dropActive = true;
		dropStatus = "active";
		dropClosed = false;
	}

	function renderDropUi() {
		const d = I18N[lang].drop;
		const banner = document.getElementById("drop-banner");
		const sendBtn = document.getElementById("btn-send-direct");
		const sendLbl = document.getElementById("btn-send-direct-label");
		const sampleNote = document.getElementById("drop-sample-note");
		if (!banner) return;
		if (!dropActive && dropStatus === "idle") {
			banner.hidden = true;
			if (sendBtn) sendBtn.hidden = true;
			if (sampleNote) sampleNote.hidden = true;
			return;
		}
		banner.hidden = false;
		banner.setAttribute(
			"data-state",
			dropStatus === "sent"
				? "sent"
				: dropStatus === "error" || dropStatus === "too_large"
					? "error"
					: "active",
		);
		document.getElementById("drop-icon-active").hidden =
			dropStatus === "sent" ||
			dropStatus === "error" ||
			dropStatus === "too_large";
		document.getElementById("drop-icon-sent").hidden = dropStatus !== "sent";
		document.getElementById("drop-icon-error").hidden = !(
			dropStatus === "error" || dropStatus === "too_large"
		);

		const titleEl = document.getElementById("drop-banner-title");
		const textEl = document.getElementById("drop-banner-text");
		const metaEl = document.getElementById("drop-banner-meta");
		if (dropStatus === "sent") {
			titleEl.textContent = d.sentTitle;
			textEl.textContent = d.sentText;
			metaEl.hidden = !dropSentSha;
			metaEl.textContent = dropSentSha
				? formatBytes(dropSentBytes) +
					" · SHA-256 " +
					dropSentSha.slice(0, 16) +
					"…"
				: "";
		} else if (dropStatus === "error") {
			titleEl.textContent = d.errorTitle;
			textEl.textContent = d.errorText;
			metaEl.hidden = true;
		} else if (dropStatus === "too_large") {
			titleEl.textContent = d.errorTitle;
			textEl.textContent = d.tooLarge;
			metaEl.hidden = true;
		} else {
			titleEl.textContent = d.activeTitle;
			textEl.textContent = d.activeText;
			metaEl.hidden = true;
		}

		if (sendBtn && currentReport) {
			sendBtn.hidden = !dropActive;
			const isSample = currentSourceKind === "sample";
			sendBtn.disabled = isSample || dropStatus === "sending" || dropClosed;
			sendLbl.textContent =
				dropStatus === "sending"
					? d.btnSending
					: dropStatus === "sent"
						? d.btnSent
						: d.btnSend;
			sampleNote.hidden = !isSample || !dropActive;
			sampleNote.textContent = isSample ? d.sampleBlocked : "";
		}
	}

	async function sendReportDirectly() {
		if (
			!dropActive ||
			!currentReport ||
			currentSourceKind === "sample" ||
			dropClosed
		)
			return;
		const cleanObj = buildRedactedReport(currentReport);
		const payload = JSON.stringify(cleanObj);
		const bytes = new TextEncoder().encode(payload);
		if (bytes.byteLength > DROP_MAX_BYTES) {
			dropStatus = "too_large";
			renderDropUi();
			return;
		}
		dropStatus = "sending";
		renderDropUi();
		try {
			const res = await fetch(dropEndpoint + "/upload", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					"X-CleanRoom-Token": dropToken,
				},
				body: payload,
			});
			if (!res.ok) throw new Error("HTTP " + res.status);
			const data = await res.json().catch(function () {
				return {};
			});
			dropSentBytes = bytes.byteLength;
			dropSentSha = String(data.sha256 || "");
			dropStatus = "sent";
			dropClosed = true;
			renderDropUi();
			showToast(I18N[lang].drop.btnSent);
		} catch (e) {
			dropStatus = "error";
			renderDropUi();
		}
	}

	/* Category Metrics for 8 Clean Cards */
	function getCategoryMetrics(nr, key) {
		const isAr = lang === "ar";
		if (key === "defender_mbam") {
			const th =
				(nr.defender.threats || []).length ||
				Number(nr.defender.threat_count || 0);
			const ex = Number(nr.defender.exclusion_count || 0);
			const mb = (nr.mbam.items || []).filter(function (i) {
				return i.threats_cnt > 0 || i.category !== "ScanResults";
			}).length;
			const lvl =
				th > 0 || mb > 0
					? "alert"
					: ex > 0 || nr.mbam.access === "NEEDS_ADMIN"
						? "review"
						: "clean";
			const cnt = th + mb + ex;
			const sum =
				th > 0 || mb > 0
					? isAr
						? th + " تهديد Defender · " + mb + " MBAM"
						: th + " Defender threat(s) · " + mb + " MBAM"
					: ex > 0
						? isAr
							? ex + " استثناءات فـ Defender"
							: ex + " Defender exclusion(s)"
						: nr.mbam.access === "NEEDS_ADMIN"
							? isAr
								? "MBAM خاصو Admin"
								: "MBAM needs Admin"
							: isAr
								? "سليم"
								: "No threats or exclusions";
			return { level: lvl, pill: formatPill(lvl, cnt), summary: sum };
		}
		if (key === "profiles_adspower") {
			const sp = (nr.profiles.scanned_profiles || []).length;
			const exp = (nr.profiles.expected_sids || []).length;
			const api = Boolean(
				nr.adspower.local_api_50325 && nr.adspower.local_api_50325.listening,
			);
			const extCnt = (nr.adspower.extensions || []).length;
			const unsc = (nr.profiles.unscanned_sids || []).length;
			const lvl = unsc > 0 || api || extCnt > 0 ? "review" : "clean";
			const cnt = unsc + (api ? 1 : 0);
			const sum = nr.isV3
				? isAr
					? sp +
						"/" +
						(exp || sp) +
						" حساب · AdsPower: " +
						(nr.adspower.installed ? "موجود" : "لا")
					: sp +
						"/" +
						(exp || sp) +
						" profiles · AdsPower: " +
						(nr.adspower.installed
							? api
								? "API :50325 open"
								: "installed"
							: "not found")
				: isAr
					? "متاح فـ cleanroom.v3"
					: "Full profile scan in v3";
			return { level: lvl, pill: formatPill(lvl, cnt), summary: sum };
		}
		if (key === "binaries_scripts") {
			const bHigh = Number(nr.binaries.high_risk_cnt || 0);
			const sHigh = Number(nr.scripts.high_risk_cnt || 0);
			const bTot = (nr.binaries.items || []).length;
			const sTot = (nr.scripts.items || []).length;
			const cnt = bHigh + sHigh;
			const lvl =
				cnt > 0
					? "alert"
					: (nr.binaries.unsigned_count || 0) > 0
						? "review"
						: "clean";
			const sum = isAr
				? bTot + " ثنائي · " + sTot + " سكريبت (" + cnt + " خطير)"
				: bTot + " binaries · " + sTot + " scripts (" + cnt + " high-risk)";
			return { level: lvl, pill: formatPill(lvl, cnt), summary: sum };
		}
		if (key === "browsers") {
			const tot = Number(
				nr.browsers.total_count || (nr.browsers.items || []).length,
			);
			const hi = Number(nr.browsers.high_risk_count || 0);
			const lnk = (nr.browsers.hijacked_links || []).length;
			const dev = (nr.browsers.dev_mode_profiles || []).length;
			const lvl = hi > 0 || lnk > 0 ? "alert" : dev > 0 ? "review" : "clean";
			const cnt = hi + lnk;
			const sum = isAr
				? tot + " إضافة · " + lnk + " اختصار معدّل"
				: tot + " extensions · " + lnk + " hijacked .lnk";
			return { level: lvl, pill: formatPill(lvl, cnt), summary: sum };
		}
		if (key === "execution") {
			const pf = (nr.execution.prefetch || []).length;
			const bam = (nr.execution.bam || []).length;
			const lnk = (nr.execution.recent_lnk || []).length;
			const needsAdmin =
				nr.execution.prefetch_status === "NEEDS_ADMIN" ||
				nr.execution.bam_status === "NEEDS_ADMIN";
			const lvl = needsAdmin ? "review" : "clean";
			const sum = nr.isV3
				? isAr
					? "Prefetch: " + pf + " · BAM: " + bam + " · LNK: " + lnk
					: "PF: " + pf + " · BAM: " + bam + " · LNK: " + lnk
				: isAr
					? "متاح فـ cleanroom.v3"
					: "BAM/Prefetch available in v3";
			return {
				level: lvl,
				pill: needsAdmin
					? isAr
						? "خاصو Admin"
						: "Needs Admin"
					: formatPill(lvl, 0),
				summary: sum,
			};
		}
		if (key === "persistence") {
			const susp = Number(nr.persistence.suspicious_count || 0);
			const hosts = (nr.persistence.hosts_overrides || []).length;
			const wmi = (nr.persistence.wmi_subs || []).length;
			const lvl = susp > 0 || hosts > 0 ? "alert" : "clean";
			const cnt = susp + hosts;
			const sum = isAr
				? susp + " مشبوه · WMI: " + wmi + " · Hosts: " + hosts
				: susp + " flagged · WMI: " + wmi + " · Hosts: " + hosts;
			return { level: lvl, pill: formatPill(lvl, cnt), summary: sum };
		}
		if (key === "evtx") {
			const tot = Number(nr.evtx.total_events || (nr.evtx.events || []).length);
			const wakes = Number(nr.evtx.true_wakes || 0);
			const off = Number(nr.evtx.off_hours_wakes || 0);
			const ps4104 = (nr.evtx.events || []).filter(function (e) {
				return Number(e.event_id) === 4104;
			}).length;
			const lvl =
				ps4104 > 0 || off >= 3 || nr.evtx.security_status === "needs_admin"
					? "review"
					: "clean";
			const sum = isAr
				? tot + " حدث · استيقاظ حقيقي: " + wakes + " (ليلي: " + off + ")"
				: tot + " events · True wakes: " + wakes + " (off-hrs: " + off + ")";
			return {
				level: lvl,
				pill:
					nr.evtx.security_status === "needs_admin"
						? isAr
							? "Security خاصو Admin"
							: "Needs Admin"
						: formatPill(lvl, ps4104),
				summary: sum,
			};
		}
		// network
		const rmm = (nr.network.rmm_tools || []).length;
		const dnsF = Number(nr.network.flagged_dns_cnt || 0);
		const prx = (nr.network.wininet_proxies || []).length;
		const ssh = (nr.network.ssh_auth_keys || []).length;
		const cnt = rmm + dnsF + prx + ssh + (nr.network.rdp_enabled ? 1 : 0);
		const lvl = cnt > 0 ? "review" : "clean";
		const sum = isAr
			? "RMM: " + rmm + " · DNS: " + dnsF + " · SSH: " + ssh
			: "RMM: " + rmm + " · DNS flags: " + dnsF + " · SSH: " + ssh;
		return { level: lvl, pill: formatPill(lvl, cnt), summary: sum };
	}

	function formatPill(level, count) {
		const p = I18N[lang].pills;
		if (level === "clean") return p.ok;
		if (level === "alert")
			return count === 1
				? p.critOne
				: count > 1
					? p.critMany.replace("{n}", String(count))
					: I18N[lang].verdicts.alert;
		return count === 1
			? p.warnOne
			: count > 1
				? p.warnMany.replace("{n}", String(count))
				: I18N[lang].verdicts.review;
	}

	/* Render Access & Coverage Strip */
	function renderCoverageStrip(nr) {
		const strip = document.getElementById("coverage-strip");
		const titleEl = document.getElementById("coverage-title");
		const profEl = document.getElementById("coverage-profiles");
		const pillsEl = document.getElementById("coverage-pills");
		if (!strip) return;
		if (!nr.isV3) {
			strip.hidden = false;
			titleEl.textContent =
				lang === "ar"
					? "وضع التوافق cleanroom.v1"
					: "Legacy compatibility · cleanroom.v1";
			profEl.textContent =
				lang === "ar"
					? "عاود الفحص بـ Scanner v3 باش تشوف 12 وحدة كاملة."
					: "Re-scan with Scanner v3 to unlock all 12 deep evidence modules.";
			pillsEl.innerHTML =
				'<span class="cov-pill" data-tone="warn">v1 compat</span>';
			return;
		}
		const audit = Array.isArray(nr.raw.access_audit) ? nr.raw.access_audit : [];
		const mods =
			(nr.raw.collector_manifest && nr.raw.collector_manifest.modules) || {};
		const modKeys = Object.keys(mods);
		const totalMods = modKeys.length || 12;
		const grantedMods = modKeys.filter(function (k) {
			return mods[k].status === "GRANTED";
		}).length;
		const counts = {
			GRANTED: 0,
			NEEDS_ADMIN: 0,
			FILE_LOCKED: 0,
			SKIPPED_BY_USER: 0,
			TIMEOUT_SKIPPED: 0,
			MANUAL_CLOUD_REQUIRED: 0,
			PARTIAL: 0,
		};
		audit.forEach(function (a) {
			if (counts[a.status] != null) counts[a.status]++;
		});

		const sp = (nr.profiles.scanned_profiles || []).length;
		const exp = (nr.profiles.expected_sids || []).length || sp;
		titleEl.textContent =
			lang === "ar"
				? grantedMods + "/" + totalMods + " وحدات فحص عميق مكتملة"
				: grantedMods + "/" + totalMods + " Deep Modules Complete";
		profEl.textContent =
			lang === "ar"
				? sp + "/" + exp + " حسابات Windows تم فحصها"
				: sp + "/" + exp + " Windows Profiles Scanned";

		const pills = [];
		if (counts.GRANTED > 0)
			pills.push(
				'<span class="cov-pill" data-tone="ok">' +
					esc((lang === "ar" ? "مسموح: " : "Granted: ") + counts.GRANTED) +
					"</span>",
			);
		if (counts.NEEDS_ADMIN > 0)
			pills.push(
				'<span class="cov-pill" data-tone="alert">' +
					esc(
						(lang === "ar" ? "خاصو Admin: " : "Needs Admin: ") +
							counts.NEEDS_ADMIN,
					) +
					"</span>",
			);
		if (counts.FILE_LOCKED > 0)
			pills.push(
				'<span class="cov-pill" data-tone="warn">' +
					esc(
						(lang === "ar" ? "ملف مقفول: " : "Locked: ") + counts.FILE_LOCKED,
					) +
					"</span>",
			);
		if (counts.PARTIAL > 0)
			pills.push(
				'<span class="cov-pill" data-tone="warn">' +
					esc((lang === "ar" ? "جزئي: " : "Partial: ") + counts.PARTIAL) +
					"</span>",
			);
		if (counts.TIMEOUT_SKIPPED > 0)
			pills.push(
				'<span class="cov-pill" data-tone="alert">' +
					esc(
						(lang === "ar" ? "تجاوز الوقت: " : "Timeout Skipped: ") +
							counts.TIMEOUT_SKIPPED,
					) +
					"</span>",
			);
		if (counts.SKIPPED_BY_USER > 0)
			pills.push(
				'<span class="cov-pill" data-tone="warn">' +
					esc(
						(lang === "ar" ? "تم التخطي: " : "Skipped: ") +
							counts.SKIPPED_BY_USER,
					) +
					"</span>",
			);
		if (counts.MANUAL_CLOUD_REQUIRED > 0)
			pills.push(
				'<span class="cov-pill" data-tone="warn">' +
					esc(
						(lang === "ar" ? "فحص Cloud: " : "Cloud Check: ") +
							counts.MANUAL_CLOUD_REQUIRED,
					) +
					"</span>",
			);
		pillsEl.innerHTML = pills.join("");
		strip.hidden = false;
	}

	/* Render Action Needed From You Card (EN + native Darija Arabic script) */
	function renderActionCard(nr) {
		const card = document.getElementById("action-card");
		const list = document.getElementById("action-card-list");
		const cnt = document.getElementById("action-card-count");
		if (!card || !list) return;
		const prompts = Array.isArray(nr.raw.user_action_prompts)
			? nr.raw.user_action_prompts
			: [];
		if (prompts.length === 0) {
			card.hidden = true;
			return;
		}
		cnt.textContent = String(prompts.length);
		cnt.setAttribute(
			"data-level",
			prompts.some(function (p) {
				return p.severity === "high";
			})
				? "review"
				: "clean",
		);
		list.innerHTML = prompts
			.map(function (p) {
				const dar = DARIJA_PROMPTS[p.id];
				const title =
					lang === "ar"
						? (dar && dar.title) || p.title_ar || p.title_en
						: p.title_en || p.title_ar;
				const steps =
					lang === "ar"
						? (dar && dar.steps) || p.steps_ar || p.steps_en || []
						: p.steps_en || p.steps_ar || [];
				const sev =
					p.severity === "high"
						? "high"
						: p.severity === "medium"
							? "medium"
							: "info";
				const sevLabel =
					lang === "ar"
						? sev === "high"
							? "أولوية"
							: sev === "medium"
								? "مراجعة"
								: "معلومة"
						: sev === "high"
							? "Priority"
							: sev === "medium"
								? "Review"
								: "Info";
				return (
					'<div class="prompt-item" data-severity="' +
					esc(sev) +
					'">' +
					'<div class="prompt-head">' +
					'<h3 class="prompt-title">' +
					esc(title) +
					"</h3>" +
					'<span class="status-pill" data-level="' +
					(sev === "high" ? "review" : "clean") +
					'">' +
					esc(sevLabel) +
					"</span>" +
					"</div>" +
					'<ul class="prompt-steps">' +
					steps
						.map(function (st) {
							return "<li>" + esc(st) + "</li>";
						})
						.join("") +
					"</ul>" +
					"</div>"
				);
			})
			.join("");
		card.hidden = false;
	}

	/* Detail Drawer builders (ALL escaped via esc()!) */
	function sectionHtml(title, count, bodyHtml) {
		return (
			'<div class="detail-section">' +
			'<div class="detail-section-head"><span>' +
			esc(title) +
			"</span>" +
			'<span class="ltr-code">' +
			esc(String(count)) +
			"</span></div>" +
			bodyHtml +
			"</div>"
		);
	}
	function emptyHtml(msg) {
		return (
			'<p class="empty-msg">' +
			esc(msg || (lang === "ar" ? "لا توجد عناصر" : "No items recorded.")) +
			"</p>"
		);
	}
	function rowHtml(title, pillLvl, pillTxt, sub, chips, extraHtml) {
		return (
			'<div class="finding-row">' +
			'<div class="finding-row-top">' +
			'<strong class="finding-title" dir="auto">' +
			esc(title) +
			"</strong>" +
			(pillTxt
				? '<span class="status-pill" data-level="' +
					esc(normalizeLevel(pillLvl)) +
					'">' +
					esc(pillTxt) +
					"</span>"
				: "") +
			"</div>" +
			(sub
				? '<div class="finding-path ltr-code" dir="ltr">' + esc(sub) + "</div>"
				: "") +
			(chips && chips.length
				? '<div class="receipt-chips">' + chips.join("") + "</div>"
				: "") +
			(extraHtml || "") +
			"</div>"
		);
	}
	function chip(txt, cls) {
		return (
			'<span class="receipt-chip' +
			(cls ? " " + cls : "") +
			'">' +
			esc(txt) +
			"</span>"
		);
	}

	function renderDetailDrawer(nr) {
		const backdrop = document.getElementById("detail-backdrop");
		if (!selectedCategory || !nr) {
			backdrop.hidden = true;
			return;
		}
		const t = I18N[lang];
		const meta = t.categories[selectedCategory];
		const metrics = getCategoryMetrics(nr, selectedCategory);
		document.getElementById("detail-icon").innerHTML = ICONS[selectedCategory];
		document.getElementById("detail-title").textContent = meta.title;
		document.getElementById("detail-subtitle").textContent = meta.sub;
		const pillEl = document.getElementById("detail-pill");
		pillEl.setAttribute("data-level", metrics.level);
		pillEl.textContent = metrics.pill;

		const parts = [];
		if (selectedCategory === "defender_mbam") {
			const th = nr.defender.threats || [];
			const dt = nr.defender.detections || [];
			const ex = nr.defender.exclusions || {};
			const exAll = [].concat(
				ex.paths || [],
				ex.processes || [],
				ex.extensions || [],
				ex.ips || [],
			);
			parts.push(
				sectionHtml(
					"Defender Threats",
					th.length,
					th.length
						? th
								.map(function (x) {
									return rowHtml(
										x.name || x.threat_id,
										"alert",
										x.did_execute ? "Executed" : "Detected",
										(x.resources || []).join(" · "),
										[
											chip("ID " + (x.threat_id || "")),
											chip("Severity " + (x.severity_id || "")),
										],
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
			parts.push(
				sectionHtml(
					"Defender Detections",
					dt.length,
					dt.length
						? dt
								.map(function (x) {
									return rowHtml(
										x.process || "Detection",
										"review",
										x.action_ok ? "Mitigated" : "Check",
										(x.resources || []).join(" · "),
										[chip(x.detected_at || "")],
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
			parts.push(
				sectionHtml(
					"Defender Exclusions",
					exAll.length,
					exAll.length
						? exAll
								.map(function (e) {
									return rowHtml(e, "review", "Excluded", "", []);
								})
								.join("")
						: emptyHtml(),
				),
			);
			const mb = nr.mbam.items || [];
			parts.push(
				sectionHtml(
					"Malwarebytes JSON Metadata (" + (nr.mbam.access || "N/A") + ")",
					mb.length,
					mb.length
						? mb
								.map(function (m) {
									return rowHtml(
										m.threat_name || m.file_name,
										m.threats_cnt > 0 ? "alert" : "clean",
										m.category,
										m.object_path,
										[chip(m.utc_time || ""), chip(m.action || "")],
										vtLinkHtml(m.hash),
									);
								})
								.join("")
						: emptyHtml(
								nr.mbam.access === "NEEDS_ADMIN"
									? "MBAMService ACL denied. Re-run as Administrator."
									: undefined,
							),
				),
			);
		} else if (selectedCategory === "profiles_adspower") {
			const sp = nr.profiles.scanned_profiles || [];
			parts.push(
				sectionHtml(
					"Windows Profiles Coverage",
					sp.length,
					sp.length
						? sp
								.map(function (p) {
									return rowHtml(
										p.profile_tag + (p.is_current ? " (current)" : ""),
										p.dir_status === "ok" ? "clean" : "review",
										p.dir_status,
										"RID " +
											(p.rid || "—") +
											" · Roots OK: " +
											(p.roots_ok || 0),
										[chip(p.hku_mounted ? "HKU mounted" : "HKU unloaded")],
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
			const bins = nr.adspower.binaries || [];
			parts.push(
				sectionHtml(
					"AdsPower Binaries",
					bins.length,
					bins.length
						? bins
								.map(function (b) {
									return rowHtml(
										b.name,
										b.sig_status === "Valid" ? "clean" : "review",
										b.sig_status,
										b.path,
										[
											chip(b.signer || "unsigned"),
											chip(b.file_version || ""),
											chip(b.mtime_utc || ""),
										],
										vtLinkHtml(b.sha256),
									);
								})
								.join("")
						: emptyHtml("AdsPower not detected."),
				),
			);
			const exts = nr.adspower.extensions || [];
			parts.push(
				sectionHtml(
					"AdsPower Extensions & RPA",
					exts.length + (nr.adspower.rpa_items || []).length,
					exts
						.map(function (e) {
							return rowHtml(e.name, "review", e.source, e.manifest, [
								chip(e.profile_tag || ""),
								chip("v" + (e.version || "")),
								chip(e.mtime_utc || ""),
							]);
						})
						.join("") +
						(nr.adspower.rpa_items || [])
							.map(function (r) {
								return rowHtml(r.name, "review", "RPA", "", [
									chip(r.profile_tag || ""),
									chip(formatBytes(r.size_bytes)),
									chip(r.mtime_utc || ""),
								]);
							})
							.join("") || emptyHtml(),
				),
			);
			const api = nr.adspower.local_api_50325 || {};
			const peers = nr.adspower.peer_anti_detects || [];
			parts.push(
				sectionHtml(
					"Local API :50325 & Peer Anti-Detects",
					peers.length + (api.listening ? 1 : 0),
					(api.listening
						? rowHtml(
								"Port 50325 Listening",
								"review",
								api.process_name || "PID " + api.pid,
								"127.0.0.1:50325",
								[chip("PID " + (api.pid || 0))],
							)
						: "") +
						peers
							.map(function (p) {
								const pBins = Array.isArray(p.binaries) ? p.binaries : [];
								const pExts = Array.isArray(p.extensions) ? p.extensions : [];
								const hasUnsigned = pBins.some(function (b) {
									return b.sig_status && b.sig_status !== "Valid";
								});
								const extraChips = [chip(p.profile_tag || "")];
								if (p.profile_count)
									extraChips.push(chip("Profiles: " + p.profile_count));
								if (pBins.length) extraChips.push(chip(pBins.length + " bin"));
								if (pExts.length) extraChips.push(chip(pExts.length + " ext"));
								const binDetail = pBins.length
									? " · " +
										pBins
											.map(function (b) {
												return (
													(b.name || "exe") +
													" [" +
													(b.sig_status || "?") +
													"] " +
													(b.sha256 ? String(b.sha256).slice(0, 12) : "")
												);
											})
											.join(", ")
									: "";
								return rowHtml(
									p.name,
									hasUnsigned ? "alert" : "review",
									pBins.length ? "Metadata Collected" : "Installed",
									(p.path || "") + binDetail,
									extraChips,
								);
							})
							.join("") || emptyHtml(),
				),
			);
			const logs = nr.adspower.sanitized_logs || [];
			if (logs.length)
				parts.push(
					sectionHtml(
						"AdsPower Sanitized Logs",
						logs.length,
						logs
							.map(function (l) {
								return rowHtml(l.log_file, "clean", l.profile_tag, l.line, []);
							})
							.join(""),
					),
				);
		} else if (selectedCategory === "binaries_scripts") {
			const bins = nr.binaries.items || [];
			parts.push(
				sectionHtml(
					"Binary Static Triage (PE / Entropy / Authenticode / Zone.Id)",
					bins.length,
					bins.length
						? bins
								.map(function (b) {
									const chips = [];
									if (b.pe_machine)
										chips.push(
											chip("PE " + b.pe_machine + (b.is_dll ? " DLL" : " EXE")),
										);
									if (b.entropy != null)
										chips.push(
											chip("Entropy " + b.entropy, b.is_packed ? "flag" : ""),
										);
									if (b.pe_compile_utc)
										chips.push(chip("Compile " + b.pe_compile_utc));
									if (b.zone_id != null && b.zone_id >= 0)
										chips.push(
											chip(
												"ZoneId " + b.zone_id,
												b.zone_id === 3 ? "warn" : "",
											),
										);
									if (b.mtime_utc) chips.push(chip(b.mtime_utc));
									(b.flags || []).forEach(function (f) {
										chips.push(chip(f, "flag"));
									});
									return rowHtml(
										b.name,
										b.risk_level || "clean",
										b.sig_status || b.risk_level || "",
										b.path + (b.host_url ? "\nHostUrl: " + b.host_url : ""),
										chips,
										vtLinkHtml(b.sha256),
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
			const scrs = nr.scripts.items || [];
			parts.push(
				sectionHtml(
					"Static Script IOCs (Head 4KB + Tail 2KB, Redacted)",
					scrs.length,
					scrs.length
						? scrs
								.map(function (s) {
									const chips = [
										chip(
											"Obfuscation " + (s.obfuscation_score || 0) + "/100",
											(s.obfuscation_score || 0) >= 50 ? "flag" : "",
										),
										chip(formatBytes(s.size_bytes)),
										chip(s.mtime_utc || ""),
									];
									(s.markers || []).forEach(function (m) {
										chips.push(chip(m, "warn"));
									});
									const extra =
										vtLinkHtml(s.sha256) +
										((s.external_urls || []).length
											? '<div class="preview-box">' +
												esc("URLs: " + s.external_urls.join("\n")) +
												"</div>"
											: "") +
										(s.head_preview
											? '<div class="preview-box">' +
												esc(s.head_preview) +
												"</div>"
											: "");
									return rowHtml(
										s.name,
										s.risk_level || "clean",
										s.risk_level || "",
										s.path,
										chips,
										extra,
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
		} else if (selectedCategory === "browsers") {
			const lnks = nr.browsers.hijacked_links || [];
			parts.push(
				sectionHtml(
					"Hijacked Shortcuts (--load-extension)",
					lnks.length,
					lnks.length
						? lnks
								.map(function (l) {
									return rowHtml(
										l.lnk_path,
										"alert",
										"Hijack",
										l.target_path + " " + l.arguments,
										[chip(l.mtime_utc || "")],
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
			const exts = nr.browsers.items || [];
			parts.push(
				sectionHtml(
					"Installed Extensions (" +
						(nr.browsers.dev_mode_profiles || []).length +
						" dev-mode profile)",
					exts.length,
					exts.length
						? exts
								.map(function (e) {
									const chips = [
										chip(e.profile_tag || ""),
										chip(e.browser + " / " + (e.profile || "")),
										chip("v" + (e.version || "")),
									];
									(e.flags || []).forEach(function (f) {
										chips.push(chip(f, "flag"));
									});
									return rowHtml(
										e.name || e.ext_id,
										e.risk_level || "clean",
										e.risk_level || "",
										(e.path || "") + (e.update_url ? " · " + e.update_url : ""),
										chips,
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
		} else if (selectedCategory === "execution") {
			const pf = nr.execution.prefetch || [];
			const bam = nr.execution.bam || [];
			const mru = nr.execution.run_mru || [];
			const lnk = nr.execution.recent_lnk || [];
			const zi = nr.execution.zone_identifier || [];
			parts.push(
				sectionHtml(
					"BAM Executed Programs (" + (nr.execution.bam_status || "N/A") + ")",
					bam.length,
					bam.length
						? bam
								.map(function (b) {
									return rowHtml(b.path, "clean", b.profile_tag, "", [
										chip(b.exec_utc || ""),
									]);
								})
								.join("")
						: emptyHtml(),
				),
			);
			parts.push(
				sectionHtml(
					"Prefetch (" + (nr.execution.prefetch_status || "N/A") + ")",
					pf.length,
					pf.length
						? pf
								.map(function (p) {
									return rowHtml(
										p.name,
										"clean",
										formatBytes(p.size_bytes),
										"",
										[
											chip("mtime " + (p.mtime_utc || "")),
											chip("ctime " + (p.ctime_utc || "")),
										],
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
			if (mru.length)
				parts.push(
					sectionHtml(
						"RunMRU",
						mru.length,
						mru
							.map(function (m) {
								return rowHtml(
									m.command,
									"review",
									m.profile_tag,
									"Slot " + m.slot,
									[],
								);
							})
							.join(""),
					),
				);
			parts.push(
				sectionHtml(
					"Recent .lnk & Zone.Identifier",
					lnk.length + zi.length,
					lnk
						.map(function (l) {
							return rowHtml(
								l.lnk_name,
								"clean",
								l.profile_tag,
								l.target_path + (l.arguments ? " " + l.arguments : ""),
								[chip(l.mtime_utc || "")],
							);
						})
						.join("") +
						zi
							.map(function (z) {
								return rowHtml(
									z.path,
									z.zone_id === 3 ? "review" : "clean",
									"Zone " + z.zone_id,
									z.host_url || "",
									[],
								);
							})
							.join("") || emptyHtml(),
				),
			);
		} else if (selectedCategory === "persistence") {
			const p = nr.persistence;
			const groups = [
				[
					"Scheduled Tasks (XML)",
					(p.scheduled_tasks || []).map(function (t) {
						return rowHtml(
							t.task_name || t.name,
							t.suspicious ? "alert" : "clean",
							t.hidden ? "Hidden XML" : t.state || "",
							(t.command || "") + " " + (t.arguments || ""),
							[chip(t.author || ""), chip(t.task_path || "")],
						);
					}),
				],
				[
					"WMI Subscriptions",
					(p.wmi_subs || []).map(function (w) {
						return rowHtml(
							w.name,
							w.suspicious ? "alert" : "clean",
							w.class,
							w.detail,
							[],
						);
					}),
				],
				[
					"Run Keys & Startup",
					(p.run_keys || [])
						.map(function (r) {
							return rowHtml(
								r.name,
								r.suspicious ? "alert" : "clean",
								r.hive,
								r.command,
								[],
							);
						})
						.concat(
							(p.startup_items || []).map(function (s) {
								return rowHtml(
									s.name,
									s.suspicious ? "alert" : "clean",
									"Startup",
									s.path,
									[chip(s.mtime_utc || "")],
								);
							}),
						),
				],
				[
					"PS Profiles / IFEO / COM / BITS",
					(p.ps_profiles || [])
						.map(function (f) {
							return rowHtml(
								f.path,
								"alert",
								f.profile_tag,
								"",
								[chip(f.mtime_utc || "")],
								vtLinkHtml(f.sha256),
							);
						})
						.concat(
							(p.ifeo || []).map(function (i) {
								return rowHtml(i.image, "alert", "IFEO", i.debugger || "", []);
							}),
						)
						.concat(
							(p.hkcu_com_hijacks || []).map(function (c) {
								return rowHtml(c.clsid, "alert", c.server_type, c.target, []);
							}),
						)
						.concat(
							(p.bits_jobs || []).map(function (b) {
								return rowHtml(
									b.display_name,
									"review",
									b.job_state,
									b.job_type,
									[],
								);
							}),
						),
				],
				[
					"Hosts File Overrides",
					(p.hosts_overrides || []).map(function (h) {
						return rowHtml(h, "alert", "hosts", "", []);
					}),
				],
			];
			groups.forEach(function (g) {
				parts.push(
					sectionHtml(
						g[0],
						g[1].length,
						g[1].length ? g[1].join("") : emptyHtml(),
					),
				);
			});
		} else if (selectedCategory === "evtx") {
			const evs = nr.evtx.events || [];
			parts.push(
				sectionHtml(
					"EVTX Incident Timeline (Security: " +
						(nr.evtx.security_status || "N/A") +
						")",
					evs.length,
					evs.length
						? evs
								.map(function (e) {
									const chips = [
										chip(e.utc_timestamp || ""),
										chip("Event ID " + e.event_id),
										chip(e.channel || ""),
									];
									if (e.record_id) chips.push(chip("Rec " + e.record_id));
									if (e.wake_source)
										chips.push(
											chip(
												"Wake: " + e.wake_source,
												e.is_off_hours ? "warn" : "",
											),
										);
									if (e.is_off_hours) chips.push(chip("Off-hours", "warn"));
									return rowHtml(
										e.summary || "Event " + e.event_id,
										e.event_id === 1116 || e.event_id === 4104
											? "alert"
											: e.is_off_hours
												? "review"
												: "clean",
										e.channel,
										e.provider || "",
										chips,
									);
								})
								.join("")
						: emptyHtml(),
				),
			);
		} else if (selectedCategory === "network") {
			const n = nr.network;
			const adTraces = n.anydesk_traces || [];
			const adPort = n.anydesk_portable || [];
			const adInc = Number(n.anydesk_incoming_count || 0);
			parts.push(
				sectionHtml(
					"RMM, Tunnel Tools & AnyDesk Traces" +
						(adInc > 0 ? " (" + adInc + " incoming)" : ""),
					(n.rmm_tools || []).length + adTraces.length + adPort.length,
					(n.rmm_tools || [])
						.map(function (r) {
							return rowHtml(r.tool, "review", r.source, r.detail, []);
						})
						.join("") +
						adPort
							.map(function (pb) {
								const chips = [chip(pb.profile_tag || "")];
								if (pb.sig_status) chips.push(chip(pb.sig_status));
								if (pb.size_bytes) chips.push(chip(formatBytes(pb.size_bytes)));
								if (pb.sha256)
									chips.push(chip("SHA " + String(pb.sha256).slice(0, 12)));
								return rowHtml(
									pb.name || "AnyDesk.exe",
									pb.sig_status === "Valid" ? "review" : "alert",
									"Portable AnyDesk",
									pb.path || "",
									chips,
								);
							})
							.join("") +
						adTraces
							.map(function (a) {
								const dirLabel =
									a.direction || (a.is_incoming ? "Incoming" : "Trace");
								const tone =
									a.is_incoming || dirLabel === "Incoming" ? "alert" : "review";
								const metaChips = [];
								if (a.profile_tag) metaChips.push(chip(a.profile_tag));
								if (a.timestamp) metaChips.push(chip(a.timestamp));
								if (a.remote_id) metaChips.push(chip("ID " + a.remote_id));
								return rowHtml(
									a.file || "trace",
									tone,
									dirLabel,
									a.line || "",
									metaChips,
								);
							})
							.join("") || emptyHtml(),
				),
			);
			parts.push(
				sectionHtml(
					"Proxy, Firewall, DNS & SSH",
					(n.wininet_proxies || []).length +
						(n.firewall_rules || []).length +
						(n.dns_cache || []).length +
						(n.ssh_auth_keys || []).length,
					(n.wininet_proxies || [])
						.map(function (p) {
							return rowHtml(
								p.proxy_server || p.auto_config_url,
								"review",
								p.hive,
								"ProxyEnable=" + p.proxy_enable,
								[],
							);
						})
						.join("") +
						(n.firewall_rules || [])
							.map(function (f) {
								return rowHtml(f.name, "clean", f.direction, f.program, []);
							})
							.join("") +
						(n.dns_cache || [])
							.filter(function (d) {
								return d.flagged;
							})
							.map(function (d) {
								return rowHtml(d.entry, "alert", "Flagged DNS", "", []);
							})
							.join("") +
						(n.ssh_auth_keys || [])
							.map(function (s) {
								return rowHtml(
									"authorized_keys (" + s.key_count + " keys)",
									"review",
									s.profile_tag,
									"",
									[chip(s.mtime_utc || "")],
								);
							})
							.join("") || emptyHtml(),
				),
			);
			parts.push(
				sectionHtml(
					"Listening Ports & Outbound Connections",
					(n.listening_ports || []).length + (n.outbound_conns || []).length,
					(n.listening_ports || [])
						.slice(0, 20)
						.map(function (p) {
							return rowHtml(
								p.process || "PID " + p.pid,
								"clean",
								":" + (p.local_port || p.port || ""),
								p.local_addr || "",
								[],
							);
						})
						.join("") +
						(n.outbound_conns || [])
							.slice(0, 20)
							.map(function (c) {
								return rowHtml(
									c.process || "PID " + c.pid,
									"clean",
									":" + (c.remote_port || ""),
									c.remote_addr || "",
									[],
								);
							})
							.join("") || emptyHtml(),
				),
			);
		}

		document.getElementById("detail-body").innerHTML = parts.join("");
		backdrop.hidden = false;
	}

	function renderStatusGrid(nr) {
		const grid = document.getElementById("status-grid");
		const t = I18N[lang];
		grid.innerHTML = "";
		CARD_ORDER.forEach(function (key) {
			const meta = t.categories[key];
			const info = getCategoryMetrics(nr, key);
			const btn = document.createElement("button");
			btn.type = "button";
			btn.className =
				"cat-card" + (selectedCategory === key ? " selected" : "");
			btn.setAttribute("data-level", info.level);
			btn.setAttribute(
				"aria-pressed",
				selectedCategory === key ? "true" : "false",
			);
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
				'<div><h3 class="cat-title">' +
				esc(meta.title) +
				"</h3>" +
				'<p class="cat-summary">' +
				esc(info.summary) +
				"</p></div>";
			btn.addEventListener("click", function () {
				selectedCategory = key;
				renderStatusGrid(nr);
				renderDetailDrawer(nr);
			});
			grid.appendChild(btn);
		});
	}

	function tri(en, fr, ar) {
		return lang === "ar" ? ar : lang === "fr" ? fr : en;
	}
	function proofBadge(pt) {
		const p = String(pt || "PRESENCE_ONLY");
		const lbl = {
			EXECUTION_PROOF: tri("EXECUTION PROOF", "PREUVE D'EXÉCUTION", "دليل تشغيل"),
			PRESENCE_ONLY: tri("PRESENCE ONLY", "PRÉSENCE SEULE", "وجود فقط"),
			CAPABILITY_ONLY: tri("CAPABILITY ONLY", "CAPACITÉ SEULE", "قدرة فقط"),
			RETENTION_GAP: tri("RETENTION GAP", "LACUNE JOURNAL", "فجوة سجل"),
		}[p] || p;
		return '<span class="proof-pill" data-proof="' + esc(p) + '">' + esc(lbl) + "</span>";
	}
	function renderAttributionSection(nr) {
		const sec = document.getElementById("attribution-section");
		if (!sec) return;
		sec.hidden = false;
		const rca = nr.attribution;
		if (!rca) {
			sec.innerHTML =
				'<div class="attr-head"><div><h2 class="attr-title">' +
				esc(tri("Root-Cause & Execution Attribution (v3.4)", "Attribution & Preuves d'exécution (v3.4)", "تحديد السبب الجذري وأدلة التشغيل (v3.4)")) +
				'</h2></div></div><div class="attr-fallback">' +
				esc(tri(
					"This report was generated by an older scanner version without Module 13 (root_cause_attribution). Re-scan with CleanRoom X-Ray v3.4 to inspect retention windows, historical AV hashes, unpacked extension JS sinks, and the master UTC timeline.",
					"Ce rapport provient d'une ancienne version sans le module 13. Relancez le scan avec CleanRoom X-Ray v3.4 pour afficher la rétention des journaux, les empreintes AV et la chronologie UTC.",
					"هاد التقرير تصايب بنسخة قديمة بلا الوحدة 13. عاود الفحص بـ CleanRoom X-Ray v3.4 باش تشوف مدة حفظ السجلات وهاشات AV وتاريخ الإضافات وخط الزمن UTC."
				)) + "</div>";
			return;
		}

		const ret = rca.retention_windows || {};
		const retOrder = ["defender_events", "security_4688", "powershell_4104", "prefetch", "bam", "srum", "bits", "firewall"];
		const retCards = retOrder.map(function (k) {
			const r = ret[k] || { source: k, status: "UNKNOWN", oldest_utc: "", newest_utc: "", note: "" };
			const st = String(r.status || "UNKNOWN");
			const lvl = (st === "OK" || st === "ENABLED") ? "clean" : (st === "EMPTY" ? "review" : "alert");
			const win = (r.oldest_utc || r.newest_utc) ? ((r.oldest_utc || "?").slice(0, 10) + " → " + (r.newest_utc || "?").slice(0, 10)) : "—";
			return '<div class="ret-item"><div class="ret-top"><span class="ret-name">' + esc(k) +
				'</span><span class="status-pill" data-level="' + lvl + '">' + esc(st) +
				'</span></div><div class="ret-window">' + esc(win) +
				'</div><div class="ret-note">' + esc(r.note || "") + "</div></div>";
		}).join("");

		const av = rca.av_forensic_history || {};
		const avRows = [];
		(av.defender_mplog || []).forEach(function (x) { avRows.push({ src: "MPLog", ts: x.timestamp_utc, fam: x.family || "UNATTRIBUTED_FAMILY", sha: x.sha256 || x.sha1 || "", act: x.action || "", path: x.path || "" }); });
		(av.defender_events || []).forEach(function (x) { avRows.push({ src: "Def EVTX " + (x.event_id || ""), ts: x.timestamp_utc, fam: x.family || "UNATTRIBUTED_FAMILY", sha: x.sha256 || x.sha1 || "", act: x.action || "", path: x.path || "" }); });
		(av.malwarebytes || []).forEach(function (x) { avRows.push({ src: x.source || "MBAM", ts: x.timestamp_utc, fam: x.family || "UNATTRIBUTED_FAMILY", sha: x.sha256 || x.md5 || "", act: x.action || "", path: x.path || "" }); });
		(av.prior_reports || []).forEach(function (x) { avRows.push({ src: "Prior JSON", ts: x.report_utc, fam: x.family || "UNATTRIBUTED_FAMILY", sha: x.sha256 || "", act: x.risk_level || "", path: x.path || "" }); });
		const avHtml = avRows.length === 0
			? emptyHtml(tri("No recorded AV threats or historical hashes found.", "Aucune menace AV ou empreinte historique enregistrée.", "ما بان حتى تهديد AV ولا هاش مسجّل فالسجلات."))
			: '<div class="attr-table-wrap"><table class="attr-table"><thead><tr><th>' +
			  esc(tri("UTC", "UTC", "التوقيت UTC")) + "</th><th>" + esc(tri("Source", "Source", "المصدر")) +
			  "</th><th>" + esc(tri("Verified Family", "Famille vérifiée", "التوقيع المسجّل")) +
			  "</th><th>" + esc(tri("Hash", "Empreinte", "الهاش")) +
			  "</th><th>" + esc(tri("Path / Action", "Chemin / Action", "المسار / الإجراء")) +
			  "</th></tr></thead><tbody>" + avRows.slice(0, 50).map(function (r) {
				const hHtml = SHA256_RE.test(r.sha) ? vtLinkHtml(r.sha) : ('<span class="attr-mono">' + esc(r.sha || "—") + "</span>");
				return "<tr><td class=\"attr-mono\">" + esc((r.ts || "—").slice(0, 19)) + "</td><td>" + esc(r.src) +
					'</td><td class="attr-mono">' + esc(r.fam) + "</td><td>" + hHtml +
					'</td><td class="attr-mono">' + esc(r.path || "—") + (r.act ? " · " + esc(r.act) : "") + "</td></tr>";
			  }).join("") + "</tbody></table></div>";

		const exAud = (rca.extension_deep_audit || {}).items || [];
		const extRowsHtml = exAud.length === 0
			? emptyHtml(tri("No browser extensions audited.", "Aucune extension auditée.", "ما تلقات حتى إضافة."))
			: '<div class="attr-table-wrap"><table class="attr-table"><thead><tr><th>' +
			  esc(tri("Extension", "Extension", "الإضافة")) + "</th><th>" + esc(tri("Browser / State", "Navigateur / État", "المتصفح / الحالة")) +
			  "</th><th>" + esc(tri("Installed UTC", "Installé UTC", "التثبيت UTC")) + "</th><th>" + esc(tri("Static JS Sinks", "Sinks JS", "دوال حساسة")) +
			  "</th><th>" + esc(tri("External Domains", "Domaines externes", "دومينات خارجية")) + "</th></tr></thead><tbody>" +
			  exAud.slice(0, 40).map(function (e) {
				const sinks = (e.sensitive_sinks || []).map(function (s) { return '<span class="sink-chip">' + esc(s) + "</span>"; }).join("") || "—";
				const doms = (e.external_domains || []).slice(0, 8).map(function (d) { return '<span class="domain-chip">' + esc(d) + "</span>"; }).join("") || "—";
				return "<tr><td><strong>" + esc(e.name || e.id) + '</strong><div class="attr-mono">' + esc((e.id || "").slice(0, 16)) + " · loc=" + esc(e.location) + "</div>" + proofBadge(e.proof_type || "CAPABILITY_ONLY") +
					"</td><td>" + esc(e.browser + " / " + e.state_label) + "</td><td class=\"attr-mono\">" + esc((e.install_time_utc || "—").slice(0, 19)) +
					"</td><td>" + sinks + "</td><td>" + doms + "</td></tr>";
			  }).join("") + "</tbody></table></div>";

		const exEv = rca.execution_evidence || {};
		const dl = rca.download_and_archive_origin || {};
		const exfil = rca.exfil_and_secondary_traces || {};
		const proofSummary = [
			"Prefetch: " + (exEv.prefetch || []).length + " flagged / " + (exEv.prefetch_total || 0) + " (" + (exEv.prefetch_status || "?") + ")",
			"BAM/DAM: " + (exEv.bam_dam || []).length + " user paths (" + (exEv.bam_status || "?") + ")",
			"Amcache: " + ((exEv.amcache && exEv.amcache.status) || "?"),
			"ShimCache: " + ((exEv.shimcache && exEv.shimcache.user_paths) || []).length + " user paths (" + ((exEv.shimcache && exEv.shimcache.status) || "?") + ")",
			"PS 4104: " + (exEv.powershell_4104 || []).length + " | Sec 4688: " + (exEv.security_4688 || []).length,
			"Downloads: " + (dl.browser_downloads || []).length + " | Zone.Id: " + (dl.zone_identifier_items || []).length,
			"SRUM: " + ((exfil.srum && exfil.srum.status) || "?") + " | Temp staging: " + (exfil.temp_staging || []).length,
		].map(function (ln) { return '<span class="chip">' + esc(ln) + "</span>"; }).join(" ");

		const dlRows = (dl.browser_downloads || []).slice(0, 20).map(function (x) {
			return "<tr><td>" + esc(x.browser || "") + '</td><td class="attr-mono">' + esc(x.filename || "") + '</td><td class="attr-mono">' + esc(x.url || "") + "</td></tr>";
		}).join("");
		const zoneRows = (dl.zone_identifier_items || []).slice(0, 20).map(function (x) {
			return '<tr><td class="attr-mono">' + esc((x.mtime_utc || "—").slice(0, 19)) + '</td><td class="attr-mono">' + esc(x.filename || "") + " (Z" + esc(x.zone_id) + ')</td><td class="attr-mono">' + esc(x.host_url || "—") + "</td></tr>";
		}).join("");

		const allTl = rca.timeline || [];
		const tlCats = ["all", "av_detection", "execution_proof", "download_origin", "extension_install", "rmm_session", "suspicious_binary", "exfil_trace"];
		const filteredTl = allTl.filter(function (ev) {
			if (tlFilterCat !== "all" && ev.category !== tlFilterCat) return false;
			if (tlFilterDate && String(ev.timestamp_utc || "").indexOf(tlFilterDate) === -1) return false;
			return true;
		});
		const counts = { EXECUTION_PROOF: 0, PRESENCE_ONLY: 0, CAPABILITY_ONLY: 0, RETENTION_GAP: 0 };
		allTl.forEach(function (ev) { if (counts[ev.proof_type] != null) counts[ev.proof_type]++; });

		const tlHtml = filteredTl.length === 0
			? emptyHtml(tri("No timeline events match current filter.", "Aucun événement ne correspond au filtre.", "ما كاين حتى حدث كيوافق الفلتر."))
			: '<div class="attr-table-wrap"><table class="attr-table"><thead><tr><th>UTC</th><th>' +
			  esc(tri("Category", "Catégorie", "النوع")) + "</th><th>" + esc(tri("Proof", "Preuve", "الدليل")) +
			  "</th><th>" + esc(tri("Summary", "Résumé", "الملخص")) + "</th></tr></thead><tbody>" +
			  filteredTl.slice(0, 150).map(function (ev) {
				return '<tr><td class="attr-mono">' + esc((ev.timestamp_utc || "—").slice(0, 19)) + "</td><td>" + esc(ev.category || "") +
					"</td><td>" + proofBadge(ev.proof_type) + '</td><td class="attr-mono">' + esc(ev.summary || "") + "</td></tr>";
			  }).join("") + "</tbody></table></div>";

		sec.innerHTML =
			'<div class="attr-head"><div><h2 class="attr-title">' +
			esc(tri("Root-Cause & Execution Attribution (v3.4 · Module 13)", "Attribution & Preuves d'exécution (v3.4 · Module 13)", "تحديد السبب الجذري وأدلة التشغيل (v3.4 · الوحدة 13)")) +
			'</h2><p class="attr-sub">' +
			esc(tri("Read-only, retention-honest telemetry. Capability is strictly separated from execution proof.", "Collecte lecture seule et honnête sur la rétention. Capacité séparée des preuves d'exécution.", "قراءة فقط وبشفافية كاملة على مدة حفظ السجلات. القدرة مفصولة على دليل التشغيل.")) +
			'</p></div><div class="proof-legend">' +
			proofBadge("EXECUTION_PROOF") + " <span>" + counts.EXECUTION_PROOF + "</span> " +
			proofBadge("PRESENCE_ONLY") + " <span>" + counts.PRESENCE_ONLY + "</span> " +
			proofBadge("CAPABILITY_ONLY") + " <span>" + counts.CAPABILITY_ONLY + "</span> " +
			proofBadge("RETENTION_GAP") + " <span>" + counts.RETENTION_GAP + "</span></div></div>" +

			'<div class="attr-block"><div class="attr-block-head"><h3 class="attr-block-title">' +
			esc(tri("Log Retention Windows (8 sources)", "Fenêtres de rétention des journaux (8 sources)", "مدة حفظ السجلات (8 مصادر)")) +
			'</h3></div><div class="retention-grid">' + retCards + "</div></div>" +

			'<div class="attr-block"><div class="attr-block-head"><h3 class="attr-block-title">' +
			esc(tri("Historical AV Hashes & Verified Signatures", "Empreintes AV historiques & signatures vérifiées", "هاشات AV والتوقيعات الموثّقة")) +
			'</h3><span class="chip">' + avRows.length + "</span></div>" + avHtml + "</div>" +

			'<div class="attr-block"><div class="attr-block-head"><h3 class="attr-block-title">' +
			esc(tri("Unpacked & Historical Browser Extensions (Static JS Audit)", "Extensions décompressées & historiques (Audit JS)", "الإضافات المفكوكة والقديمة (فحص JS ثابت)")) +
			'</h3><span class="chip">' + exAud.length + "</span></div>" + extRowsHtml + "</div>" +

			'<div class="attr-block"><details class="attr-details"><summary>' +
			esc(tri("Execution Evidence & Download Origin Details", "Preuves d'exécution & origines de téléchargement", "تفاصيل أدلة التشغيل ومصدر التحميلات")) +
			'</summary><div class="attr-details-body"><div class="chip-row">' + proofSummary + "</div>" +
			(dlRows ? '<div class="attr-table-wrap"><table class="attr-table"><thead><tr><th>Browser</th><th>File</th><th>URL (redacted)</th></tr></thead><tbody>' + dlRows + "</tbody></table></div>" : "") +
			(zoneRows ? '<div class="attr-table-wrap"><table class="attr-table"><thead><tr><th>UTC</th><th>File / Zone</th><th>HostUrl (redacted)</th></tr></thead><tbody>' + zoneRows + "</tbody></table></div>" : "") +
			"</div></details></div>" +

			'<div class="attr-block"><div class="attr-block-head"><h3 class="attr-block-title">' +
			esc(tri("Master UTC Attribution Timeline (newest first)", "Chronologie UTC maîtresse (plus récents en premier)", "خط الزمن UTC الرئيسي (الأحدث الأول)")) +
			'</h3><div class="tl-controls"><select id="tl-cat-filter" class="tl-select">' +
			tlCats.map(function (c) { return '<option value="' + c + '"' + (c === tlFilterCat ? " selected" : "") + ">" + c + "</option>"; }).join("") +
			'</select><input id="tl-date-filter" class="tl-input ltr-code" dir="ltr" type="text" placeholder="YYYY-MM-DD" value="' + esc(tlFilterDate) + '" /></div></div>' + tlHtml + "</div>";

		const catSel = document.getElementById("tl-cat-filter");
		if (catSel) catSel.addEventListener("change", function () { tlFilterCat = this.value; renderAttributionSection(nr); });
		const dtIn = document.getElementById("tl-date-filter");
		if (dtIn) dtIn.addEventListener("input", function () {
			tlFilterDate = this.value.trim();
			const pos = this.selectionStart;
			renderAttributionSection(nr);
			const nf = document.getElementById("tl-date-filter");
			if (nf) { nf.focus(); try { nf.setSelectionRange(pos, pos); } catch (err) {} }
		});
	}

	function renderReport() {
		if (!currentReport) return;
		const t = I18N[lang];
		const nr = normalizeReport(currentReport);
		document.getElementById("view-landing").hidden = true;
		document.getElementById("view-report").hidden = false;

		const score = Math.max(
			0,
			Math.min(100, Number(currentReport.risk_score || 0)),
		);
		const level = normalizeLevel(
			currentReport.verdict ||
				(score >= 55 ? "ACTION_REQUIRED" : score >= 20 ? "REVIEW" : "CLEAN"),
		);
		document.getElementById("verdict-banner").setAttribute("data-level", level);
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

		const ts = currentReport.generated_at
			? String(currentReport.generated_at).slice(0, 16).replace("T", " ") +
				" UTC"
			: "—";
		const host = nr.sys.hostname || "REDACTED";
		const osLbl = nr.sys.os_build
			? "Windows Build " + nr.sys.os_build
			: nr.sys.os_name || "Windows";
		const elapsed = currentReport.collector_manifest
			? " · " +
				(currentReport.collector_manifest.total_elapsed_ms / 1000).toFixed(1) +
				"s"
			: "";
		document.getElementById("verdict-meta").textContent =
			host + " · " + osLbl + " · " + ts + elapsed;
		document.getElementById("footer-schema").textContent = nr.attribution
			? "cleanroom.v3 (v3.4 · 13 modules)"
			: nr.isV3 ? "cleanroom.v3" : "cleanroom.v1 (compat)";

		renderCoverageStrip(nr);
		renderActionCard(nr);
		renderStatusGrid(nr);
		renderAttributionSection(nr);
		renderDetailDrawer(nr);
		renderDropUi();
	}

	/* Theme & I18n */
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
			if (t[k] != null) el.textContent = t[k];
		});
		renderChecklist();
		if (currentReport) renderReport();
		renderDropUi();
	}

	/* Checklist */
	function getChecklistState() {
		try {
			return JSON.parse(safeGet(STORAGE_CHECKLIST) || "{}") || {};
		} catch (e) {
			return {};
		}
	}
	function renderChecklist() {
		const wrap = document.getElementById("checklist-stages");
		const st = getChecklistState();
		wrap.innerHTML = "";
		let total = 0,
			done = 0;
		CHECKLIST_STAGES.forEach(function (stage) {
			const col = document.createElement("div");
			col.className = "stage-col";
			const h = document.createElement("h3");
			h.className = "stage-col-title";
			h.textContent = lang === "ar" ? stage.ar : stage.en;
			col.appendChild(h);
			stage.items.forEach(function (it) {
				total++;
				const checked = Boolean(st[it.id]);
				if (checked) done++;
				const lbl = document.createElement("label");
				lbl.className = "check-item" + (checked ? " done" : "");
				const inp = document.createElement("input");
				inp.type = "checkbox";
				inp.checked = checked;
				inp.addEventListener("change", function () {
					const next = getChecklistState();
					next[it.id] = inp.checked;
					safeSet(STORAGE_CHECKLIST, JSON.stringify(next));
					renderChecklist();
				});
				const span = document.createElement("span");
				span.textContent = lang === "ar" ? it.ar : it.en;
				lbl.appendChild(inp);
				lbl.appendChild(span);
				col.appendChild(lbl);
			});
			wrap.appendChild(col);
		});
		document.getElementById("checklist-count").textContent = done + "/" + total;
		document.getElementById("checklist-fill").style.width =
			(total ? Math.round((done / total) * 100) : 0) + "%";
	}

	/* Load Report, Export, WhatsApp Summary */
	function loadReport(obj, kind, fileName) {
		if (!obj || typeof obj !== "object" || !obj.modules) {
			showToast(I18N[lang].toasts.invalidJson);
			return;
		}
		currentReport = obj;
		currentSourceKind = kind;
		currentFileName = fileName || "";
		selectedCategory = null;
		if (dropStatus === "too_large" || dropStatus === "error")
			dropStatus = "active";
		renderReport();
	}
	function handleFile(file) {
		if (!file) return;
		const reader = new FileReader();
		reader.onload = function () {
			try {
				loadReport(JSON.parse(String(reader.result || "")), "local", file.name);
			} catch (e) {
				showToast(I18N[lang].toasts.invalidJson);
			}
		};
		reader.readAsText(file, "utf-8");
	}
	function copyWhatsAppSummary() {
		if (!currentReport) return;
		const clean = buildRedactedReport(currentReport);
		const nr = normalizeReport(clean);
		const sc = clean.summary_counts || {};
		const score = Math.max(0, Math.min(100, Number(clean.risk_score || 0)));
		const verd = String(clean.verdict || "CLEAN").toUpperCase();
		const rca = nr.attribution;
		const rcaLineEn = rca ? "Attribution v3.4: TL=" + (rca.timeline || []).length + " | AVFam=" + ((rca.av_forensic_history && rca.av_forensic_history.verified_families) || []).length + " | UnpackedExt=" + ((rca.extension_deep_audit && rca.extension_deep_audit.unpacked_count) || 0) : "";
		const lines =
			lang === "ar"
				? [
						"CleanRoom X-Ray — ملخص الفحص (" + nr.schema + ")",
						"النتيجة: " + score + "/100 (" + verd + ")",
						"الجهاز: " +
							(nr.sys.hostname || "REDACTED") +
							" | Build " +
							(nr.sys.os_build || "—"),
						"الحسابات: " +
							(sc.profiles_scanned || 0) +
							"/" +
							(sc.profiles_expected || 0) +
							" | تهديدات Defender: " +
							(sc.defender_threats || 0),
						"ثنائيات/سكريبتات خطيرة: " +
							((sc.binary_high_risk || sc.suspicious_drops_high || 0) +
								(sc.script_high_risk || 0)) +
							" | إضافات خطيرة: " +
							(sc.high_risk_extensions || 0),
						"استمرارية مشبوهة: " +
							(sc.persistence_flags || 0) +
							" | RMM/شبكة: " +
							(sc.network_flags || 0),
					]
				: [
						"CleanRoom X-Ray Summary (" + nr.schema + ")",
						"Score: " + score + "/100 [" + verd + "]",
						"Host: " +
							(nr.sys.hostname || "REDACTED") +
							" | Build " +
							(nr.sys.os_build || "—"),
						"Profiles: " +
							(sc.profiles_scanned || 0) +
							"/" +
							(sc.profiles_expected || 0) +
							" | Defender Threats: " +
							(sc.defender_threats || 0),
						"High-Risk Bins/Scripts: " +
							((sc.binary_high_risk || sc.suspicious_drops_high || 0) +
								(sc.script_high_risk || 0)) +
							" | High-Risk Ext: " +
							(sc.high_risk_extensions || 0),
						"Persistence Flags: " +
							(sc.persistence_flags || 0) +
							" | RMM/Net Flags: " +
							(sc.network_flags || 0),
					].concat(rcaLineEn ? [rcaLineEn] : []);
		copyText(lines.join("\n"), function () {
			showToast(I18N[lang].toasts.copied);
		});
	}
	function downloadCleanJson() {
		if (!currentReport) return;
		const clean = buildRedactedReport(currentReport);
		const blob = new Blob([JSON.stringify(clean, null, 2)], {
			type: "application/json",
		});
		const url = URL.createObjectURL(blob);
		const a = document.createElement("a");
		a.href = url;
		a.download = "cleanroom_report_sanitized.json";
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
		showToast(I18N[lang].toasts.exported);
	}

	/* Source Transparency Modal */
	async function openSourceModal(which) {
		document.getElementById("source-modal").hidden = false;
		activeSourceTab = which || activeSourceTab || "ps1";
		await renderSourceTab(activeSourceTab);
	}
	async function renderSourceTab(which) {
		activeSourceTab = which;
		document.querySelectorAll(".file-tab").forEach(function (tab) {
			const a = tab.getAttribute("data-src") === which;
			tab.classList.toggle("active", a);
			tab.setAttribute("aria-selected", a ? "true" : "false");
		});
		const pre = document.getElementById("source-pre");
		const pill = document.getElementById("source-verify-pill");
		const hashRow = document.getElementById("source-hash-row");
		const shaVal = document.getElementById("source-sha-val");
		if (!sourceCache[which]) {
			pre.textContent = "Loading...";
			pill.hidden = true;
			hashRow.hidden = true;
			const SOURCE_FILES = {
				ps1: "./collector/CleanRoom_Collector.ps1?v=3.4",
				bat: "./collector/RUN_CLEANROOM.bat?v=3.4",
				cleaner_ps1: "./collector/CleanRoom_Cleaner.ps1?v=3.3",
				cleaner_bat: "./collector/RUN_CLEANER.bat?v=3.3",
			};
			const target = SOURCE_FILES[which] || SOURCE_FILES.ps1;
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
					const dig = await window.crypto.subtle.digest("SHA-256", buf);
					hex = Array.from(new Uint8Array(dig))
						.map(function (b) {
							return b.toString(16).padStart(2, "0");
						})
						.join("");
				}
				sourceCache[which] = { text: txt, netHits: netHits, sha256: hex };
			} catch (e) {
				pre.textContent =
					"Unable to preview inline from this origin. Use the download links below.";
				return;
			}
		}
		const d = sourceCache[which];
		pre.textContent = d.text;
		pill.hidden = false;
		pill.setAttribute("data-level", d.netHits === 0 ? "clean" : "alert");
		pill.textContent =
			d.netHits === 0
				? I18N[lang].netClean
				: d.netHits + " " + I18N[lang].netCheck;
		const dispSha = d.sha256 || (which === "ps1" ? COLLECTOR_PS1_SHA256 : "");
		hashRow.hidden = !dispSha;
		shaVal.textContent = dispSha;
	}

	/* Event Wiring */
	document.getElementById("btn-theme").addEventListener("click", function () {
		theme = theme === "light" ? "dark" : "light";
		safeSet(STORAGE_THEME, theme);
		applyTheme();
	});
	document.getElementById("btn-lang").addEventListener("click", function () {
		lang = lang === "en" ? "fr" : lang === "fr" ? "ar" : "en";
		safeSet(STORAGE_LANG, lang);
		applyI18n();
	});
	document.getElementById("btn-sample").addEventListener("click", function () {
		loadReport(SAMPLE_REPORT, "sample", "demo_report.json");
	});
	document
		.getElementById("btn-load-another")
		.addEventListener("click", function () {
			currentReport = null;
			selectedCategory = null;
			document.getElementById("view-report").hidden = true;
			document.getElementById("detail-backdrop").hidden = true;
			document.getElementById("view-landing").hidden = false;
		});
	document
		.getElementById("btn-whatsapp")
		.addEventListener("click", copyWhatsAppSummary);
	document
		.getElementById("btn-download-json")
		.addEventListener("click", downloadCleanJson);
	document
		.getElementById("btn-send-direct")
		.addEventListener("click", sendReportDirectly);
	document
		.getElementById("chk-strip-host")
		.addEventListener("change", renderDropUi);
	document
		.getElementById("chk-strip-user")
		.addEventListener("change", renderDropUi);
	document
		.getElementById("chk-strip-ip")
		.addEventListener("change", renderDropUi);

	document
		.getElementById("btn-close-detail")
		.addEventListener("click", function () {
			selectedCategory = null;
			document.getElementById("detail-backdrop").hidden = true;
			if (currentReport) renderStatusGrid(normalizeReport(currentReport));
		});
	document
		.getElementById("detail-backdrop")
		.addEventListener("click", function (e) {
			if (e.target.id === "detail-backdrop") {
				selectedCategory = null;
				document.getElementById("detail-backdrop").hidden = true;
				if (currentReport) renderStatusGrid(normalizeReport(currentReport));
			}
		});

	document
		.getElementById("btn-toggle-checklist")
		.addEventListener("click", function () {
			const c = document.getElementById("checklist-content");
			const open = c.hidden;
			c.hidden = !open;
			this.setAttribute("aria-expanded", open ? "true" : "false");
		});
	document
		.getElementById("btn-reset-checklist")
		.addEventListener("click", function () {
			safeSet(STORAGE_CHECKLIST, "{}");
			renderChecklist();
			showToast(I18N[lang].toasts.reset);
		});

	const fileInput = document.getElementById("file-input");
	const dropzone = document.getElementById("dropzone");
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
	["dragenter", "dragover"].forEach(function (ev) {
		dropzone.addEventListener(ev, function (e) {
			e.preventDefault();
			dropzone.classList.add("dragover");
		});
	});
	["dragleave", "drop"].forEach(function (ev) {
		dropzone.addEventListener(ev, function (e) {
			e.preventDefault();
			dropzone.classList.remove("dragover");
			if (ev === "drop" && e.dataTransfer && e.dataTransfer.files[0])
				handleFile(e.dataTransfer.files[0]);
		});
	});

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
		.getElementById("btn-open-cleaner-source")
		.addEventListener("click", function () {
			openSourceModal("cleaner_ps1");
		});
	document
		.getElementById("btn-close-source")
		.addEventListener("click", function () {
			document.getElementById("source-modal").hidden = true;
		});
	document
		.getElementById("source-modal")
		.addEventListener("click", function (e) {
			if (e.target.id === "source-modal")
				document.getElementById("source-modal").hidden = true;
		});
	document.querySelectorAll(".file-tab").forEach(function (tab) {
		tab.addEventListener("click", function () {
			renderSourceTab(tab.getAttribute("data-src"));
		});
	});
	document.addEventListener("keydown", function (e) {
		if (e.key === "Escape") {
			document.getElementById("source-modal").hidden = true;
			document.getElementById("detail-backdrop").hidden = true;
			selectedCategory = null;
		}
	});

	/* Init */
	parseOptInDropParams();
	applyTheme();
	applyI18n();
})();
