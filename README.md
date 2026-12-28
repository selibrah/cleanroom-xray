# CleanRoom X-Ray (`cleanroom.v1`)

100% client-side **3D Isometric Voxel PC Forensic Viewer** + **100% offline, read-only Windows PowerShell collector**.

- **Live App (GitHub Pages):** https://selibrah.github.io/cleanroom-xray/
- **Languages:** Moroccan Darija (الدارجة المغربية) + French/English toggle
- **Privacy First:** Zero uploads, zero telemetry, zero external backend, zero credential/cookie access.

## Hard Security Guarantees

1. **Offline & Read-Only Collector (`collector/CleanRoom_Collector.ps1`):** Runs cleanly in Airplane Mode. Makes zero network calls, executes zero scanned files, and reads zero browser cookies, passwords, history, or private documents.
2. **Client-Side Visualizer (`index.html`, `voxel_pc.js`, `app.js`):** Dropping `cleanroom_report.json` uses the local browser `FileReader` API only. Your report never leaves your device.
3. **Auto-Sanitizer:** Strips JWTs, Bearer tokens, API keys, and long secret-like strings before exporting `cleanroom_report.json`, while preserving SHA-256 file hashes for verification. The web app also provides extra redaction toggles (Hostname / Username / Local IPs) before sharing.

## 7 Collected Metadata Modules (`cleanroom.v1`)

1. `system_info` — OS build, uptime, admin flag, Defender Real-Time Protection flags
2. `defender_audit` — Threat detections + critical Defender exclusions (`ExclusionPath`, `ExclusionProcess`, `ExclusionExtension`, `ExclusionIpAddress`)
3. `suspicious_drops` — Recent/unsigned `.exe`/`.dll`/`.ps1`/`.vbs`/`.js`/`.hta`/`.bat`/`.scr` metadata + SHA-256 + Authenticode status (never executed)
4. `power_timeline` — 30-day Windows `System` sleep/wake events (IDs `42, 1, 107, 506, 507`)
5. `persistence` — Startup folders, `Run`/`RunOnce` keys, non-Microsoft Scheduled Tasks, Auto-Start Services, non-comment `hosts` entries
6. `network_snapshot` — Listening TCP ports & established outbound connections mapped to process name & path
7. `browser_extensions` — Chrome / Edge / Brave extension `manifest.json` metadata & declared high-risk permissions only

## Quick Start

1. Download `collector/RUN_CLEANROOM.bat` and `collector/CleanRoom_Collector.ps1` into the same folder.
2. Turn ON Airplane Mode (recommended).
3. Double-click `RUN_CLEANROOM.bat` and wait for the Retro ASCII Scanner HUD (`[1/7]`..`[7/7]`).
4. Open https://selibrah.github.io/cleanroom-xray/ and drag & drop `Desktop\CleanRoom_Bundle_*\cleanroom_report.json` onto the 3D Voxel PC viewer.

## License

MIT — see [LICENSE](./LICENSE). All sample records inside `demo_report.json` are synthetic RFC 5737 documentation placeholders (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
