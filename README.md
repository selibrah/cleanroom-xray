# CleanRoom (`cleanroom.v1`)

Calm, minimalist, 100% client-side Windows security report viewer paired with a 100% offline, read-only PowerShell 5.1 collector.

- **Live App (GitHub Pages):** https://selibrah.github.io/cleanroom-xray/
- **Languages:** English (default) & Arabic (`EN / AR` with RTL support)
- **Themes:** Crisp Light (default) & Slate Dark toggle
- **Privacy First:** Zero uploads, zero external CDNs, zero cookies/password access.

## 1-Click Workflow

1. Click **Download Scanner (ZIP)** (`collector/CleanRoom_Scanner.zip` — contains `CleanRoom_Scanner/RUN_CLEANROOM.bat` and `CleanRoom_Scanner/CleanRoom_Collector.ps1`).
2. Unzip the folder, turn **Wi-Fi / Airplane Mode ON**, then right-click `RUN_CLEANROOM.bat` → **Run as administrator**.
3. Drop `Desktop\CleanRoom_Bundle_*\cleanroom_report.json` onto the web app (or click **Try Sample Report** to preview immediately).
4. Review the 6 status cards, click any card for details, copy the sanitized **WhatsApp Summary**, or download the redacted JSON.

## Security Guarantees

- **Offline & Read-Only Collector (`collector/CleanRoom_Collector.ps1`):** Runs cleanly in Airplane Mode. Zero network calls, zero execution of scanned files, zero credential/cookie reads.
- **Zero-Upload Viewer (`index.html`, `styles.css`, `app.js`):** Reports are parsed purely via browser `FileReader`. Zero external fonts, scripts, or analytics.
- **Redaction & Escaping:** All dynamic fields rendered via `textContent` or strict `esc()`. PC name, username, and local IPs are redacted by default when copying or downloading.

## License

MIT — see [LICENSE](./LICENSE). All sample records are synthetic RFC 5737 documentation placeholders (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
