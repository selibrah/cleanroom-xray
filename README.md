# CleanRoom X-Ray v3.4 (`cleanroom.v3`)

Calm, minimalist, 100% client-side Windows DFIR Evidence & Receipts viewer paired with a 100% offline, read-only PowerShell 5.1 collector (13 deep modules synthesized from a 10-expert DFIR council, including read-only Root-Cause & Execution Attribution).

- **Live App (GitHub Pages):** https://selibrah.github.io/cleanroom-xray/
- **Languages:** English (default), French (`FR`) & Moroccan Darija / Arabic (`AR` with RTL)
- **Themes:** Crisp Light (default) & Slate Dark toggle
- **Backwards Compatible:** Supports both `cleanroom.v3` and legacy `cleanroom.v1` JSON reports.

## 1-Click Workflow

1. Download **`collector/CleanRoom_Scanner.zip`** (`57 KB` — contains `CleanRoom_Scanner/RUN_CLEANROOM.bat` and `CleanRoom_Scanner/CleanRoom_Collector.ps1`).
2. Unzip, turn **Wi-Fi / Airplane Mode ON**, close browsers/AdsPower if possible, then right-click `RUN_CLEANROOM.bat` → **Run as administrator**.
3. Drop `Desktop\CleanRoom_Bundle_*\cleanroom_report.json` onto the web app (or click **Try Sample Report (v3.4)** to preview immediately).
4. Review the **Access & Coverage Strip** (`X/13 Modules Complete`), the **Action Needed From You** card (local access prompts + manual cloud console checks), and click any of the **8 Evidence & Receipts** cards for the slide-over detail drawer (SHA-256, 1-click VirusTotal hash lookup without file uploads, UTC timestamps, Event IDs, and anonymized `[USER_XX_xxxx]` tags).

## Security Guarantees

- **Offline & Read-Only (`collector/CleanRoom_Collector.ps1`):** Pure ASCII + UTF-8 BOM, PowerShell 5.1 compatible, zero network calls, zero `Add-Type`/`iex`/`FromBase64String`, zero execution of scanned files, zero cookies/passwords/Local State/IndexedDB/quarantine-payload reads.
- **Zero-Upload Viewer (`index.html`, `styles.css`, `app.js`):** Parsed strictly via browser `FileReader`. Zero external CDNs/fonts/pixel art. Strict `esc()` / `textContent` against XSS. Opt-in 1-shot `#drop=...&t=...` delivery preserved.

## License

MIT — see [LICENSE](./LICENSE). All sample records are synthetic RFC 5737 placeholders.
