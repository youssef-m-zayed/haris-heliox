# Haris packaging — honest status
- Windows: `HARIS.pyw` double-click today; `HARIS.exe` via `windows/HARIS.spec` (PyInstaller, build on Windows). Unsigned: SmartScreen will warn until code-signing cert.
- Linux: `linux/haris.desktop` + install.sh today; AppImage: build with linuxdeploy on a Linux host, bundle python3 + HARIS_APP.py + core/integrations. Not built yet.
- Android: PWA install from web/ today; TWA APK via Bubblewrap against the published web URL + Play developer account ($25). Not published yet.
- Chrome Web Store: PWA manifest ready; needs developer account ($5), icons, screenshots. Not submitted.
- Autostart: copy HARIS.pyw to shell:startup (user action; agent is blocked from Startup folder).
