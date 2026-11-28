# HunterKit Mobile

Fork standalone APK dari [`YinGakki/hermes-mobile`](https://github.com/YinGakki/hermes-mobile)
— Ubuntu 24.04 (proot) + Hermes Agent + WebUI di dalam Android, tanpa Termux.

## Yang ditambahkan

- `app/src/main/assets/hunterkit/` — seluruh source hunterkit (guardrail, tool
  registry, provisioning agent, co-pilot, dashboard, report, tes)
- `BootstrapManager.installHunterkit()` — menyalin aset itu ke
  `/root/home/hunterkit` di dalam app setiap kali app start. `hunterkit.db` dan
  `manifests/` milik user tidak pernah ditimpa.
- `applicationId` flavor lite diganti ke `.hunterkit` supaya bisa install
  berdampingan dengan APK upstream.
- Signing release memakai keystore tetap yang sudah disimpan sebagai GitHub
  Secrets (`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `SIGNING_KEY_ALIAS`,
  `SIGNING_KEY_PASSWORD`), jadi update APK berikutnya tidak berubah tanda
  tangan. Kalau secret dihapus, build jatuh ke debug-signing.
- Seluruh string UI yang tadinya Bahasa China diterjemahkan ke Bahasa Indonesia
  (`strings.xml`, layout, dan literal di activity).
- Bottom navigation tidak lagi menyembunyikan tab Dasbor/Pengaturan sebelum
  instalasi — ketiga tab selalu terlihat dan bisa ditekan.

## Build

Push ke `main` memicu `.github/workflows/build.yml`. artifacts:
`hermes-agent-arm64-release` → `app-lite-release.apk` (debug-signed di fork ini).

## Pakai (di dalam APK, bukan Termux)

1. Install APK → buka app → "一键安装" (proot + Ubuntu + Python + Hermes + WebUI)
2. Buka **Terminal** di app, lalu:

```sh
cd /root/home/hunterkit
sh start.sh doctor
sh start.sh serve          # dashboard http://127.0.0.1:8765
sh start.sh copilot        # Hermes interaktif + skill hunterkit
sh start.sh provision "fuzz parameter HTTP" --dry-run
```

Hermes butuh provider/API key: jalankan `hermes setup` di Terminal app, atau
set `OPENROUTER_API_KEY` / `OPENAI_API_KEY` di `~/.hermes/.env`.

Dashboard bisa dibuka lewat WebView/WebUI browser di device pada port 8765.

## Guardrail

Target wajib punya authorization aktif dan masuk scope. Target diambil dari DB,
bukan dari LLM. Semua tool dipanggil lewat argv list tanpa shell dan diaudit.
Tool baru dicari/dipasang Hermes lewat allowlist `apt|pip|go|skill`.
