# hunterkit

Workbench bug-hunting yang jalan **di dalam Ubuntu 24.04** (lewat proot-distro),
bukan di dalam Termux. Isinya:

- **Tool registry** — baseline kecil, sisanya dicari & dipasang oleh Hermes
- **AI agent otonom** — Hermes memutuskan tool mana yang dipakai, hunterkit yang mengeksekusi dengan guardrail
- **Co-pilot interaktif** — sesi `hermes chat` dengan skill hunterkit
- **Provisioning agent** — lo kasih requirement, Hermes riset tool + skill, lalu pasang sendiri
- **Scope & audit** — setiap aksi dicek terhadap izin aktif dan dicatat
- **Report otomatis** — Markdown berisi scope, findings, agent trace, bukti otorisasi

> Status: **MVP / fondasi yang bisa diverifikasi**. "Lengkap" = registry yang bisa
> tumbuh, bukan ribuan tool yang ditulis dari nol.

## Arsitektur

```
Android / Termux  (host, cuma bootstrap)
└── proot-distro ubuntu2404  --shared-home
    ├── /usr/local/bin/hermes        ← otak AI (agent + co-pilot)
    ├── python3 + hunterkit          ← registry, guard, agent loop, report
    ├── /root/hunterkit/manifests    ← tool yang dipasang Hermes
    └── /root/hunterkit/hunterkit.db ← target, izin, scan, findings, audit
```

Semua perintah tool dijalankan **native di Ubuntu** — bukan lewat wrapper Termux.

## Menjalankan

```sh
cd ~/hunterkit
sh launch.sh serve        # dashboard → http://127.0.0.1:8765
```

Mode lain:

```sh
sh launch.sh bootstrap                       # apt update + paket dasar
sh launch.sh doctor                          # cek environment
sh launch.sh copilot                         # Hermes interaktif + skill hunterkit
sh launch.sh provision "fuzz parameter HTTP" # Hermes riset & pasang tool
sh launch.sh skill-search "web recon"        # cari skill Hermes
sh launch.sh shell                           # masuk ke shell Ubuntu
sh launch.sh help
```

Launcher otomatis memakai `ubuntu2404` (bisa diganti lewat `HUNTERKIT_UBUNTU`).

## Konfigurasi Hermes (wajib sebelum pakai AI)

Hermes sudah ada di Ubuntu di `/usr/local/bin/hermes`, tapi **belum punya
provider / API key** — cek dengan `sh launch.sh doctor`.

```sh
sh launch.sh shell
hermes setup
# atau: export OPENROUTER_API_KEY=... / OPENAI_API_KEY=...
```

Tanpa key, alur UI masih bisa dicoba dengan provider **demo** (keputusan palsu,
tanpa API call).

## Provisioning: Hermes cari & pasang tool sendiri

Dari dashboard (bagian **3b**) atau CLI:

```sh
sh launch.sh provision "enumeration subdomain pasif"
sh launch.sh provision "directory brute force" --dry-run
sh launch.sh provision "web fuzzing" --no-install   # simpan manifest, install manual
```

Alurnya:

1. Hermes meriset requirement dan mengembalikan **manifest** tool/skill
2. hunterkit memvalidasi manifest (nama, argv, placeholder, parser, timeout)
3. Installer dibatasi allowlist: `apt`, `pip`, `go`, `skill`
4. `hermes skills install --yes <id>` dipakai kalau installer-nya `skill`
5. Manifest disimpan ke `manifests/<nama>.json`, tool langsung terdaftar
6. Semua kejadian dicatat di `audit`

LLM **tidak pernah** mendapat shell bebas. Nama paket, argv, dan query skill
divalidasi dengan regex; meta-karakter ditolak.

Contoh manifest yang dihasilkan Hermes:

```json
{
  "name": "feroxbuster",
  "category": "fuzz",
  "risk": "medium",
  "argv": ["feroxbuster", "-u", "{target}", "-w", "{wordlist}"],
  "parser": "lines",
  "timeout": 180,
  "installer": "apt",
  "package": "feroxbuster"
}
```

## Dual mode

| Mode | Cara | Peran Hermes |
| --- | --- | --- |
| **Agent otonom** | dashboard → "Scan otonom" | Memilih tool satu per satu lewat JSON decision; hunterkit yang jalankan & cek scope |
| **Co-pilot** | `sh launch.sh copilot` | Asisten interaktif di terminal, operator yang kontrol |
| **Provisioner** | `sh launch.sh provision "..."` | Riset tool + skill, usul manifest, pasang lewat allowlist |

Skill hunterkit otomatis dipasang ke `~/.hermes/skills/hunterkit/SKILL.md`
saat co-pilot dijalankan, supaya Hermes tahu aturan mainnya.

## Guardrail (non-negotiable)

- Agent hanya boleh scan target dengan **authorization aktif** (`valid_until`
  belum lewat, belum di-revoke)
- Host harus cocok `includes` dan tidak kena `excludes` (default = deny)
- Target diambil dari database, **bukan dari LLM**
- args dari LLM hanya boleh berisi `wordlist`
- Semua tool dijalankan dengan argv list, **tanpa shell**
- Setiap tool call dicek ulang & diaudit

Ini penting supaya "otonom" tetap **in-scope** dan nggak bikin kena ban program.

## API

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/` | dashboard |
| GET | `/api/tools` | registry + status installed |
| GET/POST | `/api/targets` | daftar / tambah target |
| POST | `/api/targets/{id}/authorize` | simpan izin & scope |
| GET/POST | `/api/scans` | daftar / jalankan scan |
| GET | `/api/scans/{id}` | detail + findings |
| GET | `/api/scans/{id}/report.md` | laporan Markdown |
| GET | `/api/audit` | audit log |
| POST | `/api/provision` | Hermes riset + pasang tool |
| GET | `/api/skills/search?q=...` | cari skill Hermes |

## Variabel lingkungan

| Var | Default | Fungsi |
| --- | --- | --- |
| `HUNTERKIT_UBUNTU` | `ubuntu2404` | nama container proot-distro |
| `HUNTERKIT_DB` | `~/hunterkit/hunterkit.db` | lokasi database |
| `HUNTERKIT_MANIFESTS` | `~/hunterkit/manifests` | direktori manifest tool |
| `HUNTER_PROVIDER` | `hermes` | `hermes` / `fake` |
| `HERMES_BIN` | `hermes` | path binary Hermes |
| `HERMES_MODEL` | - | override model |
| `HERMES_TIMEOUT` | `90` | timeout per keputusan (detik) |
| `PORT` | `8765` | port dashboard |

## Tes

```sh
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

19 test, dijalankan dan lulus **baik di host maupun di dalam Ubuntu**.
Yang diverifikasi: scope/izin ditolak, shell injection ditolak, agent loop
dengan fixture, provisioning aman, manifest divalidasi, dan smoke test HTTP.

## Belum dikerjakan

- APK Android native (perlu Android SDK / Android Studio — belum tersedia di sini)
- Rate limiting & parallel tool execution
- Wordlist besar + kategori tool lebih lengkap
- Streaming decision Hermes (`--format stream-json`)
- Export SARIF, diff antar scan, scope editor visual
- Approval interaktif untuk instalasi bukan-dry-run (saat ini: allowlist saja)

## Pemakaian

Hanya untuk target yang punya izin: program bug bounty, pentest internal
dengan engagement ID, atau lab/CTF milik sendiri.
