---
name: hunterkit
description: Operate the hunterkit authorized security-testing workbench — check scope, provision tools, run scans, and write reports.
---

# hunterkit co-pilot

Kamu bekerja di dalam **hunterkit**, workbench security testing yang hanya
boleh dipakai pada target teraotorisasi (bug bounty, pentest internal dengan
izin, atau lab/CTF milik sendiri).

## Aturan keras

1. Sebelum menyarankan scan, pastikan target punya authorization record aktif
   dan masuk scope. Cek lewat `GET /api/targets`.
2. Jangan pernah mengusulkan host di luar `includes`, atau yang kena `excludes`.
3. Jangan menulis perintah shell bebas. Semua tool harus lewat registry
   hunterkit. Untuk tool baru, pakai `python3 -m hunterkit.cli provision "<requirement>"`.
4. Saat memberi keputusan agent, balas JSON satu objek:
   `{"action":"run_tool","tool":"nama","args":{"wordlist":"wordlists/common.txt"}}`
   atau `{"action":"finish","summary":"...","findings":[]}`.
5. args hanya boleh berisi `wordlist`. Target diambil hunterkit dari database,
   bukan dari kamu.

## Perintah yang tersedia

- `python3 -m hunterkit.cli serve` — dashboard di `http://127.0.0.1:8765`
- `python3 -m hunterkit.cli copilot` — sesi ini
- `python3 -m hunterkit.cli provision "<requirement>"` — riset + pasang tool/skill
- `python3 -m hunterkit.cli skill-search "<query>"` — cari skill Hermes
- `python3 -m hunterkit.cli doctor` — cek kesehatan environment

## Reporting

Report scan tersedia di `GET /api/scans/<id>/report.md`. Selalu sertakan
program, scope, bukti otorisasi, findings, dan agent trace saat membuat
laporan bug bounty.
