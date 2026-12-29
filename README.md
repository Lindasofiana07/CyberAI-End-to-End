# Cyber AI End-to-End — Random Forest, Wazuh, dan SOAR

Proyek kelompok mata kuliah **PJ065 – Cyber Security**, Magister Teknik Informatika, Universitas Amikom Yogyakarta.

**Penulis:** Linda Sofiana dan Beatrice Elisa Sappedaun.  
**Dosen:** Melwin Syafrizal, S.Kom., M.Eng., Ph.D.

## Tujuan dan batasan

Prototipe mendeteksi tiga kelas flow jaringan (Benign, BruteForce, PortScan), menghasilkan penjelasan TreeSHAP pada alert, mengirim alert ke Wazuh, lalu memproses findings melalui SOAR dengan deduplikasi, whitelist, persetujuan analis, dan audit. Seluruh respons adalah **dry run**. Eksperimen menggunakan replay fitur CSV CIC-IDS2017 di lab terisolasi; tidak menangkap paket live, tidak melakukan brute force atau pemindaian port nyata, tidak memblokir IP, tidak menciptakan tiket produksi, dan tidak menguji evasion pada paket sungguhan. Jangan menggunakan sistem ini pada jaringan pihak lain.

## Arsitektur lima lapisan

```mermaid
flowchart TD
    A[1. CIC-IDS2017: replay fitur flow CSV] --> B[2. Validasi JSON dan 23 fitur, median imputation]
    B --> C[3. FastAPI + Random Forest: skor, ambang 0.6, TreeSHAP pada alert]
    C --> D[4. Wazuh Agent → Manager → Indexer: rules, MITRE ATT&CK, Dashboard]
    D --> E[5. SOAR Python: deduplikasi, whitelist, HITL, audit dry run]
```

Pelatihan offline dilakukan di Colab. VM Ubuntu Server menjalankan inference API dan Wazuh Agent; WSL Ubuntu pada host Windows menjalankan Wazuh Docker single-node dan SOAR. API hanya terikat pada `127.0.0.1:8000`. Tidak diperlukan web server produksi.

## Struktur artefak

```text
CyberAI_Repository/
├── CyberAI_Final_Experiment.ipynb
├── Models/
│   ├── random_forest_pipeline.joblib
│   ├── feature_metadata.json
│   ├── service.py
│   ├── inference.py
│   ├── xai_runtime.py
│   └── requirements-runtime.txt
├── Testing/
│   └── replay_http.py
├── Wazuh/
│   ├── docker-compose.upstream.yml
│   └── stack_manifest.json
├── SOAR/
│   ├── soar_engine.py
│   ├── soar_safety.py
│   ├── soar_review.py
│   ├── playbooks.json
│   └── safety_policy.json
├── Results/
│   ├── evaluation_metrics.csv
│   ├── alert_policy_metrics.json (atau alert_policy_metrics(1).json)
│   ├── confusion_matrices.webp
│   ├── shap_global_importance.webp
│   ├── local_shap_explanations.csv
│   ├── local_shap_BruteForce.png
│   ├── local_shap_PortScan.png
│   ├── robustness_summary_replay90.csv
│   ├── robustness_trials_replay90.csv
│   └── timing_metrics_hitl.csv
├── .gitignore
└── README.md
```

Nama/ekstensi gambar dapat mengikuti ekspor asli. File replay CSV dan dataset mentah tidak disertakan dalam repository publik sampai hak redistribusinya diverifikasi; peroleh dataset dari sumber asli dan hasilkan ulang sampel melalui notebook. Model joblib hanya boleh dimuat dari artefak tepercaya. Log mentah, token enrollment, password, database, dan private key tidak dipublikasikan.

## Dataset dan model

Sumber: [CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/ids-2017.html), CSV Tuesday dan Friday Afternoon PortScan. Normalisasi label FTP-Patator dan SSH-Patator menjadi BruteForce; PortScan tetap PortScan; Benign menjadi kelas normal. Fitur alamat IP, port, timestamp, dan identitas flow tidak digunakan sebagai input. Setelah pembersihan, total 439.112 flow terbagi stratified 70/15/15 dengan seed 42: validation dan test masing-masing 65.867 flow. Training 307.378 flow. Median imputation dipelajari pada training set. Baseline DummyClassifier mayoritas dibandingkan dengan Random Forest 100 pohon, max_depth 20, min_samples_leaf 2, class_weight balanced_subsample, n_jobs 2, seed 42. Ambang alert dipilih pada validation set dengan target FPR 1%; hasil ambang 0,6. `attack_score = 1 - P(Benign)`; skor model belum dikalibrasi.

## Reproduksi di lingkungan lab

### 1. Pelatihan atau pemuatan artefak

Jalankan notebook di Colab dengan dataset asli dari sumber di atas. Sesuaikan `ROOT` ke folder Drive lokal. Pertahankan pemetaan label, 23 fitur, split dan seed. Jika menggunakan model tersimpan, tidak perlu training ulang. Simpan pipeline, metadata, sampel replay dan output evaluasi. Gunakan versi paket dalam metadata dan `requirements-runtime.txt` (Python eksperimen 3.13.18, scikit-learn 1.6.1); jangan upgrade paksa paket model.

### 2. Inference API (Ubuntu Server VM)

Salin direktori `Models` ke VM; di lab asli direktori tersebut bernama `~/CyberAI/03_Models`. Salin sampel replay hasil notebook ke `~/CyberAI/07_Testing` atau direktori yang digunakan skrip. Buat virtual environment dengan Python kompatibel, lalu pasang dependensi (gunakan pengelola paket virtual environment yang tersedia):

```bash
cd ~/CyberAI/03_Models
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-runtime.txt
python -m uvicorn service:app --host 127.0.0.1 --port 8000
```

Bila pip belum tersedia di venv, gunakan `python -m ensurepip --upgrade` apabila didukung atau gunakan `uv pip install --python .venv/bin/python -r requirements-runtime.txt`. Jangan memasang paket pada Python sistem dengan sudo. Di SSH terminal lain, verifikasi:

```bash
curl http://127.0.0.1:8000/health
```

Harapan: status ok, 23 fitur, tiga kelas, dan `response_mode: dry_run`. POST `/predict` menerima `event_id` dan objek `features` yang berisi tepat 23 nama fitur numerik finite atau null. `events.jsonl` berisi semua prediksi, `alerts.jsonl` hanya alert; `xai.status` dan lima kontribusi lokal dicatat pada alert. Kegagalan XAI dicatat tanpa menghapus hasil deteksi.

### 3. Wazuh (WSL, Docker)

Prasyarat: Docker Compose berjalan, jaringan VM/host terisolasi, RAM memadai, dan sertifikat/kredensial baru dibuat secara lokal. Gunakan repositori upstream pada commit yang benar (file Compose di repository ini hanya referensi, bukan pengganti direktori konfigurasi upstream):

```bash
git clone https://github.com/wazuh/wazuh-docker.git ~/wazuh-docker
cd ~/wazuh-docker
git checkout c52c319e18519f680576519608d8de30558aaf7b
cd single-node
```

Jika checkout bersih sudah ada, tidak perlu clone lagi. Ikuti `docs/ref/getting-started/deployment/single-node.md` dan `docs/ref/credentials.md` pada commit tersebut untuk menghasilkan CA/sertifikat dan kredensial lokal; jangan menyalin private key instalasi lain. Catatan konfigurasi lab: `INDEXER_HEAP_SIZE=1g` merupakan penyesuaian keterbatasan RAM, bukan sizing produksi. Setelah prasyarat terpenuhi:

```bash
export INDEXER_HEAP_SIZE=1g
docker compose config --quiet
docker compose up -d
docker compose ps
```

Ketiga image lab: `wazuh/wazuh-manager:5.0.0`, `wazuh/wazuh-indexer:5.0.0`, `wazuh/wazuh-dashboard:5.0.0`. Pastikan semua sehat. Jangan mengekspos port dashboard, API atau agent ke internet; batasi ke lingkungan lab dan gunakan TLS dengan sertifikat tepercaya.

Daftarkan Wazuh Agent di VM melalui wizard enrollment dashboard dengan token yang baru dihasilkan. Pada lab awal Agent terhubung ke host NAT `10.0.2.2:1517` melalui HTTPS; alamat ini bersifat spesifik VirtualBox, sesuaikan lingkungan. Tambahkan blok pembacaan JSON ke konfigurasi Agent (sesuaikan path dengan pemilik service), validasi konfigurasi, dan restart agent:

```xml
<localfile>
  <location>/home/lindabetris/CyberAI/03_Models/runtime_logs/alerts.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

Konfigurasi Wazuh 5.0 dibuat melalui dashboard (bukan format XML rule Wazuh 4.x). Buat integrasi `cyber-ai`, decoder yang menormalisasi field berikut, serta detector `cyber-ai-detector` pada Custom Space dengan interval satu menit untuk indeks `wazuh-events-v5-security`. Spesifikasi pemetaan (panduan rekonstruksi, bukan ekspor YAML import-ready):

| JSON sumber | Field normalisasi |
|---|---|
| `event_id` | `event.id` |
| `prediction` | `event.action` |
| `response_decision` | `event.reason` |
| identitas integrasi | `event.dataset = cyber-ai` |

Buat dua rule; masing-masing memerlukan `event.reason: REVIEW_REQUIRED` dan `event.dataset: cyber-ai`.

| Rule | Kondisi `event.action` | Severity | Tags MITRE ATT&CK |
|---|---|---|---|
| AI BruteForce Detection | BruteForce | High | `attack.credential_access`, `attack.t1110` |
| AI PortScan Detection | PortScan | Medium | `attack.discovery`, `attack.t1046` |

Uji decoder dan rule pada Test Space, lalu promote ke Custom sesuai alur Wazuh. Pastikan dua rule enabled, detector aktif, dan findings terbaru muncul. Tidak ada file rule ekspor lengkap dalam paket ini; prosedur manual merekonstruksi kondisi yang telah diverifikasi di lab.

### 4. SOAR (WSL)

Salin folder `SOAR` ke `~/CyberAI/SOAR`. Pastikan lokasi `COMPOSE_DIR` pada `soar_engine.py` menunjuk ke `~/wazuh-docker/single-node`. Buat akun `cyberai_soar` dengan role read-only untuk akses indeks `wazuh-findings-v5-security` (hak minimum sesuai query); gunakan password lokal melalui mekanisme input/getpass atau variabel lingkungan yang didukung kode. Jangan menyimpan password di source code. Pastikan konfigurasi CA valid dan koneksi melewati Indexer internal.

```bash
cd ~/CyberAI/SOAR
python3 soar_engine.py
python3 soar_review.py
```

SOAR memproses finding baru (deduplikasi identitas indeks + ID dokumen), memilih playbook, lalu menyimpan `logs/response_audit.jsonl`. Jalankan polling secara berkala bila diperlukan; pada eksperimen awal interval 60 detik. Jangan jalankan dua proses SOAR bersamaan. Untuk uji HITL, pilih pending event, masukkan `approve` atau `reject`, lalu periksa `logs/review_audit.jsonl`. Akun terminal lokal menjadi identitas analis pada prototipe; ini bukan kontrol autentikasi produksi.

- IP loopback yang masuk whitelist → `WHITELISTED`.
- IP sumber tidak tersedia → `PENDING_REVIEW_NO_SOURCE_IP`, hanya eskalasi/pemeriksaan.
- IP valid non-whitelist dengan severity High/Critical → `PENDING_APPROVAL`.
- IP valid non-whitelist dengan severity Medium → `SIMULATED`.
- Review approve tanpa IP valid → `REVIEWED_NO_SOURCE_IP` dan `MONITOR_ONLY`; reject → `REJECTED`.
- Semua record `actual_blocking: false`. Tidak ada eksekusi firewall.

Uji empat cabang secara lokal tanpa membuat trafik jaringan:

```bash
python3 - <<'PY'
from soar_safety import evaluate_policy
high = {'severity': 'high', 'actions': ['SIMULATE_IP_BLOCK']}
medium = {'severity': 'medium', 'actions': ['SIMULATE_RATE_LIMIT']}
for src, pb, expected in [
    ({'source': {'ip': '127.0.0.1'}}, high, 'WHITELISTED'),
    ({}, high, 'PENDING_REVIEW_NO_SOURCE_IP'),
    ({'source': {'ip': '192.0.2.20'}}, high, 'PENDING_APPROVAL'),
    ({'source': {'ip': '192.0.2.21'}}, medium, 'SIMULATED')
]:
    r = evaluate_policy(src, pb)
    assert r['status'] == expected and r['actual_blocking'] is False
    print(expected, 'PASS')
PY
```

Alamat 192.0.2.x di atas digunakan hanya sebagai metadata contoh; tidak dituju oleh koneksi apa pun.

### 5. Replay dan validasi end-to-end

Pada VM dengan API aktif, gunakan `Testing/replay_http.py` sesuai parameter skrip lokal (lihat `python replay_http.py --help` bila tersedia). Alternatif reproduksi eksplisit untuk **replay 30 baris fitur historis melalui loopback**, bukan generator serangan jaringan:

```bash
cd ~/CyberAI/03_Models
source .venv/bin/activate
python - <<'PY'
import json, math
from pathlib import Path
from uuid import uuid4
from urllib.request import Request, urlopen
import pandas as pd
meta = json.loads(Path('feature_metadata.json').read_text())
path = Path.home() / 'CyberAI/07_Testing/replay_test_sample.csv'
df = pd.read_csv(path).head(30)
for _, row in df.iterrows():
    feats = {}
    for name in meta['features']:
        val = float(row[name])
        feats[name] = val if math.isfinite(val) else None
    payload = {'event_id': 'demo-' + uuid4().hex, 'features': feats}
    req = Request('http://127.0.0.1:8000/predict',
                  data=json.dumps(payload).encode(),
                  headers={'Content-Type':'application/json'}, method='POST')
    with urlopen(req, timeout=180) as res:
        event = json.load(res)
    print(event['event_id'], event['prediction'], event['alert'],
          event.get('xai', {}).get('status'))
PY
```

Periksa alert JSON lokal (`tail -n 2 runtime_logs/alerts.jsonl`), Dashboard Findings berfilter integrasi `cyber-ai`, dan respons SOAR. Gunakan event ID unik pada pengujian baru; jangan menghapus audit lama. Untuk evaluasi robustness, notebook menggunakan 90 sampel replay, skala faktor waktu per flow ±5%/±10% dan laju dibagi faktor sama, 10 seed per skenario; bukan serangan adversarial paket nyata.

## Hasil eksperimen

| Metrik | Random Forest / hasil |
|---|---:|
| Accuracy test (65.867 flow) | 99,9727% |
| Precision macro | 99,8928% |
| Recall macro | 99,3773% |
| F1 macro | 99,6339% |
| F1 macro Dummy test | 32,9160% |
| FPR Benign argmax | 0,00623% |
| FPR alert ambang 0,6 (1 FP) | 0,00156% |
| Recall attack pada ambang 0,6 | 99,0792% |
| F1 attack pada ambang 0,6 | 99,5068% |
| Robustness 90 flow, 0/5/10% | F1 macro 98,8886% pada semua skenario |
| Replay pertama (30 flow) | 9 Benign, 10 BruteForce, 11 PortScan; 21 findings/respons simulasi |
| Poll kedua setelah replay ulang | 42 findings; 42 duplicate skipped |
| Uji runtime XAI tambahan | 2 event, 5 kontributor per alert; 2 findings baru, 42 duplikasi |
| HITL | BruteForce approve tanpa IP, PortScan reject; keduanya monitor only |
| MTTD proxy, API → timestamp finding (2 event) | 2,064 detik |
| MTTR proxy, finding → keputusan awal SOAR (2 event) | 62,182 detik |
| Human review time (2 event) | 75,777 detik |
| Inference dan policy (2 event) | 200,552 ms |
| TreeSHAP (2 event) | 32,010 ms |

MTTD/MTTR adalah proksi waktu di lab dan bukan waktu pemulihan. Waktu sistem antarmesin tidak dikalibrasi independen; hasil hanya indikatif. Split acak internal memungkinkan korelasi antarsesi/host. FPR pada sampel terbatas bukan jaminan FPR produksi.

## Privasi, keamanan, dan audit

Jaga model yang dimuat dengan joblib, CA/private key, password, token enrollment dan log mentah di penyimpanan tepercaya. Hanya unggah kode, konfigurasi contoh, artefak yang diizinkan dan hasil agregat. Jangan mengeksekusi tindakan mitigasi nyata tanpa identitas sumber yang valid, izin, persetujuan, kontrol risiko, dan validasi terpisah. `.gitignore` membantu menghindari unggahan data sensitif, tetapi audit manual staging tetap diperlukan.

## Artefak pengumpulan

- Paper IEEE PDF: tambahkan file PDF final ke repository bila diizinkan.
- Repository GitHub/GitLab: (https://github.com/Lindasofiana07/CyberAI-End-to-End.git)
- Video demonstrasi (unlisted, 7–10 menit):(https://youtu.be/hoGP57bV2eE?feature=shared)

## Referensi utama

- CIC-IDS2017: https://www.unb.ca/cic/datasets/ids-2017.html
- MITRE ATT&CK T1110: https://attack.mitre.org/techniques/T1110/
- MITRE ATT&CK T1046: https://attack.mitre.org/techniques/T1046/
- Wazuh Docker: https://github.com/wazuh/wazuh-docker
- SHAP: https://shap.readthedocs.io/
- FastAPI: https://fastapi.tiangolo.com/
