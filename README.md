# Redroid Tabanlı Hibrit Android Zararlı Yazılım Analiz ve Tespit Sistemi

Linux KVM izole sanal makine + Docker **Redroid (Android 11)** ortamında 180 saniyelik dinamik log (`logcat` + `strace` + `monkey`) ve **Androguard** statik analiz özniteliklerini birleştirerek CICMalDroid 2020'nin 5 sınıfını (`Benign`, `Adware`, `Banking`, `SMS`, `Riskware`) tespit eden uçtan uca hibrit analiz platformu.

## Klasör Yapısı

- `scripts/` — Veri çıkarım, envanter, statik analiz, izole Redroid dinamik koşum, parser/birleştirme, ML/SHAP eğitim ve raporlama scriptleri (`00` → `07` + `run_vm_dynamic.sh`, `inspect_live_apk.sh`)
- `statik_analiz_sonuclari/` — `STATIK_OZET_RAPOR.md`, sınıf bazlı statik özet CSV, `static_features.csv` ve `inventory.csv`
- `dinamik_analiz_sonuclari/` — `DINAMIK_OZET_RAPOR.md`, somut IP/komut/dosya kanıtlarını içeren `apk_security_findings.md`, koşum karnesi (`dynamic_run_manifest.csv`), dinamik öznitelikler ve VM kaynak raporu
- `hibrit_model_sonuclari/` — `hybrid_dataset.csv`, `feature_schema.json`, 7'li Ablation sonuçları, Confusion Matrix ve SHAP grafikleri
- `models/` — Eğitilmiş hibrit model (`model.joblib`) ve öznitelik şeması (`feature_schema.json`)
- `results/` — Deney raporları, Confusion Matrix, Ablation ve SHAP çıktıları
- `docs/` — İzole KVM VM + Docker Redroid kurulum ve operasyon rehberi (`VM_REDROID_KURULUM.md`)

> **Not:** Ham zararlı `.apk` dosyaları (`data/raw_apks/`), `.tar.gz` arşivleri (`data/archives/`), Python sanal ortamı (`.venv/`) ve büyük ham dinamik loglar (`data/dynamic_logs/`, `data/dynamic_runs.db`) `.gitignore` ile repo dışında tutulmuştur.

## Çalıştırma Sırası

```bash
source .venv/bin/activate
python3 scripts/00_extract_sample.py --per-class 250
python3 scripts/01_inventory_validate.py
python3 scripts/02_static_extract.py
./scripts/run_vm_dynamic.sh --full --workers 8 --target-per-class 20
python3 scripts/04_parse_and_merge.py
python3 scripts/05_train_evaluate.py
python3 scripts/06_generate_activity_report.py
python3 scripts/07_organize_summary_folders.py
```

Tekil bir APK'yı canlı `scrcpy` ekranı ve gerçek zamanlı `strace` + `logcat` akışıyla izlemek için:

```bash
./scripts/inspect_live_apk.sh <sha256_prefix> --monkey
```
