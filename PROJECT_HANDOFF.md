# PROJECT_HANDOFF — Redroid Tabanlı Hibrit Android Zararlı Yazılım Tespit Sistemi

> **Yeni Sohbette Devam Talimatı:**
> Linux (Ubuntu) ortamında yeni bir sohbet açtığınızda şu komutu verin:
> *"Bu klasördeki `PROJECT_HANDOFF.md` dosyasını oku ve kaldığımız yerden adım adım devam edelim."*

---

## 1. Proje Kimliği, Ekip ve Hedef
- **Ders:** Mobil Güvenlik
- **Ders Sorumlusu:** Dr. Ömer Kiraz (Projeyi ve BRD'yi onayladı; aşağıda listelenen 15 zorunlu madde + 4 geliştirme önerisi ile kesin teknik çerçeveyi verdi.)
- **Proje Ekibi (2 Kişi):**
  - **Eren Kaptan:** Veri seti hazırlığı, APK envanteri, Statik analiz (`Androguard`), Hibrit ML (`Random Forest` / `XGBoost`), SHAP & Ablation deneyleri, rapor.
  - **Yavuz Selim Kaya:** İzole Ubuntu Server VM + Docker `Redroid` kurulumu, paralel dinamik otomasyon (`ADB`, `monkey`, `logcat`, `strace`), Log Parser, `Streamlit` canlı tarama paneli.
  - **Ortak:** 1.000+ APK'nın dinamik koşumu (500 + 500 paylaşım) ve final sunumu.
- **Süre / Takvim:** 4 haftalık uygulama planı (`BRD-MOBSEC-2026-001`).
- **Beklenen Özgün Katkı (Hocanın Tanımı):** Redroid üzerinde statik ve dinamik analiz gerçekleştirebilen, eğitilmiş makine öğrenmesi modeliyle yeni APK'ları 5 sınıfta sınıflandırabilen uçtan uca bir sistemin geliştirilmesi.

---

## 2. Donanım ve Çalışma Ortamı Kararı
- **Kullanıcı Donanımı (Eren):** 16 GB toplam RAM, Dual-Boot Ubuntu (~120 GB boş disk alanı).
- **Seçilen Mimari (Windows yerine Dual-Boot Ubuntu):**
  - **Host:** Dual-boot Ubuntu masaüstü (~1.5–2 GB RAM kullanımı).
  - **İzole VM (Hocanın 10. maddesi):** Host Ubuntu içinde **KVM (`virt-manager` / CLI)** ile kurulmuş ekransız **Ubuntu Server 24.04 VM** (~12 GB RAM ayrılacak, yerel ağdan izole ve kontrollü ağ kurallarıyla).
  - **Sandbox:** İzole VM içinde **Docker + `Redroid` (Android 11 x86_64 + ARM çeviri desteği)** container'ları.
  - **Paralellik:** Her kişi 6–8 paralel Redroid container çalıştırarak 1.000 APK × 180 sn koşumunu **~3–4 saatte** tamamlayacaktır. Her APK sonrası container silinip (`docker rm -f`) sıfırdan başlatılır.

---

## 3. Veri Seti Durumu
- **Kaynak:** **CICMalDroid 2020** resmi ham `/APKs` portalı (`unb.ca` / `cicresearch.ca`).
- **İndirilen/İndirilecek Arşivler:**
  - `Adware.tar.gz`
  - `Banking.tar.gz`
  - `Benign.tar.gz`
  - `Riskware.tar.gz`
  - `SMS2.tar.gz` (`SMS2 (copy)2.zip` indirilmeyecek, kopya)
  - `unzip password`
- **Orijinal Etiketler (Madde 5 — değiştirilmeyecek):**
  - `Benign`, `Adware`, `Banking`, `SMS`, `Riskware` (`Spyware` adı eklenmeyecek).
- **Örneklem Stratejisi:** 17.000+ APK içeren tüm arşivleri diske açmak yerine Python ile her arşivden **350–400 aday APK** seçilerek çıkarılacak; bozuk ve ABI-uyumsuz olanlar elendikten sonra **sınıf başı >= 200 temiz APK (toplam >= 1.000 APK)** hedeflenecektir.

---

## 4. Hocanın 15 Zorunlu Maddesi ve Teknik Karşılıkları

| No | Hocanın İstediği Şart | Teknik Uygulama Karşılığı |
| :--- | :--- | :--- |
| **1** | Redroid ortamında APK işlemci mimarisi (ABI) uyumluluğu kontrol edilmeli | `01_inventory_validate.py` ile `lib/` klasöründen ABI (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`, `pure-java`) ve `minSdk/targetSdk` çıkarılacak; uyumsuzlar ayrılacak. |
| **2** | Logcat ve Strace kayıtlarından analiz edilen uygulamaya ait veriler ayrıştırılmalı | Kurulum öncesi `adb logcat -c`; başlatma sonrası hedef paketin PID'si alınıp `logcat` ve `strace` yalnızca o PID/paket için filtrelenecek. |
| **3** | Uygulamanın başarıyla başlatıldığı ve Monkey ile etkileşim aldığı doğrulanmalı | Script; kurulum başarısını, canlı PID oluşumunu (`pidof`), `monkey` çıkışındaki `Events injected > 0` sayısını ve 180 sn süreyi doğrulayıp kaydedecek. |
| **4** | Statik ve dinamik öznitelikler ortak bir öznitelik şemasında birleştirilmeli | Eğitim setinden çıkan kesin sütun sırası ve tipleri `models/feature_schema.json` dosyasında saklanacak; canlı analiz bu şemaya birebir hizalanacak. |
| **5** | `Riskware` ve `Spyware` sınıfları veri setinin orijinal etiketlerine uygun değerlendirilmeli | Sadece CICMalDroid 2020'nin orijinal 5 sınıfı (`Benign`, `Adware`, `Banking`, `SMS`, `Riskware`) kullanılacak. |
| **6** | Eğitilmiş model kaydedilmeli ve Streamlit'ten yüklenen yeni APK aynı süreçten geçmeli | `model.joblib` + `feature_schema.json` kaydedilecek; Streamlit paneli yeni `.apk` için aynı envanter → statik → 180 sn Redroid → şema hizalama boru hattını çalıştıracak. |
| **7** | Streamlit arayüzünde sınıf tahmininin yanı sıra analizin `başarılı / başarısız / eksik` durumu gösterilmeli | UI sonuç ekranında durum rozeti (`Başarılı`, `Eksik (Partial)`, `Başarısız`), hata/eksik nedeni ve mümkünse sınıf tahmini açıkça gösterilecek. |
| **8** | Her APK için dinamik analiz süresi 180 saniye olmalı | Dinamik koşum zamanlayıcısı varsayılan `180` saniye olarak sabitlenecek. |
| **9** | Her APK analizinden önce Redroid ortamı temiz başlangıç durumuna getirilmeli | Her APK öncesi yeni temiz `Redroid` container ayağa kaldırılacak (`docker rm -f` + temiz `docker run`), `adb logcat -c` uygulanacak. |
| **10** | Redroid ortamı izole sanal makine içerisinde ve kontrollü ağ koşullarında çalıştırılmalı | Docker + Redroid doğrudan hostta değil, KVM ile kurulmuş izole Ubuntu Server VM içinde çalıştırılacak; yerel LAN erişimi kapatılıp kontrollü/kısıtlı ağ sağlanacak. |
| **11** | Analiz kayıtları APK `SHA-256` değeri üzerinden eşleştirilmeli | Tüm envanter, ham loglar (`<SHA256>_logcat.txt`, `<SHA256>_strace.log`), statik ve dinamik tablolar `sha256` anahtarı ile birleştirilecek. |
| **12** | Başarısız ve eksik analizler ayrı kaydedilmeli; ölçülemeyen öznitelikler `0` olarak değerlendirilmemeli | Durum etiketi (`SUCCESS`, `PARTIAL`, `FAILED`) tutulacak; ölçülemeyen alanlar `0` yerine **`NaN`** bırakılacak; başarısız/eksik kayıtlar `data/failed_or_partial.csv` dosyasına ayrılacak. |
| **13** | Aynı veya ilişkili APK'ların eğitim ve test veri setlerine dağılması engellenmeli | `SHA-256` tekilleştirmeye ek olarak `package_name` ve geliştirici sertifikası (`cert_sha256`) gruplamasıyla `GroupShuffleSplit` / `StratifiedGroupKFold` uygulanacak. |
| **14** | Model performansı `Accuracy`, `Precision`, `Recall`, `F1-score` ve `Confusion Matrix` ile değerlendirilmeli | Eğitim/test scripti tüm bu metrikleri (sınıf bazlı + macro ortalamalar + confusion matrix görselleri) üretecek. |
| **15** | Çalışan kaynak kodlar, analiz çıktıları, deney sonuçları ve Streamlit uygulaması teslim edilmeli | Tüm kodlar, `data/` çıktıları, deney raporları/grafikleri ve çalışan Streamlit uygulaması düzenli repo halinde teslim edilecek. |

---

## 5. Hocanın 4 Geliştirme Önerisi (Yüksek Katkılı Ekler)
1. **SHAP Açıklanabilirlik:** `shap.TreeExplainer` ile model kararını tetikleyen en önemli statik/dinamik özniteliklerin çıkarılması ve Streamlit arayüzünde gösterilmesi.
2. **Ablation Study:** Aynı train/test bölünmesi üzerinde `Sadece Statik`, `Sadece Logcat`, `Sadece Strace`, `Statik + Logcat`, `Statik + Strace` ve `Tam Hibrit` modellerinin kıyaslanması.
3. **Analiz Süresi Kıyaslaması (`60 / 180 / 300 sn`):** Küçük bir örneklemde (ör. 50 APK) tek seferde 300 sn zaman damgalı koşum yapılıp parser'da 60, 180 ve 300 sn kesitlerinin karşılaştırılması.
4. **Kaynak Kullanımı Ölçümü:** Koşum sırasında `docker stats` ile container CPU, RAM ve APK başına analiz süresinin loglanması (imkân olursa küçük bir örneklemle standart Android emülatörü kıyaslaması).

---

## 6. Hedeflenen Proje Klasör ve Script Yapısı

```text
mobil-proje/
├── PROJECT_HANDOFF.md
├── Hibrit_Android_Malware_Tespit_Sistemi_BRD.docx
├── docs/
│   └── VM_REDROID_KURULUM.md          # Host Ubuntu -> KVM izole VM -> Docker Redroid kurulumu
├── data/                              # (.gitignore ile ham APK ve büyük loglar Git'e atılmaz)
│   ├── archives/                      # İndirilen .tar.gz dosyaları
│   ├── raw_apks/                      # Sınıf klasörlerinde çıkarılan aday APK'lar
│   ├── inventory.csv                  # SHA-256, package_name, cert_sha256, sdk, abi, label
│   ├── static_features.csv
│   ├── dynamic_logs/                  # <SHA256>_logcat.txt, <SHA256>_strace.log
│   ├── dynamic_features.csv
│   ├── failed_or_partial.csv          # Başarısız/eksik koşumlar (Madde 12)
│   └── hybrid_dataset.csv
├── scripts/
│   ├── 00_extract_sample.py           # Arşivlerden sınıf başı ~350-400 aday APK çıkarma
│   ├── 01_inventory_validate.py       # SHA-256, SDK, ABI, package_name, cert_sha256 envanteri
│   ├── 02_static_extract.py           # Androguard paralel statik özellik çıkarımı
│   ├── 03_dynamic_runner.py           # Paralel Redroid + ADB + monkey + PID logcat/strace + docker stats
│   ├── 04_parse_and_merge.py          # Log parser + NaN kuralı + SHA-256 birleştirme + şema kaydı
│   └── 05_train_evaluate.py           # Group split + RF/XGBoost + Ablation + SHAP + metrikler
├── models/
│   ├── model.joblib
│   └── feature_schema.json
├── results/                           # Confusion matrix, ablation tabloları, SHAP grafikleri
└── app/
    └── streamlit_app.py               # Canlı APK tarama paneli (durum + tahmin + SHAP bulguları)
```

---

## 7. Mevcut Durum ve Sıradaki İlk Adımlar

### Şu Ana Kadar Yapılanlar
- Projenin resmi BRD dokümanı (`Hibrit_Android_Malware_Tespit_Sistemi_BRD.docx`) ve ekip özeti (`Proje_Ozeti_ve_Yol_Haritasi.docx`) hazırlandı.
- Dr. Ömer Kiraz'dan sistem mimarisi, 15 maddelik teknik şartname ve 4 geliştirme önerisi içeren onay/dönüt alındı.
- CICMalDroid 2020 `/APKs` resmi indirme portalı doğrulandı; kullanıcı Ubuntu (120 GB boş alan, 16 GB RAM) ortamına geçip indirme ve kuruluma başlamaya karar verdi.

### Ubuntu'ya Geçtikten Hemen Sonra Yapılacaklar (Sırayla)
1. **Ortam Kurulumu:** Host Ubuntu'da Python sanal ortamı (`androguard`, `scikit-learn`, `xgboost`, `shap`, `streamlit`, `pandas`) ve KVM üzerinde izole Ubuntu Server VM + kontrollü ağ + Docker `Redroid` kurulumunun yapılması (`docs/VM_REDROID_KURULUM.md` hazırlanacak).
2. **Veri Hazırlığı:** CICMalDroid 2020 `.tar.gz` arşivlerinin VM/çalışma alanına alınması ve `00_extract_sample.py` ile sınıf başı ~350–400 aday APK çıkarılması.
3. **0. ve 1. Aşama Scriptleri:** `01_inventory_validate.py` (ABI/SDK/SHA-256 envanteri) ve `02_static_extract.py` (`Androguard`) yazılıp `static_features.csv` üretilmesi.
4. **Pilot Dinamik Test:** `03_dynamic_runner.py` ile 5–10 APK üzerinde 180 sn + PID filtreli `logcat`/`strace` + temiz container sıfırlama + `docker stats` pilot testinin doğrulanması.
5. **Tam Koşum, Eğitim ve Arayüz:** 1.000+ APK dinamik koşumu (500+500 paylaşım) → `04_parse_and_merge.py` → `05_train_evaluate.py` → `app/streamlit_app.py`.
