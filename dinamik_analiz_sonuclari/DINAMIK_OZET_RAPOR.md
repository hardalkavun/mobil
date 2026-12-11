# Dinamik Analiz Sonuçları Özeti

Bu klasörde izole KVM Ubuntu Server VM (`192.168.120.20`, dış internet ve LAN kapalı) içindeki temiz Redroid (Android 11) container'larında 180 sn koşulan APK çıktıları yer alır.

## Dosyalar
- `apk_security_findings.md`: Her APK'nın bağlandığı gerçek IP:Port, çalıştırdığı `execve` komutu, hassas dosya ve `logcat` kanıtları (**insan gözüyle okunabilir ana rapor**)
- `dinamik_ozet_sinif_bazli.csv`: Sınıflara göre başarı, `monkey`, `logcat`, `strace`, CPU/RAM ve ağ/evasion özetleri
- `dynamic_run_manifest.csv`: Çalıştırılan her APK'nın tek tek koşum karnesi (`SUCCESS`/`PARTIAL`/`FAILED`)
- `dynamic_features.csv`: Loglardan çıkarılan 53 sayısal dinamik öznitelik (`FAILED` olanlar `NaN`)
- `failed_or_partial.csv`: Eksik veya başarısız koşumların ayrı tutulduğu tablo
- `ham_loglar/`: Her APK'ya ait ham `<sha256>_logcat.txt` ve `<sha256>_strace.log` dosyalarının bulunduğu klasör kısayolu

## Koşum ve Kaynak Özeti
- Toplam denenen APK: **168** | Durum dağılımı: `SUCCESS=111`, `PARTIAL=29`, `FAILED=28`
- Ortalama Android boot süresi: **11.6 sn** | Ortalama toplam koşum: **197.67 sn**
- Container kaynak ortalaması: CPU **%8.28** | Ortalama tepe RAM: **906.24 MB** (en yüksek: **1155.07 MB**)

## Sınıflara Göre Dinamik Karşılaştırma

| Sınıf | Denenen | SUCCESS | PARTIAL | FAILED | Ort. Monkey | Ort. Logcat | Ort. Strace | Ağ (`connect`) Yapan | Shell/Evasion Yapan |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Benign | 23 | 21 | 0 | 2 | 1219 | 392.3 | 16450 | 8 | 0 |
| Adware | 25 | 22 | 0 | 3 | 1107 | 134.6 | 13044 | 4 | 2 |
| Banking | 56 | 24 | 22 | 10 | 962 | 135.9 | 17779 | 3 | 3 |
| SMS | 35 | 22 | 4 | 9 | 1130 | 112.2 | 14476 | 2 | 0 |
| Riskware | 29 | 22 | 3 | 4 | 1227 | 791.8 | 18304 | 11 | 10 |
