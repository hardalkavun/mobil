# Statik Analiz Sonuçları Özeti

Bu klasörde `Androguard 4.1.4` ile APK'lar hiç çalıştırılmadan çıkarılan statik analiz çıktıları yer alır.

## Dosyalar
- `statik_ozet_sinif_bazli.csv`: 5 sınıf için izin, Manifest bileşeni, DEX ve URL ortalamaları
- `static_features.csv`: Her APK için çıkarılan 76 statik özniteliğin tam tablosu
- `inventory.csv`: Tüm 1.250 APK'nın SHA-256, paket adı, SDK, sertifika ve ABI uyumluluk envanteri

## Envanter ve ABI Dağılımı
- Toplam taranan APK: **1250** | Geçerli APK: **1246** | Statik `SUCCESS`: **1246**
- Pure-Java: **828** | x86 Uyumlu: **946** | ARM-Bridge (Redroid) Uyumlu: **1246** | Launcher Activity bulunan: **1225**

## Sınıflara Göre Statik Karşılaştırma

| Sınıf | Geçerli APK | Ort. Boyut (KB) | Ort. İzin | Tehlikeli İzin | SEND_SMS (%) | Overlay (%) | Accessibility (%) | Boot (%) | Ort. DEX Sınıf | Ort. URL |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Benign | 250 | 13604.5 | 10.9 | 3.25 | %4.8 | %10.0 | %0.8 | %28.4 | 5856 | 70.3 |
| Adware | 250 | 1421.2 | 12.0 | 4.25 | %9.2 | %34.0 | %0.0 | %36.4 | 492 | 24.6 |
| Banking | 246 | 1789.9 | 16.4 | 7.4 | %77.2 | %35.4 | %0.0 | %75.2 | 668 | 7.9 |
| SMS | 250 | 494.7 | 10.7 | 5.49 | %99.6 | %10.4 | %3.2 | %28.4 | 63 | 1.2 |
| Riskware | 250 | 4105.9 | 24.6 | 8.1 | %58.4 | %38.4 | %0.8 | %48.4 | 977 | 14.0 |

## Sınıflara Göre En Sık İstenen İlk 5 İzin

- **Benign:** `INTERNET` (%98), `ACCESS_NETWORK_STATE` (%97), `WRITE_EXTERNAL_STORAGE` (%76), `WAKE_LOCK` (%71), `ACCESS_WIFI_STATE` (%40)
- **Adware:** `INTERNET` (%100), `READ_PHONE_STATE` (%100), `WRITE_EXTERNAL_STORAGE` (%99), `ACCESS_NETWORK_STATE` (%94), `ACCESS_WIFI_STATE` (%85)
- **Banking:** `INTERNET` (%97), `READ_PHONE_STATE` (%94), `RECEIVE_SMS` (%82), `SEND_SMS` (%77), `ACCESS_NETWORK_STATE` (%77)
- **SMS:** `SEND_SMS` (%100), `INTERNET` (%98), `READ_PHONE_STATE` (%93), `RECEIVE_SMS` (%87), `WRITE_EXTERNAL_STORAGE` (%77)
- **Riskware:** `INTERNET` (%97), `WRITE_EXTERNAL_STORAGE` (%88), `READ_PHONE_STATE` (%80), `ACCESS_NETWORK_STATE` (%78), `ACCESS_WIFI_STATE` (%70)
