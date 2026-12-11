# APK Statik ve Dinamik Güvenlik Bulguları Raporu

Toplam temiz (`SUCCESS`) analiz edilen APK sayısı: **111**

## 1. Sınıf Bazlı Özet

| Sınıf | APK | Dış Ağ Bağlantısı Yapan | Komut (`execve`) Çalıştıran | Hassas Dosya Erişimi Olan | Gömülü URL İçeren |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Benign | 21 | 8 | 1 | 21 | 21 |
| Adware | 22 | 4 | 1 | 18 | 17 |
| Banking | 24 | 3 | 4 | 9 | 14 |
| SMS | 22 | 2 | 0 | 14 | 4 |
| Riskware | 22 | 11 | 8 | 19 | 10 |

## 2. Sınıflara Göre Öne Çıkan Somut Zararlı / Uygulama Aktiviteleri

### Benign (En Aktif İlk 5 Örnek)

#### `com.myhero.fh` (`1b68cf4d5f3c` | ABI: `armeabi`)
- **Koşum:** Monkey `1150` | Logcat `612` satır | Strace `` sistem çağrısı
- **Statik İzinler:** READ_PHONE_STATE, ACCESS_FINE_LOCATION, WRITE_EXTERNAL_STORAGE, GET_TASKS
- **Kodda Gömülü URL'ler:** `http://admin.quickblox.com/apps/` | `http://etherx.jabber.org/streams` | `http://|https://){1}[` | `http://googleads.g.doubleclick.net/mads/static/sdk/native/sdk-core-v40.js`
- **Kodda Gömülü IP'ler:** `23.225.28.70`, `1.1.13.29`, `2.3.1.15`
- **Çalıştırılan Komutlar (`execve`):** `"/system/bin/app_process32", ["/system/bin/app_process32", "/system/bin", "--application", "org.chromium.components.crash.br"..., "/system/b`; `"/system/bin/crash_dump32", ["crash_dump32", "1890", "2150", "1"], NULL`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.myhero.fh/databases/ua_analytics.db-journal`, `/data/user/0/com.myhero.fh/databases`, `/system/framework/x86/boot-telephony-common.art`, `/system/framework/x86/boot-telephony-common.oat`, `/system/framework/x86/boot-telephony-common.vdex`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:16:11.509  1890  1942 I Localytics: Device does not have telephony; cannot read telephony id`
  - `12-10 20:16:11.510  1890  1942 W Localytics: 	at com.google.android.gms.ads.identifier.AdvertisingIdClient.g(Unknown Source:43)`
  - `12-10 20:16:11.510  1890  1942 W Localytics: 	at com.google.android.gms.ads.identifier.AdvertisingIdClient.getAdvertisingIdInfo(Unknown Source:5)`

#### `com.g123` (`1386650d58cd` | ABI: `pure-java`)
- **Koşum:** Monkey `1250` | Logcat `356` satır | Strace `12619` sistem çağrısı
- **Statik İzinler:** SEND_SMS, READ_CONTACTS, CALL_PHONE, READ_PHONE_STATE, CAMERA, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED
- **Manifest Bileşenleri:** BOOT_RECEIVER (1)
- **Kodda Gömülü URL'ler:** `http://tinyurl.com/123andr` | `http://tinyurl.com/123gr-ios` | `http://www.google.co.jp/search?q=` | `http://googleads.g.doubleclick.net/mads/static/sdk/native/sdk-core-v40.js`
- **Kodda Gömülü IP'ler:** `5.8.1.1`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (10x)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.g123/files/gaClientId`, `/data/user/0/com.g123/files/gaInstallData`, `/data/user/0/com.g123/files/AppEventsLogger.persistedevents`, `/data/user/0/com.g123/shared_prefs/com.facebook.sdk.appEventPreferences.xml`, `/data/user/0/com.g123/app_webview/Default/Cookies`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:05:10.772  1858  1905 W FlurryAgent: Google Play Services not available - connection result: 1`
  - `12-10 20:05:15.760  1858  1904 I GAV2    : Thread[GAThread,5,main]: connecting to Analytics service`
  - `12-10 20:05:15.762  1858  1904 W ContextImpl: Implicit intents with startService are not safe: Intent { act=com.google.android.gms.analytics.service.START (has extras) } android.co`

#### `com.SingerKing` (`064ee998e89e` | ABI: `pure-java`)
- **Koşum:** Monkey `1200` | Logcat `2205` satır | Strace `27876` sistem çağrısı
- **Statik İzinler:** READ_PHONE_STATE, RECORD_AUDIO, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED, GET_TASKS, KILL_BACKGROUND_PROCESSES
- **Manifest Bileşenleri:** BOOT_RECEIVER (2)
- **Kodda Gömülü URL'ler:** `http://m.vpon.com/sdk/vpadn-sdk-core-v1.js` | `http://goo.gl/8Rd3yj` | `https://play.google.com/store/apps/details?id=com.SingerKing` | `http://goo.gl/naFqQk`
- **Kodda Gömülü IP'ler:** `1.3.0.0`, `124.29.140.209`, `169.254.169.254`, `192.168.1.222`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (6x)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.SingerKing/app_webview/.org.chromium.Chromium.pWf6Nk`, `/data/user/0/com.SingerKing/shared_prefs/SettingPref.xml`, `/data/user/0/com.SingerKing/shared_prefs/AwOriginVisitLoggerPrefs.xml`, `/storage/emulated/0/SingerKing/KTVSongsDB`, `/storage/emulated/0/SingerKing/KTVSongsDB-journal`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 19:52:08.003  1876  1876 I WSAd    : Initialize WSAdInterstitial`
  - `12-10 19:52:08.021  1876  2050 E String  : request url = http://tad.doublemax.net/tosinit.htm`
  - `12-10 19:52:08.136  1876  2077 E String  : request url = http://tad.doublemax.net/tosad.htm`

#### `com.ratgamer2406.heroeess` (`1cbc241dc0f1` | ABI: `armeabi|armeabi-v7a|x86`)
- **Koşum:** Monkey `1200` | Logcat `2631` satır | Strace `31952` sistem çağrısı
- **Statik İzinler:** READ_PHONE_STATE, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE
- **Kodda Gömülü URL'ler:** `http://goo.gl/8Rd3yj` | `http://goo.gl/naFqQk` | `http://graph.%s.facebook.com` | `http://hostname/?`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (1x)
- **Hassas Dosya Erişimleri (`openat`):** `/data/data/com.ratgamer2406.heroeess/UserDefault.xml`, `/data/user/0/com.ratgamer2406.heroeess/cache/ads3104266116465567123.jar`, `/data/user/0/com.ratgamer2406.heroeess/cache/oat/ads3104266116465567123.jar.cur.prof`, `/data/user/0/com.ratgamer2406.heroeess/app_webview/webview_data.lock`, `/data/user/0/com.ratgamer2406.heroeess/app_webview/pref_store`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:18:56.313  1847  1872 D PTPlayer: [PTModelController] load data(1) for class from file: data/PTModelScreen.0.connections.xml`
  - `12-10 20:18:56.333  1847  1872 D PTPlayer: [PTPScreenStart] banner: kNoAds interstitial: kNoAds`
  - `12-10 20:19:03.698  1847  1872 D PTPlayer: [PTModelController] load data(1) for class from file: data/PTModelGeneralSettings.0.connections.xml`

#### `com.vicplay.loveglobe` (`1298b46af9a5` | ABI: `pure-java`)
- **Koşum:** Monkey `1250` | Logcat `131` satır | Strace `19645` sistem çağrısı
- **Statik İzinler:** READ_PHONE_STATE, WRITE_EXTERNAL_STORAGE
- **Kodda Gömülü URL'ler:** `http://media.admob.com/sdk-core-v40.js` | `http://www.gstatic.com/safa/sdk-core-v40.js` | `http://mmedia.com` | `http://adlog.flurry.com`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (4x)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.vicplay.loveglobe/files/gaClientId`, `/data/user/0/com.vicplay.loveglobe/files/gaInstallData`, `/data/user/0/com.vicplay.loveglobe/databases/google_analytics_v2.db`, `/data/user/0/com.vicplay.loveglobe/files/_settings.json`, `/data/user/0/com.vicplay.loveglobe/databases/google_analytics_v2.db-journal`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:02:44.099  1856  1980 W GAV2    : Thread[Service Reconnect,5,main]: Service unavailable (code=1), using local store.`
  - `12-10 20:02:44.101  1856  1883 W System.err: java.net.UnknownHostException: Unable to resolve host "www.collectedquotes.com": No address associated with hostname`
  - `12-10 20:02:44.102  1856  1883 W System.err: 	at com.android.okhttp.internal.http.RouteSelector.resetNextInetSocketAddress(RouteSelector.java:178)`

### Adware (En Aktif İlk 5 Örnek)

#### `cn.hongxiu.singlebook89957` (`0ac36a24aa3d` | ABI: `pure-java`)
- **Koşum:** Monkey `850` | Logcat `111` satır | Strace `6748` sistem çağrısı
- **Statik İzinler:** READ_CONTACTS, CALL_PHONE, READ_PHONE_STATE, RECORD_AUDIO, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, READ_EXTERNAL_STORAGE, WRITE_EXTERNAL_STORAGE, KILL_BACKGROUND_PROCESSES
- **Kodda Gömülü URL'ler:** `http://www.umeng.com` | `http://www.gstatic.com/afma/sdk-core-v40.js` | `http://a.admob.com/f0?` | `http://ad-count.adwo.com/dl`
- **Kodda Gömülü IP'ler:** `10.0.0.172`, `10.0.0.200`
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/logcat", ["logcat", "-d", "-v", "raw", "-s", "AndroidRuntime:E", "-p", "cn.hongxiu.singlebook89957"]`; `"/apex/com.android.runtime/bin/logcat", ["logcat", "-d", "-v", "raw", "-s", "AndroidRuntime:E", "-p", "cn.hongxiu.singlebook89957"]`; `"/apex/com.android.art/bin/logcat", ["logcat", "-d", "-v", "raw", "-s", "AndroidRuntime:E", "-p", "cn.hongxiu.singlebook89957"]`; `"/system_ext/bin/logcat", ["logcat", "-d", "-v", "raw", "-s", "AndroidRuntime:E", "-p", "cn.hongxiu.singlebook89957"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/cn.hongxiu.singlebook89957/shared_prefs/mobclick_agent_state_cn.hongxiu.singlebook89957.xml`, `/data/user/0/cn.hongxiu.singlebook89957/shared_prefs/cn.hongxiu.singlebook89957_preferences.xml`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:02:39.497  1851  1943 W System.err: java.net.UnknownHostException: Unable to resolve host "pic.hongxiu.com": No address associated with hostname`
  - `12-10 20:02:39.501  1851  1943 W System.err: 	at com.android.okhttp.internal.http.RouteSelector.resetNextInetSocketAddress(RouteSelector.java:178)`
  - `12-10 20:02:39.502  1851  1943 W System.err: 	at com.android.okhttp.internal.http.StreamAllocation.findConnection(StreamAllocation.java:176)`

#### `com.light.ddp` (`00325582d7ca` | ABI: `pure-java`)
- **Koşum:** Monkey `1200` | Logcat `493` satır | Strace `35402` sistem çağrısı
- **Statik İzinler:** SYSTEM_ALERT_WINDOW, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, GET_TASKS
- **Kodda Gömülü URL'ler:** `http://www.mumayi.com` | `http://bbs.mumayi.com` | `http://apk.mumayi.com` | `http://apka.mumayi.com`
- **Kodda Gömülü IP'ler:** `10.0.0.172`, `10.0.0.200`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (11x)
- **Hassas Dosya Erişimleri (`openat`):** `/storage/emulated/0`, `/storage/emulated/0/download/bannerMedia/clst.dat`, `/data/user/0/com.light.ddp/databases/kdownloads`, `/data/user/0/com.light.ddp/databases/kdownloads-journal`, `/data/user/0/com.light.ddp/databases`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 18:55:53.011  1863  1863 D APP_SDK : AppId is setted by code,the value is: 6339fbfd9439c179ef1f1c20b5085803`
  - `12-10 18:55:53.011  1863  1863 D APP_SDK : The AppId in manifest is: 6339fbfd9439c179ef1f1c20b5085803`
  - `12-10 18:55:53.017  1863  1863 W System.err: 	at com.lightwp.AppConnect.j(Unknown Source:33)`

#### `ggican.timer` (`00847524ec1e` | ABI: `pure-java`)
- **Koşum:** Monkey `1250` | Logcat `65` satır | Strace `29482` sistem çağrısı
- **Statik İzinler:** READ_PHONE_STATE, WRITE_EXTERNAL_STORAGE, GET_TASKS
- **Kodda Gömülü URL'ler:** `http://ads.wapx.cn` | `http://ads.wapx.cn/action/` | `http://ads.wapx.cn/action/miniad/ad?` | `http://app.wapx.cn`
- **Kodda Gömülü IP'ler:** `10.0.0.172`, `10.0.0.200`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (5x)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/ggican.timer/shared_prefs/ggican.timer_preferences.xml`, `/storage/emulated/0`, `/storage/emulated/0/Android/Package.dat`, `/data/user/0/ggican.timer/shared_prefs/PushFlag.xml`, `/storage/emulated/0/Android/data/cache`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 18:59:09.071  1861  1861 D APP_SDK : AppId is setted by manifest, the value is: 48d6c677fde9452c6ddc821161e79de2`
  - `12-10 18:59:09.092  1861  1861 D APP_SDK : App_Pid is setted by manifest, the value is: qq`
  - `12-10 18:59:09.111  1861  1861 D APP_SDK : The net is: ethernet`

#### `g.calculator.instax` (`12fb1925a4ee` | ABI: `pure-java`)
- **Koşum:** Monkey `1050` | Logcat `71` satır | Strace `34702` sistem çağrısı
- **Statik İzinler:** READ_PHONE_STATE, ACCESS_FINE_LOCATION, WRITE_EXTERNAL_STORAGE, GET_TASKS
- **Kodda Gömülü URL'ler:** `http://www.9mi.me` | `http://www.gstatic.com/afma/sdk-core-v40.js` | `http://a.admob.com/f0?` | `http://ads.wapx.cn`
- **Kodda Gömülü IP'ler:** `10.0.0.172`
- **Dinamik Ağ Girişimleri (`connect`):** `2001:4860:4860::8888:443` (2x)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/g.calculator.instax/app_webview/.org.chromium.Chromium.9oRnHF`, `/storage/emulated/0`, `/storage/emulated/0/Android/Package.dat`, `/data/user/0/g.calculator.instax/cache/WebView/Default/HTTP Cache/Cache_Data/cf5078edd473e503_0`, `/data/user/0/g.calculator.instax/databases/http_auth.db`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:15:51.607  1820  1929 I Ads     : adRequestUrlHtml: <html><head><script src="http://www.gstatic.com/afma/sdk-core-v40.js"></script><script>AFMA_buildAdURL({"slotname":"a14`
  - `12-10 20:16:09.882  1820  2057 I Ads     : adRequestUrlHtml: <html><head><script src="http://www.gstatic.com/afma/sdk-core-v40.js"></script><script>AFMA_buildAdURL({"slotname":"a14`

#### `com.dobi.hasten332` (`13821b8ce748` | ABI: `armeabi`)
- **Koşum:** Monkey `900` | Logcat `271` satır | Strace `9418` sistem çağrısı
- **Statik İzinler:** SYSTEM_ALERT_WINDOW, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED, GET_TASKS
- **Kodda Gömülü URL'ler:** `http://alog.umeng.co/app_logs` | `http://alog.umeng.com/app_logs` | `http://d.wiyun.com/wiengine/r` | `http://n.wiyun.com/hsup/spi`
- **Kodda Gömülü IP'ler:** `10.0.0.172`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.dobi.hasten332/shared_prefs/mobclick_agent_state_com.dobi.hasten332.xml`, `/data/user/0/com.dobi.hasten332/cache`, `/data/user/0/com.dobi.hasten332/shared_prefs/ADFEIWO.xml`, `/dev/__properties__/u:object_r:binder_cache_telephony_server_prop:s0`, `/data/user/0/com.dobi.hasten332/files/mobclick_agent_cached_com.dobi.hasten332`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:19:40.244  1853  2049 W System.err: java.net.UnknownHostException: Unable to resolve host "csapi.adfeiwo.com": No address associated with hostname`
  - `12-10 20:19:40.245  1853  2049 W System.err: 	at com.android.okhttp.internal.http.RouteSelector.resetNextInetSocketAddress(RouteSelector.java:178)`
  - `12-10 20:19:40.245  1853  2049 W System.err: 	at com.android.okhttp.internal.http.StreamAllocation.findConnection(StreamAllocation.java:176)`

### Banking (En Aktif İlk 5 Örnek)

#### `com.picotory.voicesphere` (`0c62ef3371d2` | ABI: `pure-java`)
- **Koşum:** Monkey `50` | Logcat `85` satır | Strace `2833` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, READ_CONTACTS, WRITE_CONTACTS, READ_CALL_LOG, PROCESS_OUTGOING_CALLS, CALL_PHONE, READ_PHONE_STATE
- **Manifest Bileşenleri:** BOOT_RECEIVER (2), SMS_RECEIVER (1), DEVICE_ADMIN
- **Kodda Gömülü URL'ler:** `http://www.antivirus-pro.us/downloads/list.txt`
- **Çalıştırılan Komutlar (`execve`):** `"/system/bin/sh", ["/system/bin/sh"]`; `"/system/bin/stat", ["stat", "/sbin/su"]`; `"/system/bin/stat", ["stat", "/system/bin/su"]`; `"/system/bin/stat", ["stat", "/system/xbin/su"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.picotory.voicesphere/shared_prefs/s.xml`, `/data/user/0/com.picotory.voicesphere/databases/a`, `/data/user/0/com.picotory.voicesphere/databases/a-journal`, `/data/user/0/com.picotory.voicesphere/databases`, `/data/user/0/com.picotory.voicesphere/app_webview/.org.chromium.Chromium.OeVLtk`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 19:59:05.976  1851  1851 W System.err: java.net.UnknownHostException: Unable to resolve host "www.antivirus-pro.us": No address associated with hostname`
  - `12-10 19:59:05.977  1851  1851 W System.err: 	at com.android.okhttp.internal.http.RouteSelector.resetNextInetSocketAddress(RouteSelector.java:178)`
  - `12-10 19:59:05.977  1851  1851 W System.err: 	at com.android.okhttp.internal.http.StreamAllocation.findConnection(StreamAllocation.java:176)`

#### `com.locker.maboo.tow` (`3386a5a5ee44` | ABI: `armeabi|mips|x86`)
- **Koşum:** Monkey `1250` | Logcat `787` satır | Strace `11210` sistem çağrısı
- **Statik İzinler:** SYSTEM_ALERT_WINDOW, READ_PHONE_STATE, CAMERA, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED, GET_TASKS, KILL_BACKGROUND_PROCESSES
- **Manifest Bileşenleri:** BOOT_RECEIVER (2)
- **Kodda Gömülü URL'ler:** `http://alog.umeng.co/app_logs` | `http://alog.umeng.com/app_logs` | `http://api.aedxdrcb.com` | `http://api.hdyfhpoi.com`
- **Kodda Gömülü IP'ler:** `10.0.0.172`
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/getprop", ["getprop"]`; `"/apex/com.android.runtime/bin/getprop", ["getprop"]`; `"/apex/com.android.art/bin/getprop", ["getprop"]`; `"/system_ext/bin/getprop", ["getprop"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.locker.maboo.tow/databases/keeplist.db`, `/storage/emulated/0`, `/storage/emulated/0/.androidoss/liba.dat`, `/proc/cpuinfo`, `/data/user/0/com.locker.maboo.tow/shared_prefs/mobclick_agent_state_com.locker.maboo.tow.xml`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:34:40.029  1862  1907 I TGSDKPUSH: jar下载链接=http://sdk.234vs.com:88/service/jarUpdate.action?version=1`
  - `12-10 20:34:40.029  1862  1907 I TGSDKPUSH: DataTools doGet(), url--->http://sdk.234vs.com:88/service/jarUpdate.action, queryString--->?version=1`
  - `12-10 20:34:40.031  1862  1905 I TGSDKPUSH:  地址  :  http://sdk.234vs.com:88/service/openOrSale.action?coo_id=55000002&imei=null&sdk=1&channelId=55000002&type=1`

#### `com.leo.car.taichett` (`36e15c8b6211` | ABI: `armeabi|mips|x86`)
- **Koşum:** Monkey `1200` | Logcat `1257` satır | Strace `153993` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, SYSTEM_ALERT_WINDOW, READ_CONTACTS, WRITE_CONTACTS, READ_PHONE_STATE, CAMERA, ACCESS_FINE_LOCATION
- **Manifest Bileşenleri:** BOOT_RECEIVER (1)
- **Kodda Gömülü URL'ler:** `http://alog.umeng.co/app_logs` | `http://alog.umeng.com/app_logs` | `http://api.aedxdrcb.com` | `http://api.hdyfhpoi.com`
- **Kodda Gömülü IP'ler:** `10.0.0.172`
- **Çalıştırılan Komutlar (`execve`):** `"/apex/com.android.runtime/bin/getprop", ["getprop"]`; `"/apex/com.android.art/bin/getprop", ["getprop"]`; `"/system_ext/bin/getprop", ["getprop"]`; `"/product/bin/getprop", ["getprop"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.leo.car.taichett/files/AdjustIoActivityState`, `/data/user/0/com.leo.car.taichett/shared_prefs/mobclick_agent_state_com.leo.car.taichett.xml`, `/data/user/0/com.leo.car.taichett/files/tfr.n`, `/data/user/0/com.leo.car.taichett/files/mobclick_agent_cached_com.leo.car.taichett`, `/data/user/0/com.leo.car.taichett/files/player`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:35:41.140  1864  1930 W System.err: java.net.UnknownHostException: Unable to resolve host "pay.fastmopay.com": No address associated with hostname`
  - `12-10 20:35:41.142  1864  1930 W System.err: 	at com.android.okhttp.internal.http.RouteSelector.resetNextInetSocketAddress(RouteSelector.java:178)`
  - `12-10 20:35:41.143  1864  1930 W System.err: 	at com.android.okhttp.internal.http.StreamAllocation.findConnection(StreamAllocation.java:176)`

#### `com.sdwiurse` (`201082357a6e` | ABI: `armeabi`)
- **Koşum:** Monkey `1200` | Logcat `139` satır | Strace `194` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, SYSTEM_ALERT_WINDOW, READ_CONTACTS, PROCESS_OUTGOING_CALLS, CALL_PHONE, READ_PHONE_STATE, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED
- **Manifest Bileşenleri:** BOOT_RECEIVER (4), SMS_RECEIVER (1), DEVICE_ADMIN
- **Hassas Dosya Erişimleri (`openat`):** `/storage/emulated/0`, `/storage/emulated/0/temp/ak49.txt`, `/system/priv-app/TelephonyProvider/TelephonyProvider.apk`, `/system/product/priv-app/Contacts/Contacts.apk`, `/system/system_ext/priv-app/StorageManager/StorageManager.apk`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:26:06.040  1918  1918 W linker  : Warning: "/data/app/~~3p0EafiFfkGKZE6trTXQFQ==/com.sdwiurse-TnXrDEyiTUznrzYIJX3nPw==/lib/arm/libutil_jni.so" has text relocations and wil`
  - `12-10 20:26:09.754  1918  1999 E AndroidRuntime: FATAL EXCEPTION: Thread-9`
  - `12-10 20:26:09.754  1918  1999 E AndroidRuntime: 	at dalvik.system.BaseDexClassLoader.findClass(BaseDexClassLoader.java:207)`

#### `com.yundong.plugin` (`38a59f567b3b` | ABI: `armeabi|armeabi-v7a`)
- **Koşum:** Monkey `1200` | Logcat `488` satır | Strace `6491` sistem çağrısı
- **Statik İzinler:** SYSTEM_ALERT_WINDOW, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED, GET_TASKS
- **Manifest Bileşenleri:** BOOT_RECEIVER (1)
- **Kodda Gömülü URL'ler:** `http://skyhookwireless.com/wps/2005` | `http://www.jivesoftware.com/xmlns/xmpp/properties` | `https://api.tuisong.baidu.com/rest/3.0/oem/upload_unbind_oem` | `http://dev.umeng.com/push/android/integration`
- **Kodda Gömülü IP'ler:** `111.13.100.85`, `115.239.210.219`, `61.135.185.18`, `10.0.0.172`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.yundong.plugin/shared_prefs/mipush_extra.xml`, `/data/user/0/com.yundong.plugin/shared_prefs/JPushSA_Config.xml`, `/data/data/com.yundong.plugin/databases/.ua/ua.db`, `/data/data/com.yundong.plugin/databases/.ua/ua.db-journal`, `/data/user/0/com.yundong.plugin/files/jpush_stat_cache.json`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:35:41.398  1833  1833 W System.err: 	at dalvik.system.BaseDexClassLoader.findClass(BaseDexClassLoader.java:207)`
  - `12-10 20:35:41.835  1833  1833 D baidu_location_client: baidu location connected ...`

### SMS (En Aktif İlk 5 Örnek)

#### `pmjwjd.ijtyuoo` (`1b41f7f3d25b` | ABI: `pure-java`)
- **Koşum:** Monkey `1250` | Logcat `386` satır | Strace `26406` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, SYSTEM_ALERT_WINDOW, READ_CONTACTS, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED
- **Manifest Bileşenleri:** BOOT_RECEIVER (1), SMS_RECEIVER (1)
- **Hassas Dosya Erişimleri (`openat`):** `/storage/emulated/0/wsset`, `/data/user/0/pmjwjd.ijtyuoo/cache/WebView/Default/HTTP Cache/Cache_Data/index`, `/data/user/0/pmjwjd.ijtyuoo/cache/WebView/Default/HTTP Cache/Cache_Data/index-dir/the-real-index`, `/data/user/0/pmjwjd.ijtyuoo/cache/WebView/Default/HTTP Cache/Cache_Data`, `/data/user/0/pmjwjd.ijtyuoo/cache/WebView/Default/HTTP Cache/Cache_Data/index-dir/temp-index`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:28:22.745  1833  1833 W System.err: Caused by: java.net.UnknownHostException: Unable to resolve host "m-001.net": No address associated with hostname`
  - `12-10 20:28:22.746  1833  1833 W System.err: 	at org.apache.http.impl.conn.DefaultClientConnectionOperator.openConnection(DefaultClientConnectionOperator.java:142)`
  - `12-10 20:28:35.252  1833  2055 E sdman   : Sending SMS message to: 8903`

#### `vbkoxh.cswnpr` (`10f8b48c0d67` | ABI: `pure-java`)
- **Koşum:** Monkey `1200` | Logcat `373` satır | Strace `25517` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, SYSTEM_ALERT_WINDOW, READ_CONTACTS, READ_PHONE_STATE, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED
- **Manifest Bileşenleri:** BOOT_RECEIVER (1), SMS_RECEIVER (1)
- **Hassas Dosya Erişimleri (`openat`):** `/storage/emulated/0/wspref`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data/index`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data/index-dir/the-real-index`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data/index-dir/temp-index`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:19:29.046  1844  1844 W System.err: Caused by: java.net.UnknownHostException: Unable to resolve host "gaga01.net": No address associated with hostname`
  - `12-10 20:19:29.047  1844  1844 W System.err: 	at org.apache.http.impl.conn.DefaultClientConnectionOperator.openConnection(DefaultClientConnectionOperator.java:142)`
  - `12-10 20:19:56.309  1844  2108 E jui     : sssss Sending one sms  curSms = 1, number: 2858, text: 7012309410852233112`

#### `vbkoxh.cswnpr` (`155c57d6e1d0` | ABI: `pure-java`)
- **Koşum:** Monkey `1200` | Logcat `509` satır | Strace `34913` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, SYSTEM_ALERT_WINDOW, READ_CONTACTS, READ_PHONE_STATE, WRITE_EXTERNAL_STORAGE, RECEIVE_BOOT_COMPLETED
- **Manifest Bileşenleri:** BOOT_RECEIVER (1), SMS_RECEIVER (1)
- **Hassas Dosya Erişimleri (`openat`):** `/storage/emulated/0/wspref`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data/index`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data/index-dir/the-real-index`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data`, `/data/user/0/vbkoxh.cswnpr/cache/WebView/Default/HTTP Cache/Cache_Data/index-dir/temp-index`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:22:21.310  1840  1840 W System.err: Caused by: java.net.UnknownHostException: Unable to resolve host "gaga01.net": No address associated with hostname`
  - `12-10 20:22:21.311  1840  1840 W System.err: 	at org.apache.http.impl.conn.DefaultClientConnectionOperator.openConnection(DefaultClientConnectionOperator.java:142)`
  - `12-10 20:22:36.230  1840  2065 E jui     : sssss Sending one sms  curSms = 1, number: 2858, text: 701233941526954372`

#### `yhonvqb.qaolckwnvj` (`0435ad611600` | ABI: `pure-java`)
- **Koşum:** Monkey `1250` | Logcat `69` satır | Strace `49252` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, BIND_ACCESSIBILITY_SERVICE, READ_CONTACTS, READ_PHONE_STATE, CAMERA, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE
- **Manifest Bileşenleri:** SMS_RECEIVER (1)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/yhonvqb.qaolckwnvj/app_webview/.org.chromium.Chromium.v1B0pT`, `/storage/emulated/0/wss17.dat`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 19:49:38.180  1846  2052 E jlui    : sssss Sending one sms  curSms = 1, number: 5373, text: 42788951 85225616812`
  - `12-10 19:49:38.189  1846  2052 E jlui    : sssss success sending sms`
  - `12-10 19:49:38.387  1846  2052 E jlui    : ccccc Checking if another one sms can be sent:`

#### `yhonvqb.qaolckwnvj` (`0a327026a124` | ABI: `pure-java`)
- **Koşum:** Monkey `1100` | Logcat `68` satır | Strace `47482` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, BIND_ACCESSIBILITY_SERVICE, READ_CONTACTS, READ_PHONE_STATE, CAMERA, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, WRITE_EXTERNAL_STORAGE
- **Manifest Bileşenleri:** SMS_RECEIVER (1)
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/yhonvqb.qaolckwnvj/app_webview/.org.chromium.Chromium.R72Rk3`, `/storage/emulated/0/wss17.dat`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:00:44.622  1852  2301 E jlui    : sssss Sending one sms  curSms = 1, number: 5373, text: 42788901 320787443242`
  - `12-10 20:00:44.629  1852  2301 E jlui    : sssss success sending sms`
  - `12-10 20:00:44.709  1852  2301 E jlui    : ccccc Checking if another one sms can be sent:`

### Riskware (En Aktif İlk 5 Örnek)

#### `com.lwn.rftjpi` (`0c2ad2028cc2` | ABI: `armeabi`)
- **Koşum:** Monkey `1050` | Logcat `1180` satır | Strace `12987` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, RECEIVE_MMS, SYSTEM_ALERT_WINDOW, READ_PHONE_STATE, CAMERA, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION
- **Manifest Bileşenleri:** BOOT_RECEIVER (1), SMS_RECEIVER (4)
- **Dinamik Ağ Girişimleri (`connect`):** `116.62.181.149:8088` (4x), `47.104.57.32:9321` (2x), `115.159.152.136:8090` (1x)
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/cat", ["cat", "/sys/block/mmcblk0/device/cid"]`; `"/apex/com.android.runtime/bin/cat", ["cat", "/sys/block/mmcblk0/device/cid"]`; `"/apex/com.android.art/bin/cat", ["cat", "/sys/block/mmcblk0/device/cid"]`; `"/system_ext/bin/cat", ["cat", "/sys/block/mmcblk0/device/cid"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.lwn.rftjpi/shared_prefs/STORE_MAIN.xml`, `/storage/emulated/0/.twservice/qshp_3001_2295/tw.jar`, `/storage/emulated/0`, `/proc/cpuinfo`, `/data/user/0/com.lwn.rftjpi/shared_prefs/pretw.xml`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:05:52.107  1824  1824 W System.err: java.lang.NoSuchMethodException: com.android.internal.telephony.IPhoneSubInfo$Stub$Proxy.getSubscriberId []`
  - `12-10 20:05:52.390  1824  2023 E AndroidRuntime: FATAL EXCEPTION: Thread-6`
  - `12-10 20:05:52.390  1824  2023 E AndroidRuntime: 	at com.ast.sdk.update.UpdateManager.HTTPConnectPost(UpdateManager.java:136)`

#### `com.inn.zusfwl` (`1337f7e2dfd9` | ABI: `armeabi`)
- **Koşum:** Monkey `1150` | Logcat `983` satır | Strace `7255` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, RECEIVE_MMS, RECEIVE_WAP_PUSH, CALL_PHONE, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION
- **Manifest Bileşenleri:** BOOT_RECEIVER (4), SMS_RECEIVER (4)
- **Dinamik Ağ Girişimleri (`connect`):** `112.74.111.56:9039` (3x), `116.62.181.149:8088` (1x)
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.runtime/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.art/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/system_ext/bin/getprop", ["getprop", "apps.customerservice.device"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.inn.zusfwl/shared_prefs/abs.xml`, `/storage/emulated/0`, `/data/user/0/com.inn.zusfwl/shared_prefs/STORE_MAIN.xml`, `/data/user/0/com.inn.zusfwl/shared_prefs/1000|account_file.xml`, `/data/data/com.inn.zusfwl/hunt.conf`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:22:45.237  1918  1918 W System.err: Caused by: java.lang.SecurityException: uid 10116 does not have android.permission.MANAGE_APP_OPS_MODES.`
  - `12-10 20:22:48.652  1918  1995 E AndroidRuntime: FATAL EXCEPTION: Thread-4`
  - `12-10 20:22:48.652  1918  1995 E AndroidRuntime: 	at com.ast.sdk.update.UpdateManager.HTTPConnectPost(UpdateManager.java:137)`

#### `com.bei.olsskg` (`09cd2516f118` | ABI: `armeabi`)
- **Koşum:** Monkey `1200` | Logcat `901` satır | Strace `6173` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, RECEIVE_MMS, RECEIVE_WAP_PUSH, CALL_PHONE, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION
- **Manifest Bileşenleri:** BOOT_RECEIVER (3), SMS_RECEIVER (3)
- **Dinamik Ağ Girişimleri (`connect`):** `116.62.181.149:8088` (1x)
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.runtime/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.art/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/system_ext/bin/getprop", ["getprop", "apps.customerservice.device"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.bei.olsskg/shared_prefs/abs.xml`, `/storage/emulated/0`, `/data/user/0/com.bei.olsskg/shared_prefs/STORE_MAIN.xml`, `/data/user/0/com.bei.olsskg/shared_prefs/1000|account_file.xml`, `/data/data/com.bei.olsskg/hunt.conf`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 19:55:29.256  1953  1953 W System.err: Caused by: java.lang.SecurityException: uid 10116 does not have android.permission.MANAGE_APP_OPS_MODES.`
  - `12-10 19:55:33.226  1953  2030 E AndroidRuntime: FATAL EXCEPTION: Thread-4`
  - `12-10 19:55:33.226  1953  2030 E AndroidRuntime: 	at com.ast.sdk.update.UpdateManager.HTTPConnectPost(UpdateManager.java:137)`

#### `com.qtc.rllijf` (`0e91035ab0be` | ABI: `armeabi`)
- **Koşum:** Monkey `1150` | Logcat `907` satır | Strace `6231` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, RECEIVE_MMS, RECEIVE_WAP_PUSH, CALL_PHONE, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION
- **Manifest Bileşenleri:** BOOT_RECEIVER (3), SMS_RECEIVER (3)
- **Dinamik Ağ Girişimleri (`connect`):** `116.62.181.149:8088` (1x)
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.runtime/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.art/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/system_ext/bin/getprop", ["getprop", "apps.customerservice.device"]`
- **Hassas Dosya Erişimleri (`openat`):** `/storage/emulated/0`, `/data/user/0/com.qtc.rllijf/shared_prefs/abs.xml`, `/data/user/0/com.qtc.rllijf/shared_prefs/STORE_MAIN.xml`, `/data/user/0/com.qtc.rllijf/shared_prefs/1000|account_file.xml`, `/data/data/com.qtc.rllijf/hunt.conf`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:12:50.972  1895  1895 W System.err: Caused by: java.lang.SecurityException: uid 10116 does not have android.permission.MANAGE_APP_OPS_MODES.`
  - `12-10 20:12:54.123  1895  1993 E AndroidRuntime: FATAL EXCEPTION: Thread-4`
  - `12-10 20:12:54.123  1895  1993 E AndroidRuntime: 	at com.ast.sdk.update.UpdateManager.HTTPConnectPost(UpdateManager.java:137)`

#### `com.gtk.iornkj` (`13e5a486be69` | ABI: `armeabi`)
- **Koşum:** Monkey `1250` | Logcat `908` satır | Strace `6251` sistem çağrısı
- **Statik İzinler:** SEND_SMS, RECEIVE_SMS, READ_SMS, WRITE_SMS, RECEIVE_MMS, RECEIVE_WAP_PUSH, CALL_PHONE, READ_PHONE_STATE, ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION
- **Manifest Bileşenleri:** BOOT_RECEIVER (3), SMS_RECEIVER (3)
- **Dinamik Ağ Girişimleri (`connect`):** `116.62.181.149:8088` (1x)
- **Çalıştırılan Komutlar (`execve`):** `"/product/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.runtime/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/apex/com.android.art/bin/getprop", ["getprop", "apps.customerservice.device"]`; `"/system_ext/bin/getprop", ["getprop", "apps.customerservice.device"]`
- **Hassas Dosya Erişimleri (`openat`):** `/data/user/0/com.gtk.iornkj/shared_prefs/abs.xml`, `/storage/emulated/0`, `/data/user/0/com.gtk.iornkj/shared_prefs/STORE_MAIN.xml`, `/data/user/0/com.gtk.iornkj/shared_prefs/1000|account_file.xml`, `/data/data/com.gtk.iornkj/hunt.conf`
- **Dikkat Çeken `logcat` Kayıtları:**
  - `12-10 20:24:53.873  1915  1915 W System.err: Caused by: java.lang.SecurityException: uid 10116 does not have android.permission.MANAGE_APP_OPS_MODES.`
  - `12-10 20:24:57.083  1915  1991 E AndroidRuntime: FATAL EXCEPTION: Thread-4`
  - `12-10 20:24:57.083  1915  1991 E AndroidRuntime: 	at com.ast.sdk.update.UpdateManager.HTTPConnectPost(UpdateManager.java:137)`

## 3. Tüm İncelenen APK'ların Özet Tablosu

| Sınıf | SHA-256 (İlk 12) | Paket Adı | Ağ (`connect`) | Komut (`execve`) | İzin Sayısı | Gömülü URL |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| Benign | `1b68cf4d5f3c` | `com.myhero.fh` | - | 2 | 4 | http://admin.quickblox.com/apps/ |
| Benign | `1386650d58cd` | `com.g123` | 2001:4860:4860::8888:443 | 0 | 9 | http://tinyurl.com/123andr |
| Benign | `064ee998e89e` | `com.SingerKing` | 2001:4860:4860::8888:443 | 0 | 7 | http://m.vpon.com/sdk/vpadn-sdk-core-v1.js |
| Benign | `1cbc241dc0f1` | `com.ratgamer2406.heroeess` | 2001:4860:4860::8888:443 | 0 | 3 | http://goo.gl/8Rd3yj |
| Benign | `1298b46af9a5` | `com.vicplay.loveglobe` | 2001:4860:4860::8888:443 | 0 | 2 | http://media.admob.com/sdk-core-v40.js |
| Benign | `08cf82c61036` | `com.railyatri.in.mobile` | - | 0 | 13 | http://rytr.in/app |
| Benign | `0380c2fc780f` | `com.hi5.app` | - | 0 | 7 | https://api.sandbox.paypal.com/v1/vault/credi |
| Benign | `118c87b2282d` | `com.softwego.lockscreen` | 2001:4860:4860::8888:443 | 0 | 3 | http://plus.google.com/ |
| Benign | `0305f3b1b1f3` | `chat.lesbiandating` | - | 0 | 5 | https://parse.com/help |
| Benign | `037957846522` | `com.dawanda.shopping` | 2001:4860:4860::8888:443 | 0 | 2 | https://developers.facebook.com/docs/sharing/ |
| Benign | `02d437b4fa80` | `good.android.xp.radio.Hard.Rock.music` | 2001:4860:4860::8888:443 | 0 | 1 | http://goo.gl/8Rd3yj |
| Benign | `17409dadbe8c` | `com.asos.app` | - | 0 | 2 | http://cdn.gigya.com/JS/gigya.js?apikey=%s |
| Benign | `168dacedd5fd` | `com.keepsoft.homebuh.lite` | - | 0 | 1 | http://goo.gl/8Rd3yj |
| Benign | `02da49f8da8b` | `com.aff.index.main` | - | 0 | 3 | http://index.hu/mindekozben |
| Benign | `0fc1972d048f` | `com.puissantapps.bugsmasher.free` | 2001:4860:4860::8888:443 | 0 | 1 | https://fabric.io/sign_up |
| Benign | `0fcdcf873e2b` | `com.ilixa.ebp` | - | 0 | 2 | http://goo.gl/8Rd3yj |
| Benign | `034c8a90930c` | `com.projeto.learnsing` | - | 0 | 2 | http://host/path |
| Benign | `15a5f955f69e` | `com.miniclip.eightballpool` | - | 0 | 6 | http://googleads.g.doubleclick.net/mads/stati |
| Benign | `14f2e0ca8fb3` | `com.mttnow.android.latam.lan.production` | - | 0 | 1 | http://goo.gl/8Rd3yj |
| Benign | `14dfb6528eff` | `org.myklos.inote` | - | 0 | 9 | http://autodiscover |
| Benign | `096eab69059e` | `browser.flowers2` | - | 0 | 1 | http://goo.gl/8Rd3yj |
| Adware | `0ac36a24aa3d` | `cn.hongxiu.singlebook89957` | - | 8 | 9 | http://www.umeng.com |
| Adware | `00325582d7ca` | `com.light.ddp` | 2001:4860:4860::8888:443 | 0 | 6 | http://www.mumayi.com |
| Adware | `00847524ec1e` | `ggican.timer` | 2001:4860:4860::8888:443 | 0 | 3 | http://ads.wapx.cn |
| Adware | `12fb1925a4ee` | `g.calculator.instax` | 2001:4860:4860::8888:443 | 0 | 4 | http://www.9mi.me |
| Adware | `13821b8ce748` | `com.dobi.hasten332` | - | 0 | 7 | http://alog.umeng.co/app_logs |
| Adware | `0b863f6214fe` | `com.root.master` | - | 0 | 3 | - |
| Adware | `0e46b435d1c5` | `com.ps.keepaccount` | 2001:4860:4860::8888:443 | 0 | 5 | http://ads.wapx.cn |
| Adware | `00f11f51a89f` | `com.evilsunflower.reader.evilYingyou` | - | 0 | 6 | http://a9.com/-/spec/opensearch/1.1/ |
| Adware | `12d944b3b77e` | `com.kait.shijieshangxiawuqiannian` | - | 0 | 6 | - |
| Adware | `0af93460eb34` | `lMaUZt.mKpCH.dtpav` | - | 0 | 11 | - |
| Adware | `04aafce54bf2` | `com.androidemu.harvemario` | - | 0 | 10 | http://game.shougj.net |
| Adware | `13058743ab7b` | `com.cloud.android.miniweatherex` | - | 0 | 6 | http://306lab.com/abm/aupload.php |
| Adware | `082b102aaab4` | `kr.aboy.rishzbeu` | - | 0 | 5 | https://220.103.229.115:444/shop_client/scpro |
| Adware | `01adc0c41582` | `com.p.wallpaper.c58` | - | 0 | 2 | http://ads.wapx.cn |
| Adware | `12952e8099be` | `com.esatrw.rewty` | - | 0 | 12 | http://anttek.com/store/index_play.htm |
| Adware | `038ac7fbe465` | `com.livewallpaper.MZDLDYH9` | - | 0 | 3 | http://623725950.zsh.cc/xml/AdvertisingContro |
| Adware | `071e40d21c0a` | `com.example.off_line_read` | - | 0 | 6 | http://121.14.195.118:10000/cooguogw/recommen |
| Adware | `0726f5bcd768` | `ps.wb.csppxx.lock20120708000919` | - | 0 | 5 | http://ads.wapx.cn |
| Adware | `1817216e47d6` | `com.anzhi.qsjianfei` | - | 0 | 2 | - |
| Adware | `06cb35d6acf8` | `com.yqy.wnzs` | - | 0 | 8 | - |
| Adware | `194068710e21` | `com.android.eagel.magicteach` | - | 0 | 8 | http://api.push.daoyoudao.com/app/down.jsp |
| Adware | `0d424ec4633b` | `googleanzhi.pokercard` | - | 0 | 2 | http://anforen.com/wp/2013/09/getandroidflash |
| Banking | `0c62ef3371d2` | `com.picotory.voicesphere` | - | 8 | 15 | http://www.antivirus-pro.us/downloads/list.tx |
| Banking | `3386a5a5ee44` | `com.locker.maboo.tow` | - | 7 | 9 | http://alog.umeng.co/app_logs |
| Banking | `36e15c8b6211` | `com.leo.car.taichett` | - | 4 | 15 | http://alog.umeng.co/app_logs |
| Banking | `201082357a6e` | `com.sdwiurse` | - | 0 | 11 | - |
| Banking | `38a59f567b3b` | `com.yundong.plugin` | - | 0 | 7 | http://skyhookwireless.com/wps/2005 |
| Banking | `394f2b1fc945` | `com.kranx.kbl` | - | 1 | 6 | http://developers.facebook.com/docs/reference |
| Banking | `2071e39ce27a` | `com.google` | - | 0 | 11 | http://ec2-54-201-91-62.us-west-2.compute.ama |
| Banking | `01859e59a5f7` | `com.trdos.cores` | 37.1.207.31:80 | 0 | 10 | - |
| Banking | `29a75ce7a3b5` | `com.trdos.cores` | 37.1.207.31:80 | 0 | 10 | - |
| Banking | `2b88c0fa0efd` | `com.trdos.cores` | 37.1.207.31:80 | 0 | 10 | - |
| Banking | `2a86208f517a` | `com.opgermany.iqtest` | - | 0 | 3 | - |
| Banking | `1c97492eb1f2` | `com.android.market` | - | 0 | 13 | - |
| Banking | `1f0c1d06c107` | `com.google.android.hayaku.mapspecoal` | - | 0 | 12 | http://schemas.xmlsoap.org/soap/encoding/ |
| Banking | `16f5421f9b14` | `com.android.security` | - | 0 | 9 | - |
| Banking | `3044b434a9ff` | `com.android.security` | - | 0 | 9 | - |
| Banking | `00e756152938` | `com.kbnewbank` | - | 0 | 4 | http://113.10.137.153/send/send_bank.php |
| Banking | `0b47ba232982` | `com.example.keb` | - | 0 | 4 | https://androidquery.appspot.com |
| Banking | `0c93ac61d8aa` | `com.kb.abc` | - | 0 | 5 | http://v3.webok.net/a/bank12.php? |
| Banking | `15e47008f6b5` | `com.wri.tcdvo` | - | 0 | 5 | http://wv5.17nsuttzk.info/bank12.php? |
| Banking | `2622198d686e` | `com.kb.abc` | - | 0 | 5 | http://heibaikeji.eatuo.com/bank12.php? |
| Banking | `39934abafddc` | `com.ha.abc` | - | 0 | 5 | http://o.eatuo.com/a/bank12.php? |
| Banking | `0e80d8288f42` | `com.security.service` | - | 0 | 3 | - |
| Banking | `31c683148fa2` | `com.rt.me` | - | 0 | 2 | - |
| Banking | `2338a5ac7bd1` | `org.underdev.penetratepro` | - | 0 | 1 | http://penetrate.underdev.org/s/thomson.servi |
| SMS | `1b41f7f3d25b` | `pmjwjd.ijtyuoo` | - | 0 | 10 | - |
| SMS | `10f8b48c0d67` | `vbkoxh.cswnpr` | - | 0 | 8 | - |
| SMS | `155c57d6e1d0` | `vbkoxh.cswnpr` | - | 0 | 8 | - |
| SMS | `0435ad611600` | `yhonvqb.qaolckwnvj` | - | 0 | 9 | - |
| SMS | `0a327026a124` | `yhonvqb.qaolckwnvj` | - | 0 | 9 | - |
| SMS | `189807afba22` | `qffhro.himfnyda` | - | 0 | 7 | - |
| SMS | `0000764713b2` | `tp5x.WGt12` | - | 0 | 6 | http://m-001.net/i/ |
| SMS | `04da05ebd4f8` | `com.soft.android.appinstaller` | - | 0 | 3 | - |
| SMS | `0111366c67c9` | `ru.mskdev.andrinst` | 91.213.175.176:80 | 0 | 4 | - |
| SMS | `10059a3bb810` | `ru.mskdev.andrinst` | 91.213.175.176:80 | 0 | 4 | - |
| SMS | `1ad4f5385ada` | `com.soft.android.appinstaller` | - | 0 | 3 | - |
| SMS | `3038a277f468` | `com.software.malataedu.homeworkdog` | - | 0 | 14 | http://api.zuoyegou.com/paygate/notify/alipay |
| SMS | `177effc1e7d7` | `ad.notify1` | - | 0 | 3 | - |
| SMS | `779f4e838544` | `ovbknnfm.xwscmnoi` | - | 0 | 8 | - |
| SMS | `03b8cd4c4222` | `com.soft.android.appinstaller` | - | 0 | 3 | - |
| SMS | `0c7cf2540035` | `com.suckmebeautiful.com` | - | 0 | 6 | https://androidquery.appspot.com |
| SMS | `1a7dfc518b6e` | `com.han.phone` | - | 0 | 10 | http://WebXml.com.cn/ |
| SMS | `0e73901b4559` | `com.depositmobi` | - | 0 | 4 | - |
| SMS | `0ba56840adf1` | `fhvm.vnnej` | - | 0 | 6 | - |
| SMS | `1b42be1abb8c` | `fhvm.vnnej` | - | 0 | 6 | - |
| SMS | `100eb6eb02ba` | `com.software.marketapp` | - | 0 | 5 | - |
| SMS | `1036a8d86fd6` | `Jk7H.PwcD` | - | 0 | 2 | - |
| Riskware | `0c2ad2028cc2` | `com.lwn.rftjpi` | 116.62.181.149:8088, 47.104.57.32:9321 | 8 | 14 | - |
| Riskware | `1337f7e2dfd9` | `com.inn.zusfwl` | 112.74.111.56:9039, 116.62.181.149:8088 | 8 | 14 | - |
| Riskware | `09cd2516f118` | `com.bei.olsskg` | 116.62.181.149:8088 | 8 | 14 | - |
| Riskware | `0e91035ab0be` | `com.qtc.rllijf` | 116.62.181.149:8088 | 8 | 14 | - |
| Riskware | `13e5a486be69` | `com.gtk.iornkj` | 116.62.181.149:8088 | 8 | 14 | - |
| Riskware | `14a3e30a9414` | `com.juyu.live` | 139.129.132.111:8001, 120.26.106.206:8088 | 4 | 16 | http://vov.io |
| Riskware | `02f42913c679` | `com.hippo.ehviewer` | - | 8 | 15 | http://wap.tyread.com/identifyingCode |
| Riskware | `024191aedbf1` | `com.nny.ihlhin` | 112.74.111.56:9039 | 4 | 14 | - |
| Riskware | `0bd8b06ffeae` | `com.ymn.wzrhus` | 139.196.6.152:8080, 59.110.19.6:9999 | 0 | 14 | - |
| Riskware | `12e93fc589df` | `com.nrl.hsmjav` | 139.196.6.152:8080, 59.110.19.6:9999 | 0 | 14 | - |
| Riskware | `0a2e7573db79` | `com.emysi.kkoe.idej` | - | 0 | 8 | - |
| Riskware | `0e5b5fa86172` | `mob.wu.hece.fofocuwera` | - | 0 | 6 | http://apk-market.net/l2/1cc938c5f217ad227f44 |
| Riskware | `0cc167094a3b` | `com.free.appdownload` | 2001:4860:4860::8888:443 | 0 | 2 | http://serialcracksearch.com/ |
| Riskware | `06d32f50648e` | `uWWQ.vJCb.Chj` | - | 0 | 23 | - |
| Riskware | `06572cb618ce` | `com.metasploit.stage` | 192.168.15.27:8080 | 0 | 14 | - |
| Riskware | `0de15da0c98a` | `ch.nth.android.contentabo_l01_sim_univ` | - | 0 | 8 | http://googleads.g.doubleclick.net/mads/stati |
| Riskware | `08b6b6bc86d3` | `com.rbfce.nova3freedomedition` | - | 0 | 0 | http://wezzx.ru/apkpril?keyword=NOVA |
| Riskware | `108c371ed742` | `net.dgoizzrboarj.legendasura` | - | 0 | 0 | http://sppromo.ru/apps.php?s=Legend |
| Riskware | `02ec2f83ef60` | `biz.bibnbjiqspzq.zombiedeaddefense` | - | 0 | 0 | http://sppromo.ru/apps.php?s=Zombie |
| Riskware | `0874b9451757` | `edu.stvsekpobcvazb.cookiejam` | - | 0 | 0 | http://sppromo.ru/apps.php?s=Cookie |
| Riskware | `048add518fe4` | `com.qq.djdg` | - | 0 | 4 | http://app.yx93.com:888/iApp3.aspx?imei= |
| Riskware | `0ed552fcb14d` | `com.video.player.xxx.super.girl.sett` | - | 0 | 1 | - |
