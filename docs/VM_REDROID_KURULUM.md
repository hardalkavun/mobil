# İzole KVM VM + Docker Redroid Kurulum ve Operasyon Rehberi

Bu rehber, **Redroid Tabanlı Hibrit Android Zararlı Yazılım Tespit Sistemi** için donanım ve depolama kısıtlarına (`/`: 15 GB boş, `/home`: 95 GB boş, 15 GiB RAM / 0 Swap, 16 CPU iş parçacığı) uygun olarak hazırlanmıştır.

> **Temel Prensip:** Kök dizinin (`/`) dolmasını önlemek için tüm VM diskleri (`.qcow2`), ISO imajları, `.venv`, veri seti arşivleri, ham APK'lar ve loglar **`/home/hardalkavun/`** altında tutulur.

---

## 1. Host Ubuntu Paket Kurulumu (`/` Üzerinde ~400 MB)

Host Ubuntu (22.04.5 LTS) üzerinde yalnızca KVM/libvirt sanallaştırma araçları, `adb` ve Python sanal ortam paketi kurulur. Docker + Redroid bu hostta değil, yalnızca izole VM içinde çalıştırılır.

```bash
sudo apt update && sudo apt install -y \
  qemu-kvm \
  libvirt-daemon-system \
  libvirt-clients \
  bridge-utils \
  virtinst \
  virt-manager \
  adb \
  python3.10-venv
```

Kullanıcınızı `kvm` ve `libvirt` gruplarına ekleyip `libvirtd` servisini etkinleştirin:

```bash
sudo usermod -aG kvm,libvirt "$USER"
sudo systemctl enable --now libvirtd
```

> **Not:** Grup üyeliğinin geçerli olması için yeni bir oturum açın veya `newgrp libvirt` çalıştırın.

---

## 2. `/home` Tabanlı Depolama ve ACL Yetkisi

`libvirt` varsayılan olarak `/var/lib/libvirt/images` (yani `/` bölümü) altına yazar. Bunun yerine `/home/hardalkavun/kvm-vms` klasörünü kullanacağız ve `libvirt-qemu` kullanıcısının bu klasöre erişebilmesi için ACL izni vereceğiz:

```bash
setfacl -m u:libvirt-qemu:x /home/hardalkavun
setfacl -m u:libvirt-qemu:rwx /home/hardalkavun/kvm-vms
```

`/home/hardalkavun/kvm-vms` dizinini `home-vms` adıyla `libvirt` depolama havuzu olarak kaydedin:

```bash
virsh pool-define-as --name home-vms --type dir --target /home/hardalkavun/kvm-vms
virsh pool-autostart home-vms
virsh pool-start home-vms
virsh pool-list --all
```

---

## 3. Host Python `.venv` Kurulumu

Proje bağımlılıklarını `/home/hardalkavun/mobil-proje/.venv` içinde izole olarak kurun:

```bash
cd /home/hardalkavun/mobil-proje
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 4. İzole Ağ Yapılandırması (Madde 10)

Hocanın 10. maddesi gereği Redroid ortamı **izole sanal makine içerisinde ve kontrollü ağ koşullarında** çalışmalıdır. Bunun için iki aşamalı ağ yönetimi uygulanır:

### Aşama 1: Kurulum ve İmaj İndirme Fazı
VM ilk kurulurken `linux-modules-extra`, Docker Engine ve Redroid imajlarını indirebilmek için geçici olarak `default` (NAT) ağına bağlanır.

### Aşama 2: Zararlı Koşum Fazı (`malware-isolated` Ağı)
Kurulum ve imaj indirme bittikten sonra VM ağı tamamen izole bir iç ağa (`malware-isolated`) geçirilir. Bu ağda `<forward/>` etiketi yoktur:
- **İnternet çıkışı kapalıdır** (zararlıların dış C2 sunucularına ulaşması engellenir).
- **Yerel LAN erişimi kapalıdır** (hostun bulunduğu ev/okul ağına sızıntı olmaz).
- **Host ↔ VM SSH/SCP iletişimi açıktır** (`192.168.120.0/24` üzerinden yalnızca host ve VM haberleşir).

`malware-isolated` ağını tanımlayıp başlatın:

```bash
cat <<'EOF' > /tmp/malware-isolated.xml
<network>
  <name>malware-isolated</name>
  <bridge name='virbr-mal' stp='on' delay='0'/>
  <ip address='192.168.120.1' netmask='255.255.255.0'>
    <dhcp>
      <range start='192.168.120.10' end='192.168.120.50'/>
    </dhcp>
  </ip>
</network>
EOF

virsh net-define /tmp/malware-isolated.xml
virsh net-autostart malware-isolated
virsh net-start malware-isolated
rm -f /tmp/malware-isolated.xml
```

VM'i kurulum bittikten sonra `default` ağından `malware-isolated` ağına geçirmek için:

```bash
virsh domiflist redroid-sandbox
# Çıktıdaki arayüzü (ör. vnet0 veya MAC adresini) kullanarak:
# virt-manager üzerinden NIC Network Source'u 'malware-isolated' seçebilir
# veya virsh edit redroid-sandbox ile <source network='default'/> satırını
# <source network='malware-isolated'/> olarak değiştirebilirsiniz.
```

> **Opsiyonel (Kontrollü İnternet Gerektiğinde — LAN Hariç NAT):** Eğer belirli bir deneyde kontrollü internet erişimi gerekirse `default` ağına dönüp host `iptables` üzerinde yerel LAN alt ağlarını (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) `virbr0`'dan engelleyebilirsiniz:
> ```bash
> sudo iptables -I FORWARD -i virbr0 -d 192.168.0.0/16 -j DROP
> sudo iptables -I FORWARD -i virbr0 -d 10.0.0.0/8 -j DROP
> sudo iptables -I FORWARD -i virbr0 -d 172.16.0.0/12 -j DROP
> ```

---

## 5. Ubuntu Server 24.04 LTS VM Kurulumu

### 5.1 ISO İndirme (`/home/hardalkavun/kvm-vms/` İçine)

```bash
cd /home/hardalkavun/kvm-vms
wget https://releases.ubuntu.com/24.04/ubuntu-24.04.2-live-server-amd64.iso
```

> **Not:** `404 Not Found` alırsanız [releases.ubuntu.com/24.04/](https://releases.ubuntu.com/24.04/) sayfasından güncel nokta sürüm (`24.04.x-live-server-amd64.iso`) adını kontrol edip indirin.

### 5.2 VM Oluşturma (`virt-install`)

Host sistemde **15 GiB RAM ve 0 Swap** bulunduğu için hostun kilitlenmemesi adına VM'e 12 GB yerine **10 GB (`10240` MB)** RAM ayrılır. Disk `qcow2` ince tahsisli (thin-provisioned) olarak `45 GB` üst limitle `/home/hardalkavun/kvm-vms/` altında açılır:

```bash
virt-install \
  --name redroid-sandbox \
  --vcpus 8 \
  --memory 10240 \
  --os-variant ubuntu24.04 \
  --disk path=/home/hardalkavun/kvm-vms/redroid-sandbox.qcow2,size=45,format=qcow2,bus=virtio \
  --cdrom /home/hardalkavun/kvm-vms/ubuntu-24.04.2-live-server-amd64.iso \
  --network network=default,model=virtio \
  --graphics vnc,listen=127.0.0.1 \
  --noautoconsole
```

Kurulum ekranına bağlanmak için `virt-manager` veya `virt-viewer redroid-sandbox` kullanın. Kurulum sihirbazında:
- **OpenSSH Server** kurulumunu mutlaka işaretleyin (`Install OpenSSH server`).
- Disk bölümlemede varsayılan tüm diski kullanın (`45 GB` sanal disk).

Kurulum bittikten ve VM yeniden başladıktan sonra (gerekirse ISO'yu çıkarıp) SSH ile bağlanabilirsiniz (`virsh domifaddr redroid-sandbox` ile IP'yi görün).

---

## 6. VM İçinde Kernel Modülleri (`binder_linux`), Docker ve Redroid

Aşağıdaki komutların tamamı **izole Ubuntu Server 24.04 VM içinde** çalıştırılır.

### 6.1 Çekirdek Modülleri ve Araçlar

```bash
sudo apt update
sudo apt install -y linux-modules-extra-$(uname -r) adb strace ca-certificates curl
```

`binder_linux` modülünü yükleyin ve yeniden başlatmalarda kalıcı hale getirin:

```bash
sudo modprobe binder_linux devices="binder,hwbinder,vndbinder"

echo "binder_linux" | sudo tee /etc/modules-load.d/redroid.conf
echo 'options binder_linux devices="binder,hwbinder,vndbinder"' | sudo tee /etc/modprobe.d/redroid.conf

ls -l /dev/binder /dev/hwbinder /dev/vndbinder
```

### 6.2 Docker Engine Kurulumu (VM İçinde)

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"
newgrp docker
```

### 6.3 Redroid İmajı ve Temiz Başlangıç Smoke Testi (Madde 9)

Resmi Redroid 11 imajını indirin:

```bash
docker pull redroid/redroid:11.0.0-latest
```

Ekransız (headless) VM içinde donanım GPU passthrough olmadığından **`androidboot.redroid_gpu_mode=guest`** bayrağı zorunludur. Ayrıca **Madde 9** gereği her APK için temiz container başlatılmalı; bu nedenle **`--rm`** kullanılır ve paylaşılan `/data` volume'ü bağlanmaz:

```bash
docker run -d --rm --privileged \
  --name redroid-smoke \
  -p 127.0.0.1:5555:5555 \
  redroid/redroid:11.0.0-latest \
  androidboot.redroid_gpu_mode=guest
```

Container açıldıktan sonra doğrulama testini çalıştırın:

```bash
adb connect localhost:5555
# sys.boot_completed = 1 olana kadar birkaç saniye bekleyin:
adb -s localhost:5555 shell getprop sys.boot_completed
adb -s localhost:5555 logcat -c
docker stats --no-stream redroid-smoke
```

Test başarılı olduktan sonra container'ı tamamen silin ve ağı **Bölüm 4 (Aşama 2)**'deki `malware-isolated` ağına geçirin:

```bash
adb disconnect localhost:5555
docker rm -f redroid-smoke
```

### 6.4 ARM (`libndk_translation`) ve `strace` Notları (Madde 1 ve Madde 2)

1. **ARM Uyumluluğu (`libndk_translation`):**
   Resmi `redroid/redroid:11.0.0-latest` imajı varsayılan olarak yalnızca `x86_64` / `x86` ve pure-Java APK'ları çalıştırır. CICMalDroid 2020'deki `armeabi-v7a` / `arm64-v8a` kütüphaneli APK'ların çoğunu çalıştırabilmek için resmi Redroid 11 tabanı üzerine `libndk_translation` katmanı (`redroid-script` veya özel `Dockerfile`) eklenmelidir. Bunu kurulumun devamında (veya yalnızca uyumlu `pure-java`/`x86` alt kümesiyle kıyaslamalı olarak) netleştirip `01_inventory_validate.py` ile uyumlu adayları seçeceğiz.
2. **Container İçinde `strace` (Madde 2):**
   Standart Redroid imajlarında `strace` binary'si dahili gelmeyebilir. Dinamik koşum scriptimiz (`03_dynamic_runner.py`), VM'deki statik `x86_64` `strace` ikili dosyasını container içine mount/push ederek hedef uygulamanın PID'sini izleyecektir.

---

## 7. Veri Seti İndirme Stratejisi (95 GB Bütçe)

Tüm CICMalDroid 2020 arşivlerini (17.000+ APK) aynı anda açmak yerine `/home` alanını verimli kullanmak için:

1. Arşivleri `/home/hardalkavun/mobil-proje/data/archives/` klasörüne **teker teker veya sınıf bazında** indirin (`Adware.tar.gz`, `Banking.tar.gz`, `Benign.tar.gz`, `Riskware.tar.gz`, `SMS2.tar.gz` ve `unzip password`). *Not: `SMS2 (copy)2.zip` kopya olduğu için indirilmeyecektir.*
2. `00_extract_sample.py` ile her sınıftan ~350–400 aday APK çıkarıp `/home/hardalkavun/mobil-proje/data/raw_apks/<Sinif>/` altına alın.
3. Örneklem çıkarımı tamamlandıktan sonra büyük `.tar.gz` arşivini silerek veya harici diske alarak `/home` üzerinde rahat alan bırakın.
