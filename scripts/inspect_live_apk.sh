#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="/home/hardalkavun/mobil-proje"
INVENTORY_CSV="${PROJECT_ROOT}/data/inventory.csv"
VM_USER="eren"
VM_IP="192.168.120.20"
CONTAINER_NAME="redroid-live"
VM_ADB_PORT=5566
HOST_TUNNEL_PORT=15566
USE_MONKEY=0
SHA_PREFIX=""

usage() {
  cat <<EOF
Usage: $(basename "$0") <sha256_prefix> [--monkey] [--vm-ip IP]

Launches a single APK inside an isolated Redroid container in the VM, opens scrcpy
on your desktop so you can see the live Android screen, and streams real-time
network/shell/file strace + logcat events in this terminal.

Options:
  --monkey        Send gentle periodic monkey clicks automatically (otherwise click manually in scrcpy)
  --vm-ip IP      Isolated VM IP (default: 192.168.120.20)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --monkey) USE_MONKEY=1; shift ;;
    --vm-ip) VM_IP="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "[ERROR] Unknown flag: $1" >&2; usage; exit 1 ;;
    *) SHA_PREFIX="$1"; shift ;;
  esac
done

if [[ -z "$SHA_PREFIX" ]]; then
  echo "[ERROR] Provide a SHA-256 prefix (e.g. 01859e59a5f7)." >&2
  usage
  exit 1
fi

META=$(python3 - "$INVENTORY_CSV" "$SHA_PREFIX" <<'PY'
import csv, sys
inv_path, prefix = sys.argv[1], sys.argv[2].lower()
matches = []
with open(inv_path, "r", newline="", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["sha256"].lower().startswith(prefix) and r.get("is_valid") == "True":
            matches.append(r)
if not matches:
    sys.stderr.write(f"[ERROR] No valid APK matching prefix '{prefix}' in {inv_path}\n")
    sys.exit(1)
if len(matches) > 1:
    sys.stderr.write(f"[ERROR] Prefix '{prefix}' matched {len(matches)} APKs; use a longer prefix.\n")
    sys.exit(1)
r = matches[0]
print(f"{r['sha256']}|{r['label']}|{r['package_name']}|{r.get('main_activity','')}|{r['file_path']}")
PY
)

IFS='|' read -r SHA256 LABEL PKG MAIN_ACT REL_PATH <<< "$META"
HOST_APK="${PROJECT_ROOT}/${REL_PATH}"
VM_APK="~/sandbox_work/${REL_PATH}"

if [[ ! -f "$HOST_APK" ]]; then
  echo "[ERROR] APK file not found: $HOST_APK" >&2
  exit 1
fi

echo "=================================================================="
echo " Canlı İzleme: [${LABEL}] ${PKG}"
echo " SHA-256     : ${SHA256}"
echo " VM          : ${VM_USER}@${VM_IP} (izole ağ)"
echo "=================================================================="

TUNNEL_PID=""
SCRCPY_PID=""
MONKEY_PID=""
STRACE_PID=""
LOGCAT_PID=""

cleanup() {
  echo ""
  echo "[INFO] Temizleniyor (container ve SSH tüneli kapatılıyor)..."
  [[ -n "$MONKEY_PID" ]] && kill "$MONKEY_PID" 2>/dev/null || true
  [[ -n "$STRACE_PID" ]] && kill "$STRACE_PID" 2>/dev/null || true
  [[ -n "$LOGCAT_PID" ]] && kill "$LOGCAT_PID" 2>/dev/null || true
  [[ -n "$SCRCPY_PID" ]] && kill "$SCRCPY_PID" 2>/dev/null || true
  adb disconnect "127.0.0.1:${HOST_TUNNEL_PORT}" >/dev/null 2>&1 || true
  [[ -n "$TUNNEL_PID" ]] && kill "$TUNNEL_PID" 2>/dev/null || true
  ssh -o BatchMode=yes "${VM_USER}@${VM_IP}" \
    "adb disconnect 127.0.0.1:${VM_ADB_PORT} >/dev/null 2>&1 || true; docker rm -f ${CONTAINER_NAME} >/dev/null 2>&1 || true" || true
  echo "[OK] Temizlendi."
}
trap cleanup EXIT INT TERM

if ! ssh -o BatchMode=yes -o ConnectTimeout=5 "${VM_USER}@${VM_IP}" "echo OK >/dev/null"; then
  echo "[ERROR] VM (${VM_IP}) erişilemiyor. Önce başlat: sudo virsh start redroid-sandbox" >&2
  exit 1
fi

# Ensure APK exists in VM
if ! ssh "${VM_USER}@${VM_IP}" "test -f ${VM_APK}"; then
  echo "[INFO] APK VM'e kopyalanıyor..."
  ssh "${VM_USER}@${VM_IP}" "mkdir -p \"\$(dirname ${VM_APK})\""
  scp "$HOST_APK" "${VM_USER}@${VM_IP}:${VM_APK}"
fi

echo "[INFO] Temiz Redroid Android 11 container başlatılıyor..."
ssh "${VM_USER}@${VM_IP}" "
  docker rm -f ${CONTAINER_NAME} >/dev/null 2>&1 || true
  docker run -d --rm --privileged --name ${CONTAINER_NAME} -p 127.0.0.1:${VM_ADB_PORT}:5555 \
    redroid/redroid:11.0.0-latest androidboot.redroid_gpu_mode=guest >/dev/null
  for i in \$(seq 1 45); do
    adb connect 127.0.0.1:${VM_ADB_PORT} >/dev/null 2>&1 || true
    B=\$(adb -s 127.0.0.1:${VM_ADB_PORT} shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
    if [ \"\$B\" = \"1\" ]; then
      echo \"[OK] Android boot tamamlandı (\${i}x2 sn)\"
      break
    fi
    sleep 2
  done
  adb -s 127.0.0.1:${VM_ADB_PORT} logcat -c
  echo '[INFO] APK kuruluyor...'
  adb -s 127.0.0.1:${VM_ADB_PORT} install -r -g ${VM_APK}
  echo '[INFO] Uygulama başlatılıyor...'
  adb -s 127.0.0.1:${VM_ADB_PORT} shell monkey -p ${PKG} -c android.intent.category.LAUNCHER --pct-syskeys 0 1 >/dev/null 2>&1 || \
    adb -s 127.0.0.1:${VM_ADB_PORT} shell am start -n '${PKG}/${MAIN_ACT}' >/dev/null 2>&1 || true
"

APP_PID=$(ssh "${VM_USER}@${VM_IP}" "
  sleep 2
  P=\$(adb -s 127.0.0.1:${VM_ADB_PORT} shell pidof ${PKG} 2>/dev/null | awk '{print \$1}')
  if [ -z \"\$P\" ]; then
    P=\$(adb -s 127.0.0.1:${VM_ADB_PORT} shell ps -A -o PID,NAME 2>/dev/null | awk -v pkg=\"${PKG}\" '\$2 ~ \"^\"pkg {print \$1; exit}')
  fi
  echo \"\$P\"
")

if [[ -z "$APP_PID" ]]; then
  echo "[WARN] Uygulama PID oluşturamadı (bu APK Redroid'de açılmıyor olabilir)."
else
  echo "[OK] Uygulama canlı PID: ${APP_PID}"
fi

# Open SSH tunnel and scrcpy window
ssh -N -L "${HOST_TUNNEL_PORT}:127.0.0.1:${VM_ADB_PORT}" "${VM_USER}@${VM_IP}" &
TUNNEL_PID=$!
sleep 1.5
adb connect "127.0.0.1:${HOST_TUNNEL_PORT}" >/dev/null 2>&1 || true

if command -v scrcpy >/dev/null 2>&1; then
  scrcpy -s "127.0.0.1:${HOST_TUNNEL_PORT}" --window-title "[${LABEL}] ${PKG}" >/dev/null 2>&1 &
  SCRCPY_PID=$!
  echo "[OK] scrcpy ekranı açıldı! (Kapatmak için Ctrl+C)"
else
  echo "[WARN] scrcpy bulunamadı, yalnızca terminal akışı gösterilecek."
fi

if [[ "$USE_MONKEY" -eq 1 ]]; then
  (
    while true; do
      ssh "${VM_USER}@${VM_IP}" "adb -s 127.0.0.1:${VM_ADB_PORT} shell monkey -p ${PKG} --pct-syskeys 0 --throttle 700 --ignore-crashes --ignore-timeouts --ignore-security-exceptions 10 >/dev/null 2>&1" || true
      sleep 4
    done
  ) &
  MONKEY_PID=$!
fi

echo ""
echo "--- Canlı Güvenlik Akışı (Ağ / Shell / Dosya / Logcat) --- (Çıkmak için Ctrl+C)"
if [[ -n "$APP_PID" ]]; then
  ssh "${VM_USER}@${VM_IP}" "docker exec ${CONTAINER_NAME} /system/bin/strace -f -tt -e trace=openat,socket,connect,sendto,execve,execveat -p ${APP_PID} 2>&1" \
    | grep --line-buffered -E "AF_INET|htons\(|execve|/sdcard|/storage|databases|shared_prefs|cpuinfo|/su|contacts|sms|telephony|accounts" \
    | sed -u 's/^/[STRACE] /' &
  STRACE_PID=$!

  ssh "${VM_USER}@${VM_IP}" "adb -s 127.0.0.1:${VM_ADB_PORT} logcat --pid=${APP_PID} -v time" \
    | sed -u 's/^/[LOGCAT] /' &
  LOGCAT_PID=$!
fi

if [[ -n "$SCRCPY_PID" ]]; then
  wait "$SCRCPY_PID" || true
else
  wait || true
fi
